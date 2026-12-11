"""End-to-end tests for the node-agent loop, against the FROZEN wu contract.

Contract (packages/shared-types):
  WorkUnit:        wu_id, kind ("text"|"media"), payload, core_pubkey_id, core_sig
  WorkUnitResult:  labels[], score, agent_pubkey, agent_sig

Invariants asserted here:
  - the agent private key is generated LOCALLY and never returned/transmitted;
  - the core cannot mint the agent key;
  - pinned-key verification works (key-id mismatch and bad-sig both reject);
  - anti-replay rejects a repeated wu_id / nonce;
  - egress refuses a non-allowlisted host;
  - the job log appends every job.
"""

import base64
import json
from json import dumps as json_dumps
from urllib.parse import urlsplit
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from node_agent import core_pin
from node_agent.classifier import StubClassifier
from node_agent.client import (
    NodeAgentClient,
    ReplayError,
    canonical_pull_bytes,
    canonical_success_ack_bytes,
    canonical_terminal_bytes,
    canonical_wu_bytes,
    _validate_http_client,
)
from node_agent.core_pin import CorePinError, verify_wu_signature
from node_agent.egress import EgressGuard, EgressViolation
from node_agent.joblog import JobLog
from node_agent.keys import ensure_keypair


# --- HttpClient validation tests ---


def test_validate_http_client_with_valid_httpx_client():
    """Test that validation passes with a real httpx.Client."""
    import httpx
    client = httpx.Client(timeout=30)
    try:
        # Should not raise
        _validate_http_client(client, "test")
    finally:
        client.close()


def test_validate_http_client_with_valid_fake_backend():
    """Test that validation passes with _FakeHttp (has all required methods)."""
    http = _FakeHttp()
    # Should not raise
    _validate_http_client(http, "test")


def test_validate_http_client_with_valid_fake_fetch_backend():
    """Test that validation passes with _FakeFetchBackend."""
    http = _FakeFetchBackend()
    # Should not raise
    _validate_http_client(http, "test")


def test_validate_http_client_with_none_and_httpx_available():
    """Test that validation passes with http=None when httpx is available."""
    # Should not raise when httpx is available
    _validate_http_client(None, "test")


def test_validate_http_client_with_partial_implementation():
    """Test that validation rejects objects missing required methods."""
    class PartialClient:
        def get(self, url):
            pass
        # Missing post and close
    
    with pytest.raises(TypeError, match="must implement HttpClient protocol"):
        _validate_http_client(PartialClient(), "test")


def test_validate_http_client_with_non_callable_methods():
    """Test that validation rejects objects with non-callable methods."""
    class BadClient:
        get = "not callable"
        post = "not callable"
        close = "not callable"
    
    with pytest.raises(TypeError, match="must have callable get, post, close methods"):
        _validate_http_client(BadClient(), "test")


# --- keys: generated locally, private key never returned by a public function ---

def test_keypair_generated_locally_and_private_never_exposed(tmp_path):
    key_path = tmp_path / "agent.key"
    keys = ensure_keypair(key_path)

    # Key file exists on the local machine.
    assert key_path.exists()

    # Public key is exposed.
    assert b"PUBLIC KEY" in keys.public_key_pem()

    # No public attribute/method returns the private key object or bytes.
    public_names = [n for n in dir(keys) if not n.startswith("_")]
    for name in public_names:
        attr = getattr(keys, name)
        if callable(attr):
            continue
        assert not isinstance(attr, Ed25519PrivateKey)
    # Signing works (proves the private key is held internally) without leaking.
    sig = keys.sign(b"hello")
    keys.public_key().verify(sig, b"hello")


def test_private_key_bytes_are_never_returned_by_any_public_method(tmp_path):
    """Belt-and-braces: no public method returns the private key (PEM or raw)."""
    keys = ensure_keypair(tmp_path / "agent.key")
    for name in [n for n in dir(keys) if not n.startswith("_")]:
        attr = getattr(keys, name)
        try:
            val = attr() if callable(attr) else attr
        except TypeError:
            continue  # method needs args (e.g. sign); not a key accessor
        if isinstance(val, (bytes, bytearray)):
            assert b"PRIVATE KEY" not in bytes(val)
        assert not isinstance(val, Ed25519PrivateKey)


def test_core_cannot_mint_the_agent_key(tmp_path, monkeypatch):
    """The agent key is local; nothing in a (core-signed) WU can set it.

    We feed a WU that tries to smuggle an attacker pubkey and assert the posted
    result still carries the LOCALLY-generated agent pubkey.
    """
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = ensure_keypair(tmp_path / "agent.key")
    # agent_pubkey is posted as base64 of the raw 32-byte public key.
    local_pub = keys.public_key_raw_b64()

    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier("benign", 0.1), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    attacker_key = Ed25519PrivateKey.generate()
    attacker_pub = base64.b64encode(
        attacker_key.public_key().public_bytes_raw()
    ).decode()
    # Smuggle the attacker pubkey INSIDE the (validly) core-signed WU, so the
    # core itself is trying to dictate the agent key. The agent must ignore it.
    wu = _signed_wu(priv, {
        "wu_id": "wu-x", "kind": "text", "payload": {"text": "hi"},
        "agent_pubkey": attacker_pub,
    })
    http = _FakeHttp(core_private_key=priv)
    out = client.process_wu(wu, http=http)
    assert out["agent_pubkey"] == local_pub
    assert out["agent_pubkey"] != attacker_pub


def test_private_key_file_permissions(tmp_path):
    key_path = tmp_path / "agent.key"
    ensure_keypair(key_path)
    mode = key_path.stat().st_mode & 0o777
    assert mode == 0o600


def test_state_dir_0700_and_key_0600(tmp_path):
    """N-L2: after ensure_keypair the state dir is 0700 and the key file 0600."""
    state = tmp_path / ".lustro-node-agent"
    key_path = state / "agent_ed25519.key"
    ensure_keypair(key_path)
    assert state.stat().st_mode & 0o777 == 0o700
    assert key_path.stat().st_mode & 0o777 == 0o600


def test_key_write_refuses_preexisting_symlink(tmp_path):
    """N-L2: O_NOFOLLOW|O_EXCL refuses to write the key through a pre-planted
    (dangling) symlink at the key path — a symlink-attack guard."""
    import os as _os

    state = tmp_path / ".lustro-node-agent"
    state.mkdir()
    key_path = state / "agent_ed25519.key"
    # Dangling symlink: exists() is False so ensure_keypair reaches os.open,
    # where O_NOFOLLOW must refuse to follow the link.
    _os.symlink(tmp_path / "elsewhere.key", key_path)
    with pytest.raises(OSError):
        ensure_keypair(key_path)
    # Nothing was written through the link.
    assert not (tmp_path / "elsewhere.key").exists()


def test_joblog_file_permissions(tmp_path):
    """N-L2: the joblog file is created 0600 and its dir 0700."""
    state = tmp_path / ".lustro-node-agent"
    jl = JobLog(state / "joblog.jsonl")
    jl.append({"event": "x"})
    assert state.stat().st_mode & 0o777 == 0o700
    assert jl.path.stat().st_mode & 0o777 == 0o600


# --- core_pin: rejects wrong pinned key / bad sig ---

def _make_core():
    """Return (private_key, base64-raw-public-key) — the raw form agents pin."""
    priv = Ed25519PrivateKey.generate()
    raw_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
    return priv, raw_b64


def test_core_sig_verifies_with_pinned_key():
    priv, pem = _make_core()
    wu = {"wu_id": "1", "kind": "text", "payload": {"text": "x"}, "core_pubkey_id": "lustro-core-key-v1"}
    sig = priv.sign(canonical_wu_bytes(wu))
    verify_wu_signature(
        canonical_wu_bytes(wu), sig, "lustro-core-key-v1",
        pinned_key_id="lustro-core-key-v1", pinned_public_key_b64=pem,
    )


def test_core_sig_rejects_wrong_key_id():
    priv, pem = _make_core()
    wu = {"wu_id": "1", "kind": "text", "payload": {"text": "x"}, "core_pubkey_id": "lustro-core-key-v1"}
    sig = priv.sign(canonical_wu_bytes(wu))
    with pytest.raises(CorePinError):
        verify_wu_signature(
            canonical_wu_bytes(wu), sig, "some-other-key",
            pinned_key_id="lustro-core-key-v1", pinned_public_key_b64=pem,
        )


def test_core_sig_rejects_wrong_signing_key():
    _, pem = _make_core()
    attacker = Ed25519PrivateKey.generate()
    wu = {"wu_id": "1", "kind": "text", "payload": {"text": "x"}, "core_pubkey_id": "lustro-core-key-v1"}
    sig = attacker.sign(canonical_wu_bytes(wu))
    with pytest.raises(CorePinError):
        verify_wu_signature(
            canonical_wu_bytes(wu), sig, "lustro-core-key-v1",
            pinned_key_id="lustro-core-key-v1", pinned_public_key_b64=pem,
        )


def test_core_sig_fails_closed_with_no_pinned_key():
    priv, _ = _make_core()
    wu = {"wu_id": "1", "kind": "text", "payload": {"text": "x"}, "core_pubkey_id": "lustro-core-key-v1"}
    sig = priv.sign(canonical_wu_bytes(wu))
    with pytest.raises(CorePinError):
        verify_wu_signature(
            canonical_wu_bytes(wu), sig, "lustro-core-key-v1",
            pinned_key_id="lustro-core-key-v1", pinned_public_key_b64="",
        )


def test_default_fails_closed_without_dev_flag_or_env(monkeypatch):
    """N-H1: with neither LUSTRO_NODE_AGENT_PINNED_KEY_B64 nor
    LUSTRO_NODE_AGENT_DEV set, a build trusts NO core key and rejects even a
    validly (dev-)signed WU — fail-closed, never fail-open on the dev key."""
    monkeypatch.delenv("LUSTRO_NODE_AGENT_PINNED_KEY_B64", raising=False)
    monkeypatch.delenv("LUSTRO_NODE_AGENT_DEV", raising=False)
    # The module constant must default empty when the dev flag is unset.
    monkeypatch.setattr(
        core_pin, "PINNED_CORE_PUBLIC_KEY_B64", core_pin._default_pinned_key_b64()
    )
    assert core_pin._effective_pinned_key() == ""

    priv, _ = _make_core()
    wu = {"wu_id": "1", "kind": "text", "payload": {"text": "x"},
          "core_pubkey_id": "lustro-core-key-v1"}
    sig = priv.sign(canonical_wu_bytes(wu))
    with pytest.raises(CorePinError):
        # No explicit pinned_public_key_b64 -> falls through to the (empty)
        # effective key -> fail closed.
        verify_wu_signature(canonical_wu_bytes(wu), sig, "lustro-core-key-v1")


def test_dev_flag_activates_baked_in_dev_key(monkeypatch):
    """N-H1: with LUSTRO_NODE_AGENT_DEV=1 (and no env override), the baked-in
    dev key becomes the effective pinned key and verifies a dev-signed WU.

    The dev *private* key is not in this public repo, so we pin a controlled
    keypair onto the dev-key slot to exercise the gating branch faithfully."""
    monkeypatch.delenv("LUSTRO_NODE_AGENT_PINNED_KEY_B64", raising=False)
    monkeypatch.setenv("LUSTRO_NODE_AGENT_DEV", "1")
    priv, raw_b64 = _make_core()
    monkeypatch.setattr(core_pin, "_DEV_CORE_PUBLIC_KEY_B64", raw_b64)
    monkeypatch.setattr(
        core_pin, "PINNED_CORE_PUBLIC_KEY_B64", core_pin._default_pinned_key_b64()
    )
    assert core_pin._effective_pinned_key() == raw_b64

    wu = {"wu_id": "1", "kind": "text", "payload": {"text": "x"},
          "core_pubkey_id": "lustro-core-key-v1"}
    sig = priv.sign(canonical_wu_bytes(wu))
    verify_wu_signature(canonical_wu_bytes(wu), sig, "lustro-core-key-v1")


# --- egress: refuses non-allowlisted host ---

def test_egress_allows_allowlisted_host():
    g = EgressGuard("https://edge.example.com")
    assert g.check("https://edge.example.com/v1/wu") == "https://edge.example.com/v1/wu"


def test_egress_refuses_other_host():
    g = EgressGuard("https://edge.example.com")
    with pytest.raises(EgressViolation):
        g.check("https://evil.example.com/steal")


def test_egress_refuses_scheme_mismatch():
    g = EgressGuard("https://edge.example.com")
    with pytest.raises(EgressViolation):
        g.check("http://edge.example.com/v1/wu")


# --- joblog: appends ---

def test_joblog_appends(tmp_path):
    jl = JobLog(tmp_path / "joblog.jsonl")
    jl.append({"event": "a", "wu_id": "1"})
    jl.append({"event": "b", "wu_id": "2"})
    rows = jl.read_all()
    assert len(rows) == 2
    assert rows[0]["event"] == "a"
    assert rows[1]["wu_id"] == "2"
    assert all("ts" in r for r in rows)


# --- client: full loop + anti-replay ---

def _agent_keys(tmp_path):
    return ensure_keypair(tmp_path / "agent.key")


def _assert_signed_pull(url, headers, keys, tenant="pl"):
    parsed = urlsplit(url)
    assert parsed.path == "/v1/wu"
    assert parsed.query == ""
    assert set(headers) == {
        "X-Lustro-Agent-Pubkey",
        "X-Lustro-Agent-Timestamp",
        "X-Lustro-Agent-Nonce",
        "X-Lustro-Agent-Signature",
        "X-Lustro-Agent-Tenant",
    }
    pub = keys.public_key_raw_b64()
    timestamp = int(headers["X-Lustro-Agent-Timestamp"])
    nonce = headers["X-Lustro-Agent-Nonce"]
    signature = base64.b64decode(
        headers["X-Lustro-Agent-Signature"], validate=True
    )
    assert headers["X-Lustro-Agent-Pubkey"] == pub
    assert headers["X-Lustro-Agent-Tenant"] == tenant
    assert len(nonce) == 32
    keys.public_key().verify(
        signature,
        canonical_pull_bytes(
            pub,
            timestamp,
            nonce,
            core_pin.pinned_core_public_key_sha256(),
            tenant,
        ),
    )


def _signed_wu(priv, wu):
    # core_pubkey_id is part of the signed canonical body, so set it BEFORE
    # signing (the core signs over {wu_id,kind,payload,core_pubkey_id}).
    wu = {**wu, "core_pubkey_id": "lustro-core-key-v1"}
    sig = priv.sign(canonical_wu_bytes(wu))
    return {**wu, "core_sig": base64.b64encode(sig).decode()}


def _signed_success_ack(core_private_key, url, result_body):
    wu_id = urlsplit(url).path.split("/")[-2]
    ack = {
        "accepted": True,
        "wu_id": wu_id,
        "authority": "authoritative-v1",
        "agent_pubkey": result_body["agent_pubkey"],
        "agent_sig": result_body["agent_sig"],
        "core_pubkey_id": "lustro-core-key-v1",
    }
    ack["core_sig"] = base64.b64encode(
        core_private_key.sign(canonical_success_ack_bytes(ack))
    ).decode()
    return ack


class _StreamCtx:
    """Minimal stand-in for the httpx.Client.stream() context manager.
    
    Security: Now implements the _Response protocol for proper validation.
    """

    def __init__(self, status_code, body_bytes):
        self.status_code = status_code
        self._body = body_bytes

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_bytes(self, chunk_size=None):
        """Yield body in chunks. Accepts chunk_size parameter for compatibility with httpx."""
        if chunk_size is None:
            yield self._body
        else:
            # Split body into chunks of chunk_size
            for i in range(0, len(self._body), chunk_size):
                yield self._body[i:i + chunk_size]
    
    def json(self):
        """Parse body as JSON for _Response protocol compatibility."""
        if not self._body:
            return None
        return json.loads(self._body.decode("utf-8"))
    
    def raise_for_status(self):
        """Raise exception for non-2xx status codes."""
        if self.status_code >= 400:
            raise httpx.HTTPError(f"HTTP {self.status_code}")
    
    def close(self):
        """Close the response."""
        pass


class _FakeHttp:
    def __init__(self, wu=None, post_response=None, core_private_key=None):
        self.posts = []
        self.gets = []
        self.pull_headers = []
        self._wu = wu
        self._post_response = post_response
        self._core_private_key = core_private_key

    def stream(self, method, url, *, headers=None):
        self.gets.append(url)
        self.pull_headers.append(headers)
        wu = self._wu
        if wu is None:
            return _StreamCtx(204, b"")
        return _StreamCtx(200, json.dumps(wu).encode())

    def get(self, url, *, headers=None):
        self.gets.append(url)
        self.pull_headers.append(headers)
        wu = self._wu
        if wu is None:
            return _StreamCtx(204, b"")
        return _StreamCtx(200, json.dumps(wu).encode())

    def post(self, url, json=None):
        self.posts.append((url, json))
        if self._post_response is not None:
            return self._post_response
        if self._core_private_key is None:
            return _FakePostResponse()
        return _FakePostResponse(
            body=_signed_success_ack(self._core_private_key, url, json)
        )

    def close(self):
        pass


class _FakePostResponse:
    """Simulates httpx response for POST requests."""

    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body or {}

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPError(f"HTTP {self.status_code}")

    def close(self):
        pass


class _FakeFetchResponse:
    """Simulates transport._FetchResponse for testing FetchBackend path."""
    def __init__(self, status_code, text):
        self.status_code = status_code
        self._text = text

    def json(self):
        if not self._text:
            return None
        return json.loads(self._text)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPError(f"HTTP {self.status_code}")

    def close(self):
        pass


class _FakeFetchBackend:
    """Simulates transport.FetchBackend for testing the non-streaming path."""

    def __init__(self, wu=None, core_private_key=None):
        self.posts = []
        self.gets = []
        self.pull_headers = []
        self._wu = wu
        self._core_private_key = core_private_key

    def get(self, url, *, headers=None):
        self.gets.append(url)
        self.pull_headers.append(headers)
        wu = self._wu
        if wu is None:
            return _FakeFetchResponse(204, "")
        return _FakeFetchResponse(200, json.dumps(wu))

    def post(self, url, json=None):
        self.posts.append((url, json))
        if self._core_private_key is None:
            return _FakeFetchResponse(200, "{}")
        ack = _signed_success_ack(self._core_private_key, url, json)
        return _FakeFetchResponse(200, json_dumps(ack))

    def close(self):
        pass


def test_full_loop_pull_verify_classify_sign_post(tmp_path, monkeypatch):
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient(
        "https://edge.example.com",
        StubClassifier("disinfo", 0.91),
        keys,
        jl,
        tenant="pl",
    )

    wu = _signed_wu(priv, {
        "wu_id": "wu-1", "kind": "text", "payload": {"text": "hi", "lang": "pl"},
    })
    http = _FakeHttp(wu=wu, core_private_key=priv)

    out = client.pull_and_process(http=http)

    # Authority comes from the signed acknowledgement; preview stays local.
    assert set(out) == {
        "labels", "score", "agent_pubkey", "agent_sig", "text_preview", "authority"
    }
    assert out["labels"] == ["disinfo"]
    assert out["score"] == 0.91
    assert out["authority"] == "authoritative-v1"
    # agent_pubkey is base64 of the raw 32-byte public key (core wire format).
    assert out["agent_pubkey"] == keys.public_key_raw_b64()

    # The agent signature verifies against the agent's local public key.
    signed_bytes = json.dumps(
        {"wu_id": "wu-1", "labels": out["labels"], "score": out["score"]},
        sort_keys=True, separators=(",", ":"),
    ).encode()
    pub: Ed25519PublicKey = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(out["agent_pubkey"])
    )
    pub.verify(base64.b64decode(out["agent_sig"]), signed_bytes)

    # Pulled + posted on the contract paths.
    assert len(http.gets) == 1
    _assert_signed_pull(http.gets[0], http.pull_headers[0], keys)
    assert http.posts[0][0] == "https://edge.example.com/v1/wu/wu-1/result"

    # Job log recorded the processed job.
    events = [r["event"] for r in jl.read_all()]
    assert "wu_processed" in events


def test_pull_returns_none_when_no_work(tmp_path, monkeypatch):
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    http = _FakeHttp(wu=None)  # 204 No Content
    assert client.pull_and_process(http=http) is None
    assert http.posts == []


def test_pull_with_fetch_backend_full_loop(tmp_path, monkeypatch):
    """Test that pull_and_process works with FetchBackend (WASM path)."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient(
        "https://edge.example.com",
        StubClassifier("benign", 0.1),
        keys,
        jl,
        tenant="pl",
    )

    wu = _signed_wu(priv, {
        "wu_id": "wu-fetch-1", "kind": "text", "payload": {"text": "hello"},
    })
    http = _FakeFetchBackend(wu=wu, core_private_key=priv)

    out = client.pull_and_process(http=http)

    assert set(out) == {
        "labels", "score", "agent_pubkey", "agent_sig", "text_preview", "authority"
    }
    assert out["labels"] == ["benign"]
    assert out["score"] == 0.1
    assert out["authority"] == "authoritative-v1"
    assert out["agent_pubkey"] == keys.public_key_raw_b64()
    assert len(http.gets) == 1
    _assert_signed_pull(http.gets[0], http.pull_headers[0], keys)
    assert http.posts[0][0] == "https://edge.example.com/v1/wu/wu-fetch-1/result"


def test_pull_with_fetch_backend_no_work(tmp_path, monkeypatch):
    """Test that pull_and_process returns None with FetchBackend when no work (204)."""
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    http = _FakeFetchBackend(wu=None)  # 204 No Content
    assert client.pull_and_process(http=http) is None
    assert http.posts == []


def test_fetchbackend_oversized_response_is_rejected(tmp_path, monkeypatch):
    """Test that FetchBackend path rejects oversized responses."""
    from node_agent.client import MAX_WU_RESPONSE_BYTES, CorePinError
    
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    
    huge_text = "a" * (MAX_WU_RESPONSE_BYTES + 1)
    http = _FakeFetchBackend(wu=None)
    http.get = lambda url, *, headers=None: _FakeFetchResponse(200, huge_text)
    
    with pytest.raises(CorePinError, match="work unit response too large"):
        client.pull_and_process(http=http)


def test_fetchbackend_exactly_max_size_response(tmp_path, monkeypatch):
    """Test that response exactly at MAX_WU_RESPONSE_BYTES is accepted (size-wise)."""
    from node_agent.client import MAX_WU_RESPONSE_BYTES
    
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    
    exact_text = "a" * MAX_WU_RESPONSE_BYTES
    http = _FakeFetchBackend(wu=None)
    http.get = lambda url, *, headers=None: _FakeFetchResponse(200, exact_text)
    
    with pytest.raises(CorePinError, match="not valid JSON"):
        client.pull_and_process(http=http)


def test_fetchbackend_unicode_byte_counting(tmp_path, monkeypatch):
    """Test that FetchBackend correctly counts UTF-8 bytes, not characters."""
    from node_agent.client import MAX_WU_RESPONSE_BYTES, CorePinError
    
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    
    payload = {"wu_id": "test", "kind": "text", "payload": {"text": "a" * (MAX_WU_RESPONSE_BYTES - 50) + "café"}}
    json_text = json.dumps(payload)
    assert len(json_text.encode('utf-8')) > MAX_WU_RESPONSE_BYTES, "Test setup needs adjustment"
    
    http = _FakeFetchBackend(wu=None)
    http.get = lambda url, *, headers=None: _FakeFetchResponse(200, json_text)
    
    with pytest.raises(CorePinError, match="work unit response too large"):
        client.pull_and_process(http=http)


def test_anti_replay_rejects_repeated_wu_id(tmp_path, monkeypatch):
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)

    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier("bad", 0.9), keys, jl
    )

    wu = _signed_wu(priv, {
        "wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"},
    })
    http = _FakeHttp(core_private_key=priv)

    out = client.process_wu(wu, http=http)
    assert out["labels"] == ["bad"]
    assert len(http.posts) == 1

    with pytest.raises(ReplayError):
        client.process_wu(wu, http=http)

    events = [r["event"] for r in jl.read_all()]
    assert "replay_rejected" in events


def test_anti_replay_rejects_repeated_nonce(tmp_path, monkeypatch):
    """If a WU carries an explicit nonce, a repeated nonce is also rejected
    even when the wu_id differs (defence in depth)."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    http = _FakeHttp(core_private_key=priv)
    wu1 = _signed_wu(priv, {
        "wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"}, "nonce": "n1",
    })
    wu2 = _signed_wu(priv, {
        "wu_id": "wu-2", "kind": "text", "payload": {"text": "hi"}, "nonce": "n1",
    })
    client.process_wu(wu1, http=http)
    with pytest.raises(ReplayError):
        client.process_wu(wu2, http=http)


def test_anti_replay_persists_across_restart(tmp_path, monkeypatch):
    """N-M1: a wu_id processed by one client is rejected by a FRESH client on
    the same seen_path — the cross-restart replay the in-memory set misses."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    seen_path = tmp_path / "seen.jsonl"
    wu = _signed_wu(priv, {"wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"}})

    client_a = NodeAgentClient(
        "https://edge.example.com", StubClassifier("bad", 0.9), keys,
        JobLog(tmp_path / "a.jsonl"), seen_path=seen_path,
    )
    out = client_a.process_wu(wu, http=_FakeHttp(core_private_key=priv))
    assert out["labels"] == ["bad"]
    assert seen_path.exists()

    # A brand-new client (process restart) with no in-memory state, same store.
    client_b = NodeAgentClient(
        "https://edge.example.com", StubClassifier("bad", 0.9), keys,
        JobLog(tmp_path / "b.jsonl"), seen_path=seen_path,
    )
    with pytest.raises(ReplayError):
        client_b.process_wu(wu, http=_FakeHttp())


def test_anti_replay_persists_nonce_across_restart(tmp_path, monkeypatch):
    """N-M1: an explicit nonce is also persisted and blocks a restart replay."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    seen_path = tmp_path / "seen.jsonl"
    wu1 = _signed_wu(priv, {
        "wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"}, "nonce": "n1",
    })
    wu2 = _signed_wu(priv, {
        "wu_id": "wu-2", "kind": "text", "payload": {"text": "hi"}, "nonce": "n1",
    })
    client_a = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "a.jsonl"), seen_path=seen_path,
    )
    client_a.process_wu(wu1, http=_FakeHttp(core_private_key=priv))

    client_b = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "b.jsonl"), seen_path=seen_path,
    )
    with pytest.raises(ReplayError):
        client_b.process_wu(wu2, http=_FakeHttp())


def test_seen_store_permissions(tmp_path, monkeypatch):
    """N-M1: the seen store dir is 0700 and the file 0600."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    seen_dir = tmp_path / "state"
    seen_path = seen_dir / "seen.jsonl"
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier("bad", 0.9), keys,
        JobLog(tmp_path / "a.jsonl"), seen_path=seen_path,
    )
    client.process_wu(
        _signed_wu(priv, {"wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"}}),
        http=_FakeHttp(core_private_key=priv),
    )
    assert seen_dir.stat().st_mode & 0o777 == 0o700
    assert seen_path.stat().st_mode & 0o777 == 0o600


def test_client_rejects_unsigned_wu(tmp_path, monkeypatch):
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "joblog.jsonl"),
    )
    attacker = Ed25519PrivateKey.generate()
    base = {
        "wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"},
        "core_pubkey_id": "lustro-core-key-v1",
    }
    wu = {
        **base,
        "core_sig": base64.b64encode(
            attacker.sign(canonical_wu_bytes(base))
        ).decode(),
    }
    with pytest.raises(CorePinError):
        client.process_wu(wu, http=_FakeHttp())


def test_oversized_wu_text_is_truncated_before_classify(tmp_path, monkeypatch):
    """N-M2: a 1 MB `text` field is capped at MAX_WU_TEXT_LEN before it ever
    reaches the classifier, and process_wu still completes."""
    from node_agent.client import MAX_WU_TEXT_LEN

    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)

    seen_text = {}

    class _CapturingClassifier:
        def classify(self, text, lang=None):
            seen_text["len"] = len(text)
            return StubClassifier("bad", 0.9).classify(text, lang)

    client = NodeAgentClient(
        "https://edge.example.com", _CapturingClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"), seen_path=tmp_path / "seen.jsonl",
    )
    big = "x" * (1024 * 1024)
    wu = _signed_wu(priv, {"wu_id": "wu-big", "kind": "text", "payload": {"text": big}})

    out = client.process_wu(wu, http=_FakeHttp(core_private_key=priv))

    assert out["labels"] == ["bad"]
    assert seen_text["len"] == MAX_WU_TEXT_LEN
    assert seen_text["len"] < len(big)


def test_oversized_response_refused_before_parse(tmp_path, monkeypatch):
    """N-M2: an edge response whose actual streamed body exceeds the cap is
    refused before json.loads() is called, so a hostile edge can't OOM the
    volunteer — regardless of whether it declares an (untrustworthy, and
    here deliberately absent) Content-Length header."""
    from node_agent.client import MAX_WU_RESPONSE_BYTES

    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"), seen_path=tmp_path / "seen.jsonl",
    )

    class _HugeStreamCtx:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def iter_bytes(self, chunk_size=None):
            # Stream real bytes over the cap, in chunks, with NO
            # Content-Length declared anywhere — this is exactly the
            # chunked-transfer bypass that a naive header-only check misses.
            # Use provided chunk_size or default to 65536
            size = chunk_size if chunk_size is not None else 65536
            chunk = b"a" * size
            sent = 0
            while sent <= MAX_WU_RESPONSE_BYTES:
                sent += len(chunk)
                yield chunk
        
        def json(self):
            # Not used in streaming tests
            return {}
        
        def raise_for_status(self):
            pass
        
        def close(self):
            pass

    class _HugeHttp:
        def get(self, url, *, headers=None):
            raise RuntimeError("_HugeHttp should use stream(), not get()")
        
        def post(self, url, json=None):
            raise RuntimeError("_HugeHttp should use stream(), not post()")

        def stream(self, method, url, *, headers=None):
            return _HugeStreamCtx()

        def close(self):
            pass

    http = _HugeHttp()
    with pytest.raises(CorePinError):
        client.pull_and_process(http=http)


def test_client_egress_bound_to_edge(tmp_path):
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)
    assert client._edge == "https://edge.example.com"


def test_missing_core_sig_is_rejected_not_crash(tmp_path, monkeypatch):
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"),
    )
    wu = {"wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"},
          "core_pubkey_id": "lustro-core-key-v1"}  # no core_sig
    with pytest.raises(CorePinError):
        client.process_wu(wu, http=_FakeHttp())


def test_malformed_core_sig_is_rejected_not_crash(tmp_path, monkeypatch):
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"),
    )
    wu = {"wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"},
          "core_pubkey_id": "lustro-core-key-v1", "core_sig": "!!!not-base64!!!"}
    with pytest.raises(CorePinError):
        client.process_wu(wu, http=_FakeHttp())


def test_missing_wu_id_is_rejected(tmp_path, monkeypatch):
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"),
    )
    # No wu_id: process_wu must reject it up front (before signature checks),
    # so we don't (and can't) compute a canonical signature over it.
    wu = {
        "kind": "text", "payload": {"text": "hi"},
        "core_pubkey_id": "lustro-core-key-v1", "core_sig": "",
    }
    with pytest.raises(CorePinError):
        client.process_wu(wu, http=_FakeHttp())


def test_edge_returning_json_list_is_rejected_not_crash(tmp_path, monkeypatch):
    """N-L1: a JSON list (not object) from the edge rejects cleanly."""
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"), seen_path=tmp_path / "seen.jsonl",
    )
    http = _FakeHttp(wu=[])  # edge returns a JSON array
    with pytest.raises(CorePinError):
        client.pull_and_process(http=http)


def test_wu_missing_kind_is_rejected_not_crash(tmp_path, monkeypatch):
    """N-L1: a WU missing a signed field (kind) rejects with CorePinError, not
    a KeyError from canonical_wu_bytes."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"), seen_path=tmp_path / "seen.jsonl",
    )
    # Valid wu_id + core_sig present, but no `kind`: canonical_wu_bytes would
    # KeyError without the up-front field check.
    wu = {
        "wu_id": "wu-1", "payload": {"text": "hi"},
        "core_pubkey_id": "lustro-core-key-v1", "core_sig": "",
    }
    with pytest.raises(CorePinError):
        client.process_wu(wu, http=_FakeHttp())


def test_wu_not_a_dict_is_rejected_not_crash(tmp_path, monkeypatch):
    """N-L1: process_wu on a non-dict raises CorePinError, not AttributeError."""
    _, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier(), keys,
        JobLog(tmp_path / "j.jsonl"), seen_path=tmp_path / "seen.jsonl",
    )
    with pytest.raises(CorePinError):
        client.process_wu(["not", "a", "dict"], http=_FakeHttp())


def test_wu_not_marked_seen_when_post_fails(tmp_path, monkeypatch):
    """A transient POST failure must NOT consume the WU: a later retry succeeds."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier("bad", 0.9), keys,
        JobLog(tmp_path / "j.jsonl"),
    )
    wu = _signed_wu(priv, {"wu_id": "wu-1", "kind": "text", "payload": {"text": "hi"}})

    class _FailingHttp:
        def __init__(self):
            self.calls = 0

        def get(self, url):
            raise RuntimeError("edge 500 / network blip")
        
        def post(self, url, json=None):
            self.calls += 1
            raise RuntimeError("edge 500 / network blip")

        def close(self):
            pass

    failing = _FailingHttp()
    with pytest.raises(RuntimeError):
        client.process_wu(wu, http=failing)

    # The WU was not consumed; a retry on a healthy connection now succeeds.
    ok = _FakeHttp(core_private_key=priv)
    out = client.process_wu(wu, http=ok)
    assert out["labels"] == ["bad"]
    assert len(ok.posts) == 1


def test_pending_result_survives_restart_and_precedes_next_pull(tmp_path, monkeypatch):
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    joblog_path = tmp_path / "joblog.jsonl"
    seen_path = tmp_path / "seen.jsonl"

    class _CountingClassifier:
        calls = 0

        def classify(self, _text, _language):
            self.calls += 1
            return type("Result", (), {"label": "bad", "score": 0.9})()

    classifier = _CountingClassifier()
    wu = _signed_wu(
        priv, {"wu_id": "wu-pending", "kind": "text", "payload": {"text": "hi"}}
    )
    client = NodeAgentClient(
        "https://edge.example.com",
        classifier,
        keys,
        JobLog(joblog_path),
        seen_path=seen_path,
    )

    class _FailingHttp:
        def __init__(self):
            self.posts = []

        def get(self, _url):
            raise AssertionError("unexpected GET")

        def post(self, url, json=None):
            self.posts.append((url, json))
            raise RuntimeError("result response lost")

        def close(self):
            pass

    first_http = _FailingHttp()
    with pytest.raises(RuntimeError, match="result response lost"):
        client.process_wu(wu, http=first_http)

    pending = next(
        row for row in JobLog(joblog_path).read_all()
        if row.get("event") == "wu_result_pending"
    )
    result_body = pending["result_body"]
    assert classifier.calls == 1

    restarted = NodeAgentClient(
        "https://edge.example.com",
        classifier,
        _agent_keys(tmp_path),
        JobLog(joblog_path),
        seen_path=seen_path,
    )
    retry_http = _FakeHttp(core_private_key=priv)
    out = restarted.pull_and_process(http=retry_http)

    assert classifier.calls == 1
    assert retry_http.gets == []
    assert retry_http.posts == [
        (f"https://edge.example.com/v1/wu/wu-pending/result", result_body)
    ]
    assert first_http.posts[0][1] == result_body
    assert out["agent_sig"] == result_body["agent_sig"]
    assert "wu-pending" in restarted._seen_wu_ids
    events = [row["event"] for row in JobLog(joblog_path).read_all()]
    assert events.count("wu_result_pending") == 1
    assert events.count("wu_result_acked") == 1



@pytest.mark.parametrize("status_code", [404, 409])
def test_unsigned_settle_4xx_clears_pending_result(tmp_path, monkeypatch, status_code):
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    joblog_path = tmp_path / "joblog.jsonl"
    seen_path = tmp_path / "seen.jsonl"
    wu = _signed_wu(
        priv, {"wu_id": "wu-dup", "kind": "text", "payload": {"text": "hi"}}
    )
    client = NodeAgentClient(
        "https://edge.example.com",
        StubClassifier(),
        keys,
        JobLog(joblog_path),
        seen_path=seen_path,
    )

    class _LostResponseHttp:
        def get(self, _url):
            raise AssertionError("unexpected GET")

        def post(self, _url, json=None):
            raise RuntimeError("result response lost")

        def close(self):
            pass

    with pytest.raises(RuntimeError, match="result response lost"):
        client.process_wu(wu, http=_LostResponseHttp())
    pending = client._pending_result()
    assert pending is not None
    result_body = pending["result_body"]

    retry_http = _FakeHttp(
        post_response=_FakePostResponse(
            status_code=status_code, body={"detail": "wu no longer available"}
        )
    )
    out = client.pull_and_process(http=retry_http)

    assert retry_http.gets == []
    assert retry_http.posts == [
        ("https://edge.example.com/v1/wu/wu-dup/result", result_body)
    ]
    assert out["authority"] == f"settled-{status_code}"
    assert out["agent_sig"] == result_body["agent_sig"]
    assert "wu-dup" in client._seen_wu_ids
    assert client._pending_result() is None
    events = [row["event"] for row in JobLog(joblog_path).read_all()]
    assert events.count("wu_result_settled") == 1


@pytest.mark.parametrize(
    ("disposition", "status_code"),
    [("source_version_changed", 409), ("lease_not_owned", 403)],
)
def test_signed_terminal_result_clears_pending_result(
    tmp_path, monkeypatch, disposition, status_code
):
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    joblog_path = tmp_path / "joblog.jsonl"
    client = NodeAgentClient(
        "https://edge.example.com",
        StubClassifier("bad", 0.9),
        keys,
        JobLog(joblog_path),
        seen_path=tmp_path / "seen.jsonl",
    )
    wu = _signed_wu(
        priv,
        {"wu_id": "wu-terminal", "kind": "text", "payload": {"text": "hi"}},
    )

    class _LostResponseHttp:
        def get(self, _url):
            raise AssertionError("unexpected GET")

        def post(self, _url, json=None):
            raise RuntimeError("result response lost")

        def close(self):
            pass

    with pytest.raises(RuntimeError, match="response lost"):
        client.process_wu(wu, http=_LostResponseHttp())
    pending = client._pending_result()
    result_body = pending["result_body"]
    receipt = {
        "terminal": True,
        "disposition": disposition,
        "wu_id": "wu-terminal",
        "agent_pubkey": result_body["agent_pubkey"],
        "agent_sig": result_body["agent_sig"],
        "core_pubkey_id": "lustro-core-key-v1",
    }
    receipt["core_sig"] = base64.b64encode(
        priv.sign(canonical_terminal_bytes(receipt))
    ).decode()

    retry_http = _FakeHttp(
        post_response=_FakePostResponse(status_code=status_code, body=receipt)
    )
    outcome = client.pull_and_process(http=retry_http)

    assert outcome == {
        "terminal": True,
        "wu_id": "wu-terminal",
        "disposition": disposition,
    }
    assert retry_http.gets == []
    assert client._pending_result() is None
    assert "wu-terminal" in client._seen_wu_ids
    events = [row["event"] for row in JobLog(joblog_path).read_all()]
    assert events.count("wu_result_terminal") == 1

def test_non_2xx_result_leaves_wu_unseen(tmp_path, monkeypatch):
    """A 5xx response from /result must raise and leave the WU eligible for retry."""
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    client = NodeAgentClient(
        "https://edge.example.com", StubClassifier("bad", 0.9), keys,
        JobLog(tmp_path / "j.jsonl"),
    )
    wu = _signed_wu(priv, {"wu_id": "wu-500", "kind": "text", "payload": {"text": "hi"}})

    class _Http500:
        def get(self, url):
            req = httpx.Request("GET", url)
            return httpx.Response(500, request=req)
        
        def post(self, url, json=None):
            req = httpx.Request("POST", url)
            return httpx.Response(500, request=req)

        def close(self):
            pass

    with pytest.raises(httpx.HTTPStatusError):
        client.process_wu(wu, http=_Http500())

    assert "wu-500" not in client._seen_wu_ids


def test_participant_token_syncs_accepted_work_to_dashboard(tmp_path, monkeypatch):
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    joblog = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient(
        "https://edge.example.com",
        StubClassifier("benign", 0.1),
        keys,
        joblog,
        participant_token="participant-token",
    )
    wu = _signed_wu(
        priv,
        {"wu_id": "wu-attributed", "kind": "text", "payload": {"text": "hi"}},
    )

    class _ActivityHttp:
        def __init__(self):
            self.posts = []

        def get(self, url):
            raise RuntimeError("_ActivityHttp: get not implemented")
        
        def post(self, url, json=None, headers=None):
            self.posts.append((url, json, headers))
            request = httpx.Request("POST", url)
            if url.endswith("/result"):
                ack = _signed_success_ack(priv, url, json)
                return httpx.Response(200, json=ack, request=request)
            return httpx.Response(201, request=request)

        def close(self):
            pass

    http = _ActivityHttp()
    client.process_wu(wu, http=http)

    assert len(http.posts) == 2
    activity_url, activity_body, activity_headers = http.posts[1]
    assert activity_url == "https://edge.example.com/elfik/node/activity"
    assert activity_body == {
        "wu_id": "wu-attributed",
        "agent_pubkey": keys.public_key_raw_b64(),
    }
    assert activity_headers == {"Authorization": "Bearer participant-token"}
    assert "activity_synced" in [row["event"] for row in joblog.read_all()]


def test_activity_sync_failure_does_not_retry_consumed_work_unit(
    tmp_path, monkeypatch
):
    priv, pem = _make_core()
    monkeypatch.setattr(core_pin, "PINNED_CORE_PUBLIC_KEY_B64", pem)
    keys = _agent_keys(tmp_path)
    joblog = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient(
        "https://edge.example.com",
        StubClassifier("benign", 0.1),
        keys,
        joblog,
        participant_token="participant-token",
    )
    wu = _signed_wu(
        priv,
        {"wu_id": "wu-sync-fails", "kind": "text", "payload": {"text": "hi"}},
    )

    class _ActivityFails:
        def __init__(self):
            self.calls = 0

        def get(self, url):
            raise RuntimeError("_ActivityFails: get not implemented")
        
        def post(self, url, json=None, headers=None):
            self.calls += 1
            request = httpx.Request("POST", url)
            if url.endswith("/result"):
                ack = _signed_success_ack(priv, url, json)
                return httpx.Response(200, json=ack, request=request)
            return httpx.Response(503, request=request)

        def close(self):
            pass

    out = client.process_wu(wu, http=_ActivityFails())

    assert out["labels"] == ["benign"]
    assert "wu-sync-fails" in client._seen_wu_ids
    assert "activity_sync_failed" in [row["event"] for row in joblog.read_all()]


# --- register_agent ---

def test_register_agent_on_first_run(tmp_path):
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    class _RegisterHttp:
        def get(self, url):
            class _R:
                status_code = 200

                @staticmethod
                def raise_for_status():
                    pass

                @staticmethod
                def json():
                    return {"nonce": "test-nonce-on-first-run"}

            return _R()

        def post(self, url, json=None):
            class _R:
                status_code = 200

                @staticmethod
                def raise_for_status():
                    pass

            return _R()

        def close(self):
            pass

    client.register_agent(http=_RegisterHttp())

    events = [r["event"] for r in jl.read_all()]
    assert "agent_registered" in events
    registered_rows = [r for r in jl.read_all() if r["event"] == "agent_registered"]
    assert registered_rows[0]["agent_pubkey"] == keys.public_key_raw_b64()


def test_register_agent_non_2xx_raises(tmp_path):
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    class _Register500Http:
        def get(self, url):
            class _R:
                status_code = 200

                @staticmethod
                def raise_for_status():
                    pass

                @staticmethod
                def json():
                    return {"nonce": "n"}

            return _R()

        def post(self, url, json=None):
            req = httpx.Request("POST", url)
            return httpx.Response(500, request=req)

        def close(self):
            pass

    with pytest.raises(httpx.HTTPStatusError):
        client.register_agent(http=_Register500Http())

    events = [r["event"] for r in jl.read_all()]
    assert "agent_registered" not in events


class _CapturingHttp:
    """Records the JSON body of the register POST so tests can assert what the
    agent actually sent to the edge. Serves a nonce on GET /agent-nonce."""

    def __init__(self, nonce: str = "server-issued-nonce-1"):
        self.sent_json = None
        self.gets = []
        self._nonce = nonce

    def get(self, url):
        self.gets.append(url)
        nonce = self._nonce

        class _R:
            status_code = 200

            @staticmethod
            def raise_for_status():
                pass

            @staticmethod
            def json():
                return {"nonce": nonce}

        return _R()

    def post(self, url, json=None):
        self.sent_json = json

        class _R:
            status_code = 200

            @staticmethod
            def raise_for_status():
                pass

        return _R()

    def close(self):
        pass


def test_register_agent_sends_invite_token_when_provided(tmp_path):
    # N3: a production core gates registration behind an invite token; the
    # agent must forward it in the register body and must NOT fetch a nonce.
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)
    http = _CapturingHttp()

    client.register_agent(http=http, invite_token="invite-001:deadbeef")

    assert http.sent_json["agent_pubkey"] == keys.public_key_raw_b64()
    assert http.sent_json["invite_token"] == "invite-001:deadbeef"
    assert "agent_nonce" not in http.sent_json
    assert http.gets == []


def test_register_agent_without_invite_never_uses_nonce_by_default(tmp_path):
    # The CLI must fail closed without an invite. It used to fetch a browser
    # nonce here, which turned the public WASM enrollment path into an invite
    # bypass for any CLI client.
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)
    http = _CapturingHttp(nonce="nonce-abc")

    client.register_agent(http=http)

    assert "invite_token" not in http.sent_json
    assert "agent_nonce" not in http.sent_json
    assert http.gets == []


def test_register_agent_uses_nonce_only_for_explicit_browser_flow(tmp_path):
    # LE-2: the public WASM node opts in explicitly; it round-trips
    # GET /agent-nonce and presents the server-issued nonce.
    keys = _agent_keys(tmp_path)
    jl = JobLog(tmp_path / "joblog.jsonl")
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)
    http = _CapturingHttp(nonce="nonce-abc")

    client.register_agent(http=http, allow_nonce=True)

    assert "invite_token" not in http.sent_json
    assert http.sent_json["agent_nonce"] == "nonce-abc"
    assert any(u.endswith("/v1/wu/agent-nonce") for u in http.gets)


# --- _ship_logs tests (Phase 1) ---


def _make_joblog_with_entries(tmp_path):
    """Create a joblog with entries containing text_preview and _parse_error.raw."""
    jl = JobLog(tmp_path / "joblog.jsonl")
    jl.append({"event": "wu_processed", "wu_id": "wu-1", "labels": ["disinfo"], "score": 0.9, "text_preview": "First 200 chars of scraped content", "result_body": {"agent_sig": "sensitive-signature"}})
    jl.append({"event": "wu_processed", "wu_id": "wu-2", "labels": ["benign"], "score": 0.1, "text_preview": "Another scraped post preview"})
    jl.append({"event": "_parse_error", "raw": "<html>adversary controlled content</html>"})
    return jl


class _ShipHttpCapturing:
    """Captures POST calls to /v1/wu/node-logs."""
    def __init__(self):
        self.posts = []
        self.next_status = 202

    def get(self, url):
        raise RuntimeError("_ShipHttpCapturing: get not implemented")

    def post(self, url, json=None):
        self.posts.append((url, json))

        class _R:
            status_code = 202

            @staticmethod
            def raise_for_status():
                pass

        return _R()

    def close(self):
        pass


class _ShipHttp4xx:
    """Simulates a 4xx rejection from the edge."""
    def get(self, url):
        raise RuntimeError("_ShipHttp4xx: get not implemented")
    
    def post(self, url, json=None):
        req = httpx.Request("POST", url)
        return httpx.Response(403, request=req)

    def close(self):
        pass


class _ShipHttpTransportError:
    """Simulates a transport error (connection refused)."""
    def get(self, url):
        raise httpx.ConnectError("Connection refused")
    
    def post(self, url, json=None):
        raise httpx.ConnectError("Connection refused")

    def close(self):
        pass


def test_ship_logs_signs_batch_and_strips_content(tmp_path, monkeypatch):
    """_ship_logs signs batch_bytes, strips text_preview and _parse_error.raw before serializing."""
    keys = _agent_keys(tmp_path)
    jl = _make_joblog_with_entries(tmp_path)
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    # Set up offset so we ship from start
    offset_dir = tmp_path / ".lustro-node-agent"
    offset_dir.mkdir(parents=True, exist_ok=True)
    offset_file = offset_dir / "shipped.offset"
    offset_file.write_text("0")

    http = _ShipHttpCapturing()
    client._ship_logs(http=http, shipped_path=offset_file)

    assert len(http.posts) == 1
    url, body = http.posts[0]
    assert "/v1/wu/node-logs" in url

    # Body contains agent_pubkey, agent_sig, batch_bytes
    assert "agent_pubkey" in body
    assert "agent_sig" in body
    assert "batch_bytes" in body

    # Decode batch_bytes to verify content stripping
    import base64
    batch_json = json.loads(base64.b64decode(body["batch_bytes"]))

    # Verify scraped content and signatures are stripped recursively.
    for entry in batch_json:
        assert "text_preview" not in entry
        assert "agent_sig" not in entry
        result_body = entry.get("result_body")
        if isinstance(result_body, dict):
            assert "agent_sig" not in result_body

    # Verify _parse_error.raw is stripped
    for entry in batch_json:
        if entry.get("event") == "_parse_error":
            assert "raw" not in entry

    # Verify signature is valid over batch_bytes
    pub: Ed25519PublicKey = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(body["agent_pubkey"])
    )
    pub.verify(base64.b64decode(body["agent_sig"]), base64.b64decode(body["batch_bytes"]))


def test_ship_logs_advances_cursor_on_success(tmp_path):
    """_ship_logs advances the cursor after successful POST."""
    keys = _agent_keys(tmp_path)
    jl = _make_joblog_with_entries(tmp_path)
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    offset_dir = tmp_path / ".lustro-node-agent"
    offset_dir.mkdir(parents=True, exist_ok=True)
    offset_file = offset_dir / "shipped.offset"
    offset_file.write_text("0")

    http = _ShipHttpCapturing()
    client._ship_logs(http=http, shipped_path=offset_file)

    # Cursor should have advanced past all entries
    new_offset = int(offset_file.read_text())
    assert new_offset > 0


def test_ship_logs_gaps_cursor_on_4xx(tmp_path):
    """_ship_logs gaps the cursor (advances past batch) on 4xx rejection."""
    keys = _agent_keys(tmp_path)
    jl = _make_joblog_with_entries(tmp_path)
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    offset_dir = tmp_path / ".lustro-node-agent"
    offset_dir.mkdir(parents=True, exist_ok=True)
    offset_file = offset_dir / "shipped.offset"
    offset_file.write_text("0")

    http = _ShipHttp4xx()
    client._ship_logs(http=http, shipped_path=offset_file)

    # Cursor should have advanced past the failed batch (gap)
    new_offset = int(offset_file.read_text())
    assert new_offset > 0


def test_ship_logs_does_not_advance_cursor_on_transport_error(tmp_path):
    """_ship_logs does NOT advance cursor on transport error."""
    keys = _agent_keys(tmp_path)
    jl = _make_joblog_with_entries(tmp_path)
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    offset_dir = tmp_path / ".lustro-node-agent"
    offset_dir.mkdir(parents=True, exist_ok=True)
    offset_file = offset_dir / "shipped.offset"
    offset_file.write_text("0")

    http = _ShipHttpTransportError()
    client._ship_logs(http=http, shipped_path=offset_file)

    # Cursor should NOT have advanced
    new_offset = int(offset_file.read_text())
    assert new_offset == 0


def test_ship_logs_canonical_json_format(tmp_path):
    """_ship_logs uses canonical JSON: sort_keys, compact separators, ensure_ascii=False."""
    keys = _agent_keys(tmp_path)
    jl = _make_joblog_with_entries(tmp_path)
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    offset_dir = tmp_path / ".lustro-node-agent"
    offset_dir.mkdir(parents=True, exist_ok=True)
    offset_file = offset_dir / "shipped.offset"
    offset_file.write_text("0")

    http = _ShipHttpCapturing()
    client._ship_logs(http=http, shipped_path=offset_file)

    _, body = http.posts[0]
    batch_json = json.loads(base64.b64decode(body["batch_bytes"]))

    # Re-serialize canonically and verify byte-for-byte match
    expected_bytes = json.dumps(batch_json, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    actual_bytes = base64.b64decode(body["batch_bytes"])
    assert actual_bytes == expected_bytes


def test_ship_logs_best_effort_never_raises(tmp_path):
    """_ship_logs never raises — failures are logged to joblog."""
    keys = _agent_keys(tmp_path)
    jl = _make_joblog_with_entries(tmp_path)
    client = NodeAgentClient("https://edge.example.com", StubClassifier(), keys, jl)

    offset_dir = tmp_path / ".lustro-node-agent"
    offset_dir.mkdir(parents=True, exist_ok=True)
    offset_file = offset_dir / "shipped.offset"
    offset_file.write_text("0")

    # This should not raise even though transport fails
    client._ship_logs(http=_ShipHttpTransportError(), shipped_path=offset_file)

    # Check joblog for failure entry
    events = [r["event"] for r in jl.read_all()]
    assert "ship_logs_failed" in events
