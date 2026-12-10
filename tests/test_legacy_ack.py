"""Legacy (unsigned) Core acknowledgement compatibility.

The deployed Core answers a result POST with ``{"accepted": true, "wu_id": ...}``
instead of the signed receipt the agent prefers. Before this, the agent raised
"Core success acknowledgement is invalid" on a response the Core had already
accepted, so every volunteer tick exited 1 and the stored result was replayed
until the Core settled it with a 404/409.

The legacy shape is accepted ONLY when it names the submitted work unit; the
signed shape stays the preferred and fully verified path.
"""

from node_agent.classifier import StubClassifier
from node_agent.client import LEGACY_UNSIGNED_ACK_AUTHORITY, NodeAgentClient
from node_agent.joblog import JobLog
from node_agent.keys import ensure_keypair


class _Resp:
    def __init__(self, body, status_code=200):
        self._body = body
        self.status_code = status_code

    def json(self):
        return self._body


def _client(tmp_path):
    keys = ensure_keypair(tmp_path / "agent.key")
    return NodeAgentClient(
        "https://edge.example.com",
        StubClassifier("factual", 0.2),
        keys,
        JobLog(tmp_path / "joblog.jsonl"),
    ), keys


def _result_body(keys):
    return {
        "labels": ["factual"],
        "score": 0.2,
        "agent_pubkey": keys.public_key_raw_b64(),
        "agent_sig": "c2ln",
    }


def test_legacy_ack_is_accepted_and_labelled(tmp_path):
    client, keys = _client(tmp_path)
    ack = client._accept_success_ack(
        _Resp({"accepted": True, "wu_id": "wu-1"}),
        {"wu_id": "wu-1"},
        _result_body(keys),
    )
    assert ack == {"authority": LEGACY_UNSIGNED_ACK_AUTHORITY}


def test_legacy_ack_for_another_work_unit_is_rejected(tmp_path):
    client, keys = _client(tmp_path)
    assert (
        client._accept_success_ack(
            _Resp({"accepted": True, "wu_id": "wu-other"}),
            {"wu_id": "wu-1"},
            _result_body(keys),
        )
        is None
    )


def test_unrecognised_ack_body_is_rejected(tmp_path):
    client, keys = _client(tmp_path)
    assert (
        client._accept_success_ack(
            _Resp({"accepted": True, "wu_id": "wu-1", "note": "extra"}),
            {"wu_id": "wu-1"},
            _result_body(keys),
        )
        is None
    )


def test_legacy_ack_summary_is_rendered():
    from node_agent import cli

    assert "legacy Core receipt" in cli._authority_summary("legacy-unsigned-ack")
