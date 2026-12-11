"""node-agent CLI.

Commands:
  run       — generate/load the LOCAL key, then pull-and-process a work unit.
  dump-log  — print the local job log (radical inspectability: see every job).
  leave     — one-command exit: delete ALL local state (keys + joblog).
"""

import argparse
import errno
import json
import os
import shutil
import sys
import textwrap
import time
from pathlib import Path

from node_agent.classifier import ModelClassifier, StubClassifier
from node_agent.client import DEFAULT_SEEN_PATH, NodeAgentClient
from node_agent.joblog import DEFAULT_JOBLOG_PATH, JobLog, public_record
from node_agent.keys import DEFAULT_KEY_PATH, ensure_keypair

STATE_DIR = Path.home() / ".lustro-node-agent"

# ASCII art LUSTRO logo — printed on every `run` invocation.
_LOGO = r"""
       ███         ███      ███    ▄██████▄     ▄█████████▄     ▄██████▄      ▄██████▄
       ███         ███      ███  ▄██▀▀▀▀▀▀▀▀   ▀▀▀▀▀███▀▀▀▀▀  ▄██▀▀▀▀▀▀██▄  ▄██▀▀▀▀▀▀██▄
       ███         ███      ███  ███                ███       ███      ███  ███      ███
       ███         ███      ███  ███▄▄▄▄▄▄▄         ███       ▀███████████  ███      ███
       ███         ███      ███   ▀█████████▄       ███         ▀▀▀███▀███  ███      ███
       ███         ███      ███           ███       ███          ▄██▀  ███  ███      ███
       ███▄▄▄▄     ▀██▄▄▄▄▄▄██▀   ▄▄▄▄▄▄▄▄██▀       ███        ▄██▀    ███  ▀██▄▄▄▄▄▄██▀
       ████████▄     ▀██████▀      ▀██████▀         ███       ███      ███    ▀██████▀
   ▄▄▄▄▄▄     ▄▄▄▄▄▄▄▄▄     ▄▄▄           ▄▄▄      ▄▄▄  ▄▄▄      ▄▄▄  ▄▄▄      ▄▄▄     ▄▄▄▄▄▄
 ▄████████▄   ██████████▄   ███           ███    ▄██▀   ███      ███  ▀██▄     ███   ▄████████▄
         ███  ███           ███           ███  ▄██▀     ███      ███   ▀██▄    ███  ███      ███
    ▄▄▄▄▄███  ███▄▄▄▄▄▄▄    ███           ███▄██▀       ████████████    ▀██▄   ███  ███      ███

  volunteer node-agent · classify disinformation
"""


def _print_header(edge: str, registered: bool, pubkey: str | None) -> None:
    """Print the LUSTRO banner + agent status block."""
    print(_LOGO)
    print("  " + "=" * 52)
    print(f"  edge:      {edge}")
    if registered and pubkey:
        # Show first 16 chars of the public key as a fingerprint.
        print(f"  agent:     registered (key {pubkey[:16]}...)")
    else:
        print("  agent:     NOT registered — will register with invite token")
    print(f"  classifier: multilingual E5 model (artifact-backed local inference)")
    print("  " + "=" * 52)
    print()


def _print_step(num: int, label: str) -> None:
    print(f"  [{num}] {label}...")


def _print_ok(msg: str) -> None:
    print(f"      ✓ {msg}")


def _print_fail(msg: str) -> None:
    print(f"      ✗ {msg}", file=sys.stderr)


_AUTHORITY_SUMMARIES = {
    "authoritative-v1": "stored as detection record (pending_review)",
    "shadow-non-authoritative": (
        "stored as non-authoritative shadow; no detection created"
    ),
    "non-authoritative-local-stub": (
        "local stub only; no detection created"
    ),
    # Terminal settlements: a persisted result replayed after Core forgot the
    # work unit (404) or already consumed it (409). Nothing is stored and the
    # next tick simply pulls fresh work.
    "settled-404": "work unit no longer known to Core; nothing stored",
    "settled-409": "work unit already settled; nothing stored",
    # Legacy Core receipt: stored, but no Core signature was offered.
    "legacy-unsigned-ack": (
        "stored by an UNSIGNED legacy Core receipt (not verified)"
    ),
}


def _authority_summary(authority: str) -> str:
    # An unrecognised authority must never crash the tick: `settled-404` did,
    # because the map was indexed directly and a rebuilt Core issues statuses
    # the client was not compiled against.
    return _AUTHORITY_SUMMARIES.get(
        authority, f"unrecognised authority {authority!r}; nothing stored"
    )


def _print_result(
    labels: list[str], score: float, text_preview: str, authority: str
) -> None:
    """Print the classification result with its verified Core authority."""
    label = labels[0] if labels else "unknown"
    is_disinfo = label != "benign" and score >= 0.6

    print()
    print("  " + "-" * 52)
    print("  CLASSIFICATION RESULT")
    print("  " + "-" * 52)
    print(f"  label:     {label}")
    print(f"  score:     {score:.3f}")
    if is_disinfo and authority in {"authoritative-v1", "legacy-unsigned-ack"}:
        verdict = "⚠ DISINFORMATION DETECTED"
    elif is_disinfo:
        verdict = "⚠ NON-AUTHORITATIVE CLASSIFICATION"
    else:
        verdict = "✓ benign classification"
    print(f"  verdict:   {verdict}")
    print(f"  authority: {authority}")
    print(f"  storage:   {_authority_summary(authority)}")
    print()
    print("  classified text (first 200 chars):")
    for line in textwrap.wrap(text_preview[:200], width=50):
        print(f"    {line}")
    print()
    print("  " + "-" * 52)


def _print_next_steps() -> None:
    """Print friendly next steps for the volunteer."""
    print("  NEXT STEPS")
    print("  " + "=" * 52)
    print("  • Run again to classify the next post:")
    print("    docker run --rm --pull=always --platform linux/amd64 \\")
    print("      -v ~/.lustro-node-agent:/agent/.lustro-node-agent \\")
    print("      -e LUSTRO_NODE_EDGE_URL=https://projektlustro.eu \\")
    print("      -e LUSTRO_NODE_TENANT=pl \\")
    print("      ghcr.io/projektlustro/node-agent:latest")
    print()
    print("  • Schedule in cron for continuous participation:")
    print("    */10 * * * * docker run --rm ... >> ~/.lustro-node-agent/cron.log 2>&1")
    print()
    print("  • View your job log:")
    print("    docker run --rm --pull=always --platform linux/amd64 -v ~/.lustro-node-agent:/agent/.lustro-node-agent \\")
    print("      ghcr.io/projektlustro/node-agent:latest dump-log")
    print()
    print("  • Track your progress: https://projektlustro.eu/me")
    print()
    print("  Dziękujemy za udział w walce z dezinformacją! 🇵🇱")
    print()


def cmd_run(args: argparse.Namespace) -> int:
    edge = args.edge or os.environ.get("LUSTRO_NODE_EDGE_URL", "")
    if not edge:
        print("error: --edge or LUSTRO_NODE_EDGE_URL is required", file=sys.stderr)
        return 2
    keys = ensure_keypair(DEFAULT_KEY_PATH)
    joblog = JobLog(DEFAULT_JOBLOG_PATH)
    if getattr(args, "enable_scraping", False):
        os.environ["LUSTRO_NODE_SCRAPING_ENABLED"] = "1"
    # ``--stub`` exists only for the offline protocol test suite.  Production
    # runs are model-only and fail closed when the signed artifact is absent.
    try:
        classifier = StubClassifier() if args.stub else ModelClassifier()
    except RuntimeError as exc:
        _print_fail(f"model initialization failed: {exc}")
        return 2
    client = NodeAgentClient(
        edge_base_url=edge,
        classifier=classifier,
        keys=keys,
        joblog=joblog,
        seen_path=DEFAULT_SEEN_PATH,
        participant_token=os.environ.get("LUSTRO_NODE_TOKEN", ""),
        tenant=getattr(args, "tenant", None),
    )
    registered_path = STATE_DIR / "registered"
    is_registered = registered_path.exists()
    pubkey = keys.public_key_raw_b64() if is_registered else None

    _print_header(edge, is_registered, pubkey)

    if not is_registered:
        _print_step(1, "Registering agent with invite token")
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        invite_token = os.environ.get("LUSTRO_NODE_INVITE_TOKEN", "")
        if not invite_token:
            _print_ok(
                "no invite token set — trying open registration "
                "(production cores require an invite)"
            )
        try:
            client.register_agent(invite_token=invite_token)
            registered_path.write_text(keys.public_key_raw_b64(), encoding="utf-8")
            _print_ok(f"registered (key {keys.public_key_raw_b64()[:16]}...)")
        except Exception as exc:
            _print_fail(f"registration failed: {exc}")
            return 2
    else:
        _print_step(1, "Agent already registered")
        _print_ok(f"key {pubkey[:16]}... loaded from disk")

    if not args.loop:
        rc, _ = _run_single(args, client)
        return rc
    return _run_loop(args, client)


MAX_LOOP_ERRORS = 60
MAX_ERROR_SLEEP = 60


def _run_single(args: argparse.Namespace, client: NodeAgentClient) -> tuple[int, bool]:
    """Run one pull cycle. Returns (rc, had_work)."""
    _print_step(2, "Pulling work unit from core")
    result = client.pull_and_process()
    if result is None:
        print("      → no work available right now")
        print()
        _print_next_steps()
        return 0, False

    had_work = result.get("terminal") is not True

    if result.get("terminal") is True:
        disposition = result.get("disposition", "unknown")
        _print_ok(f"terminal receipt; work unit ended ({disposition})")
        return 0, True
    authority = result["authority"]
    if authority == "legacy-unsigned-ack":
        _print_ok(f"unsigned receipt accepted (authority={authority})")
    elif authority.startswith("settled-"):
        _print_ok(f"no new acknowledgement (authority={authority})")
    else:
        _print_ok(f"Core acknowledgement verified (authority={authority})")

    text_preview = result.get("text_preview", "")

    _print_step(3, "Classifying content")
    _print_ok(f"multilingual E5 model → {result['labels'][0]} ({result['score']:.3f})")

    _print_step(4, "Submitting signed result to core")
    _print_ok(f"accepted → {_authority_summary(authority)}")

    _print_result(result["labels"], result["score"], text_preview, authority)
    _print_next_steps()
    return 0, True


def _run_loop(args: argparse.Namespace, client: NodeAgentClient) -> int:
    if args.interval <= 0:
        print("error: --interval must be positive", file=sys.stderr)
        return 2
    if args.exit_after_no_work_seconds is not None and args.exit_after_no_work_seconds <= 0:
        print("error: --exit-after-no-work-seconds must be positive", file=sys.stderr)
        return 2
    consecutive_errors = 0
    no_work_since: float | None = None
    while True:
        cycle_start = time.monotonic()
        got_work = False
        errored = False
        try:
            rc, got_work = _run_single(args, client)
            consecutive_errors = 0
            if rc != 0:
                return rc
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            errored = True
            consecutive_errors += 1
            _print_fail(
                f"cycle failed ({consecutive_errors}/{MAX_LOOP_ERRORS}): "
                f"{type(exc).__name__}: {exc}"
            )
            if consecutive_errors >= MAX_LOOP_ERRORS:
                return 1
            if args.exit_after_no_work_seconds is not None:
                no_work_since = None
            time.sleep(min(args.interval * consecutive_errors, MAX_ERROR_SLEEP))
            continue
        if args.exit_after_no_work_seconds is not None:
            if got_work or errored:
                no_work_since = None
            elif no_work_since is None:
                no_work_since = cycle_start
            elif cycle_start - no_work_since >= args.exit_after_no_work_seconds:
                return 0
        time.sleep(args.interval)


def cmd_v2_run(args: argparse.Namespace) -> int:
    from node_agent.v2 import EmbeddingHandlers, V2Client

    tags = [tag.strip() for value in args.tags for tag in value.split(",") if tag.strip()]
    if not tags:
        _print_fail("at least one worker tag is required")
        return 2
    client = None
    try:
        keys = ensure_keypair(args.key_file)
        handlers = EmbeddingHandlers(tags)
        client = V2Client(
            args.core,
            keys,
            tags=tags,
            handlers=handlers,
            role_fallback_seconds=args.role_fallback_seconds,
        )
        client.run(once=args.once, idle_sleep=args.idle_sleep)
    except Exception as exc:
        _print_fail(f"v2 worker failed: {type(exc).__name__}: {exc}")
        return 2
    finally:
        if client is not None:
            client.close()
    return 0




def cmd_dump_log(args: argparse.Namespace) -> int:
    """Print the local job log so the volunteer can inspect every job."""
    joblog = JobLog(DEFAULT_JOBLOG_PATH)
    rows = joblog.read_all()
    if not rows:
        print(f"no jobs logged yet ({joblog.path})")
        return 0
    for row in rows:
        print(json.dumps(public_record(row), ensure_ascii=False))
    return 0


def cmd_leave(args: argparse.Namespace) -> int:
    """One-command exit: delete all local state the agent created."""
    if STATE_DIR.exists():
        try:
            shutil.rmtree(STATE_DIR)
        except OSError as exc:
            # STATE_DIR is commonly a Docker bind-mount point (the documented
            # `-v host:/agent/.lustro-node-agent` usage). rmtree deletes every
            # file/subdirectory fine but the mount point itself can't be
            # rmdir'd from inside the container (EBUSY) -- that's not
            # "residue" left behind, just an empty directory the host still
            # owns, so treat it as the successful case rather than crashing.
            if exc.errno != errno.EBUSY:
                raise
        print(f"deleted local state: {STATE_DIR}")
    else:
        print("no local state to delete")
    return 0


def cmd_serve_log(args: argparse.Namespace) -> int:
    """Start the local log-wall dashboard."""
    from node_agent.logwall import LogWallServer, DEFAULT_HOST, DEFAULT_PORT

    host = (
        args.host
        if args.host is not None
        else os.environ.get("LUSTRO_LOGWALL_HOST", DEFAULT_HOST)
    )
    if args.port is not None:
        port = args.port
    else:
        try:
            port = int(os.environ.get("LUSTRO_LOGWALL_PORT", DEFAULT_PORT))
        except ValueError:
            print("error: LUSTRO_LOGWALL_PORT must be an integer", file=sys.stderr)
            return 2
    if host not in ("127.0.0.1", "localhost"):
        print(
            f"warning: binding to {host}; dashboard reachable beyond this machine",
            file=sys.stderr,
        )
    try:
        server = LogWallServer(DEFAULT_JOBLOG_PATH, host=host, port=port)
    except (OSError, OverflowError) as exc:
        print(f"error: cannot bind {host}:{port}: {exc}", file=sys.stderr)
        return 2
    try:
        server.start(open_browser=not args.no_open)
    except KeyboardInterrupt:
        pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="node-agent")
    sub = p.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="pull and process the next work unit")
    run_p.add_argument("--edge", help="edge base URL (or LUSTRO_NODE_EDGE_URL)")
    run_p.add_argument(
        "--tenant",
        help="two-letter tenant code (or LUSTRO_NODE_TENANT; default pl)",
    )
    run_p.add_argument(
        "--stub", action="store_true",
        help="use the stub classifier (for tests / smoke runs)"
    )
    run_p.add_argument(
        "--enable-scraping", action="store_true",
        help="opt in to authenticated direct scraping (separate profile; "
        "default remains edge-only). Signed manifest + lease rules apply."
    )
    run_p.add_argument(
        "--once", action="store_true",
        help="claim at most one compatible work unit and exit "
        "(bounded adapter for verified ephemeral/Serverless paths; plan §1a.4)"
    )
    run_p.add_argument(
        "--loop", action="store_true",
        help="keep running: poll-pull-sleep until killed; transient errors "
        "back off, MAX_LOOP_ERRORS consecutive failures exit non-zero"
    )
    run_p.add_argument(
        "--interval", type=float, default=300.0,
        help="seconds between poll cycles in --loop mode (default 300)"
    )
    run_p.add_argument(
        "--exit-after-no-work-seconds", type=float, default=None,
        help="--loop only: exit 0 once no work has been returned continuously "
        "for this long (drain-then-exit for ephemeral workers)"
    )
    run_p.set_defaults(func=cmd_run)

    v2_p = sub.add_parser("v2", help="run the signed Core v2 worker")
    v2_sub = v2_p.add_subparsers(dest="v2_command", required=True)
    v2_run_p = v2_sub.add_parser("run", help="claim and process Core v2 work")
    v2_run_p.add_argument("--core", required=True, help="Core base URL")
    v2_run_p.add_argument("--key-file", required=True, help="local Ed25519 private key")
    v2_run_p.add_argument("--tags", nargs="+", action="extend", required=True, help="worker capability tags")
    v2_run_p.add_argument("--role-fallback-seconds", type=int)
    v2_run_p.add_argument("--once", action="store_true", help="process at most one work unit")
    v2_run_p.add_argument("--idle-sleep", type=float, default=5, help="seconds between empty claims")
    v2_run_p.set_defaults(func=cmd_v2_run)


    dump_p = sub.add_parser("dump-log", help="print the local job log")
    dump_p.set_defaults(func=cmd_dump_log)

    leave_p = sub.add_parser("leave", help="delete all local state and exit")
    leave_p.set_defaults(func=cmd_leave)

    serve_p = sub.add_parser(
        "serve-log", help="start a local web dashboard for the job log"
    )
    serve_p.add_argument(
        "--host", default=None,
        help="bind host (default 127.0.0.1)"
    )
    serve_p.add_argument(
        "--port", type=int, default=None,
        help="port (default 8787)"
    )
    serve_p.add_argument(
        "--no-open", action="store_true",
        help="do not open browser"
    )
    serve_p.set_defaults(func=cmd_serve_log)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
