import time

from sec_webhook_replay_guard import ReplayGuard, sign
from sec_webhook_replay_guard.cli import main


def test_nonce_replay_blocked():
    guard = ReplayGuard(tolerance_seconds=300)
    now = 1000.0
    assert guard.check("n1", now, now=now).allowed
    guard.record("n1", now)
    blocked = guard.check("n1", now, now=now)
    assert blocked.allowed is False
    assert "already seen" in blocked.reason


def test_stale_timestamp_blocked():
    guard = ReplayGuard(tolerance_seconds=60)
    assert guard.check("n1", 0, now=10000).allowed is False


def test_signed_verify_consumes_nonce():
    guard = ReplayGuard()
    body = b'{"id":1}'
    ts = int(time.time())
    signature = sign("secret", body, ts, "nonce-1")
    assert guard.verify("secret", body, ts, "nonce-1", signature).allowed is True
    assert guard.verify("secret", body, ts, "nonce-1", signature).allowed is False
    assert guard.verify("secret", body, ts, "nonce-2", "sha256=bad").allowed is False


def test_cli(capsys):
    assert main(["--deliveries", "a,a,b", "--json"]) == 1
    assert '"nonce": "a"' in capsys.readouterr().out
