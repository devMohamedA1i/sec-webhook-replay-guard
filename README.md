# sec-webhook-replay-guard

Nonce + timestamp anti-replay cache blocking duplicate webhook deliveries inside a sliding tolerance window.
Built with Python for application security and software supply-chain safety, it is designed to run locally and be exercised entirely offline in tests.

## Problem

Validly signed webhooks can be replayed. This guard requires fresh timestamps and consumes each nonce once, expiring entries after the tolerance window.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Simulate deliveries:

```bash
sec-webhook-replay-guard --deliveries evt-1,evt-1,evt-2 --json
```

3. Verify signed deliveries in code:

```python
guard.verify(secret, body, timestamp, nonce, signature)
```

## Architecture

Signatures cover `timestamp.nonce.body`. `check` validates freshness and uniqueness; `verify` additionally checks HMAC and consumes the nonce. Entries prune after the tolerance window and the cache is size-bounded.

## Usage

CLI flags: `--tolerance`, `--deliveries`, and `--json`. Exit code is `1` when any delivery is blocked.

## License

Apache-2.0. See [LICENSE](LICENSE).
