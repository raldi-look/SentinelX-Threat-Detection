# SentinelX — Threat Detection

Offline authentication-log analysis with normalized login events, rolling-window alerts, IP summaries and JSON output. Designed to make patterns in authentication data easier to review.

## Getting started

Requires Python 3.10+.

```bash
python -m venv .venv
# Activate the virtual environment before installing dependencies.
# No third-party dependencies required.
python sentinelx.py examples/auth.log --threshold 3 --window 300
```

## Verification

Run the test suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

## Scope

Alerts are heuristic indicators, not proof of an attack. Process only logs you are authorized to access.
