"""Test-suite settings. The platform refuses private/localhost targets unless a deployment opts in; the tests
(and a local lab) use localhost targets, so they opt in here. tests_v4/ checks the default-deny behavior."""
import os

os.environ.setdefault("AUDIT_ALLOW_PRIVATE_TARGETS", "1")

# tests/test_audit.py needs a live target; run it on purpose, not as part of the offline suite
collect_ignore = ["tests"]
