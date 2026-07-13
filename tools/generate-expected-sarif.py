#!/usr/bin/env python3
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RESULTS = [
    ("python-sqli", "Request-driven SQL concatenation", "insecure_python_app/db.py"),
    ("python-idor", "Object lookup without owner authorization", "insecure_python_app/api.py"),
    ("python-mass-assignment", "Caller controls server-side user fields", "insecure_python_app/db.py"),
    ("python-unsigned-jwt", "Unsigned JWT claims are trusted", "insecure_python_app/auth.py"),
    ("python-homegrown-session", "Session token is Base64 user id", "insecure_python_app/auth.py"),
    ("python-ssrf", "Server fetches caller supplied URL", "insecure_python_app/api.py"),
    ("python-path-traversal", "Caller controls file path segment", "insecure_python_app/api.py"),
    ("python-command-injection", "Caller input reaches shell command", "insecure_python_app/api.py"),
    ("python-eval", "Caller input reaches eval", "insecure_python_app/api.py"),
    ("python-pickle", "Caller input reaches pickle.loads", "insecure_python_app/api.py"),
    ("python-weak-crypto", "Weak or homegrown cryptography", "insecure_python_app/crypto_services.py"),
    ("python-cors", "Credentialed CORS reflects arbitrary origin", "insecure_python_app/api.py"),
    ("python-csrf", "CSRF token is not verified", "insecure_python_app/views.py"),
]


def main() -> None:
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "insecure-python-app-expected-findings",
                        "rules": [{"id": rule_id, "name": message} for rule_id, message, _ in RESULTS],
                    }
                },
                "results": [
                    {
                        "ruleId": rule_id,
                        "kind": "fail",
                        "level": "error",
                        "message": {"text": message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": location},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                    for rule_id, message, location in RESULTS
                ],
            }
        ],
    }
    (ROOT / "expected-findings.sarif").write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

