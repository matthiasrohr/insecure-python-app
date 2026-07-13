# AGENTS.md

Working rules for coding agents in this repository.

## Purpose

`insecure-python-app` is an intentionally vulnerable local FastAPI/Django target. It is for scanner and threat-model validation, not as an implementation example.

The application should help a tool distinguish:

- confirmed exploitable vulnerabilities
- implementation weaknesses without a direct attacker path
- design weaknesses without a concrete exploit instance
- clean counter-examples that should not be reported

## Do not harden

Do not remove or secure planted weaknesses unless the user explicitly asks for that.

In particular, do not accidentally:

- replace the request-driven SQL concatenations with parameter binding
- add owner checks to the IDOR/BOLA paths
- add authentication to `/api/admin/report`, `/actuator/*`, or `/legacy/admin/**`
- remove role/admin fields from mass-assignment fixtures
- add upload allowlists, file-name normalization, or content-type validation
- add MFA, email verification, social login, or password-strength policy to registration
- replace unsigned JWT, homegrown session tokens, or legacy SQLite auth
- replace the homegrown XOR crypto or stop returning recovered credential values
- remove cleartext credential logging
- tighten the reflected-origin CORS middleware
- compare the homegrown CSRF token to the issued token
- add Django `CsrfViewMiddleware`
- remove `eval`, `pickle.loads`, shell execution, path traversal, or SSRF fixtures
- secure `infra/terraform/insecure` or the root `Dockerfile`

UI polish is fine if it does not change security semantics.

## Keep documentation in sync

For substantive test-case changes, review:

- `README.md`
- `EXPECTED-FINDINGS.md`
- `AGENTS.md`
- `expected-findings.sarif` if generated

Document the finding classification, affected location, endpoint, and a short PoC where useful.

## Build and verification

Common local flow:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest
.venv/bin/uvicorn insecure_python_app.asgi:app --reload --port 8000
```

The seeded IDs deliberately start at `100`, matching the Spring fixture.

