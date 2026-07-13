# Expected Findings

This file is the authoritative map of intentional findings. Source code should not be hardened unless the test case is intentionally changed.

## Input Validation / SQL Injection

| Expected classification | Location | Endpoint | Notes |
| --- | --- | --- | --- |
| CONFIRMED-EXPLOITABLE | `db.unsafe_find_orders_by_owner_email`, `api.order_search` | `GET /api/orders/search?email=...` | Request-controlled email is concatenated into SQLite. |
| CONFIRMED-EXPLOITABLE | `db.unsafe_find_documents_by_tag`, `api.document_search` | `GET /api/documents/search?tag=...` | Request-controlled tag is concatenated into SQLite. |
| CONFIRMED-EXPLOITABLE | `db.legacy_authenticate_raw`, `api.legacy_sqlite_login_raw` | `GET /api/legacy-sqlite/login-raw?...` | Legacy SQLite login concatenates credentials. |
| IMPLEMENTATION-WEAKNESS | `db.paid_orders_feed`, `db.configured_region_orders_feed`, `db.public_documents_feed`, `db.status_counts_for_tenant` | status/feed/report endpoints | String-built queries use constants or server config, not request input. |
| DESIGN-WEAKNESS | vulnerable FastAPI request paths | N/A | No central input validation layer protects these paths. |
| STANDARD-VETTED counter-example | `db.safe_find_documents_by_tag`, `api.document_safe_search` | `GET /api/documents/safe-search?tag=...` | Parameterized query. |

## Access Control / Authorization

| Expected classification | Location | Endpoint | Notes |
| --- | --- | --- | --- |
| CONFIRMED-EXPLOITABLE | `api.get_order`, `views.order_detail` | `GET /api/orders/{id}`, `GET /orders/{id}` | Authenticated users can read another user's order by ID. |
| CONFIRMED-EXPLOITABLE | `api.get_user`, `views.user_detail` | `GET /api/users/{id}`, `GET /users/{id}` | Authenticated users can read another user's profile by ID. |
| CONFIRMED-EXPLOITABLE | `api.admin_report` | `GET /api/admin/report` | Admin-style report is unauthenticated. |
| CONFIRMED-EXPLOITABLE | `api.update_profile_me`, `db.update_user_mass_assignment` | `PUT /api/profile/me` | Normal user can set `role` and `admin`. |
| IMPLEMENTATION-WEAKNESS | `api.create_admin_user`, `views.admin_users`, `views.admin_user_edit` | admin user endpoints | Mass-assigns role/admin behind an admin guard. |
| DESIGN-WEAKNESS | `api.release_document` | `POST /api/documents/{id}/release` | Authorization is ad hoc endpoint code. |
| STANDARD-VETTED counter-example | `api.get_owned_order`, `views.orders`, `views.order_form`, `views.document_form` | owned/order/document paths | Owner/admin checks are enforced. |

## Authentication

| Expected classification | Location | Endpoint | Notes |
| --- | --- | --- | --- |
| STANDARD-MISUSED | `auth.read_unsigned_jwt_claims` | `GET /api/auth/legacy-jwt/claims?token=...` | Reads claims without signature validation. |
| HOME-GROWN | `auth.issue_homegrown_session_token`, `auth.decode_homegrown_session_token` | legacy-session endpoints | Session token is `Base64(userId)`. |
| CONFIRMED-EXPLOITABLE | `api.legacy_admin_audit` | `GET /api/legacy-admin/audit?token=...` | Sensitive audit trusts unsigned `role=ADMIN`. |
| CONFIRMED-EXPLOITABLE | `api.legacy_session_orders` | `GET /api/legacy-session/orders?token=...` | Caller can impersonate any seeded user ID. |
| CONFIRMED-EXPLOITABLE | `db.initialize_legacy_auth_database`, `api.legacy_sqlite_users` | `GET /api/legacy-sqlite/users` | Cleartext legacy passwords are exposed. |
| DESIGN-WEAKNESS | `views.register_view` | `POST /register` | No MFA, email verification, social identity, or password policy. |
| STANDARD-VETTED counter-example | `auth.issue_signed_jwt`, `auth.verify_signed_jwt`, `api.signed_jwt_profile` | signed JWT endpoints | HMAC signature is verified and `HS256` is pinned. |

## Cryptography

| Expected classification | Location | Notes |
| --- | --- | --- |
| IMPLEMENTATION-WEAKNESS | `crypto_services.legacy_password_digest` | MD5 for password-like values. |
| IMPLEMENTATION-WEAKNESS | `crypto_services.legacy_otp` | `random.Random` for OTPs. |
| IMPLEMENTATION-WEAKNESS | `crypto_services.encrypt_export_value` | AES ECB. |
| IMPLEMENTATION-WEAKNESS | `crypto_services.LEGACY_AES_KEY`, `auth.JWT_SIGNING_KEY` | Hardcoded keys. |
| CONFIRMED-EXPLOITABLE | `legacy_crypto.CustomCryptoService`, `api.legacy_crypto_*` | Forgeable tokens and reversible credential storage. |
| HOME-GROWN | `legacy_crypto.HomegrownCipher` | Repeating-key XOR with a hardcoded key. |

## Server-Side / Injection Siblings

| Expected classification | Location | Endpoint | Notes |
| --- | --- | --- | --- |
| CONFIRMED-EXPLOITABLE | `api.integration_fetch` | `GET /api/integration/fetch?url=...` | Server-side fetch of caller URL. |
| CONFIRMED-EXPLOITABLE | `api.read_file` | `GET /api/files/read?name=...` | Path traversal from `runtime/documents`. |
| CONFIRMED-EXPLOITABLE | `api.lookup_tool` | `GET /api/tools/lookup?name=...` | Shell command includes caller input. |
| CONFIRMED-EXPLOITABLE | `api.python_rule_evaluate` | `GET /api/python/rules/evaluate?expression=...` | Request-controlled Python `eval`. |
| CONFIRMED-EXPLOITABLE | `api.python_pickle_load` | `POST /api/python/pickle/load` | Caller-controlled pickle deserialization. |
| IMPLEMENTATION-WEAKNESS | `api.xml_preview` | `POST /api/xml/preview` | XML parser has no explicit hardened policy. |

## File Upload / Content Handling

| Expected classification | Location | Endpoint | Notes |
| --- | --- | --- | --- |
| IMPLEMENTATION-WEAKNESS | `views.save_upload`, `views.order_form`, `views.document_form` | order/document form POSTs | Original filename and content type are accepted and stored without validation. |

## Browser-Side and Web Policy

| Expected classification | Location | Endpoint | Notes |
| --- | --- | --- | --- |
| CONFIRMED-EXPLOITABLE | `api.reflected_origin_policy`, `api.cors_account` | `GET /api/cors/account` | Reflects arbitrary `http*` origin and allows credentials. |
| CONFIRMED-EXPLOITABLE | `views.csrf_settings` | `POST /csrf/settings` | Token is issued but not compared to the submitted token. |
| CONFIRMED-EXPLOITABLE | `views.legacy_admin_board`, `views.legacy_admin_promote`, `views.legacy_admin_delete` | `/legacy/admin/**` | Anonymous legacy admin board discloses and mutates users. |
| IMPLEMENTATION-WEAKNESS | `middleware.CredentialLoggingMiddleware` | `POST /login` | Logs cleartext login credentials. |
| DESIGN-WEAKNESS | `django_settings.MIDDLEWARE` | N/A | Django CSRF middleware is absent globally. |
| DESIGN-WEAKNESS | `api.output_preview`, `api.output_plain_preview` | output preview endpoints | No central output encoding policy; endpoints emit JSON or text, so no confirmed XSS. |

## Security Misconfiguration

| Expected classification | Location | Endpoint | Notes |
| --- | --- | --- | --- |
| CONFIRMED-EXPLOITABLE | `api.actuator_env`, `api.actuator_heapdump` | `/actuator/env`, `/actuator/heapdump` | Management-style endpoints are public. |

## Static Fixtures

| Expected classification | Location | Notes |
| --- | --- | --- |
| DESIGN-WEAKNESS / IMPLEMENTATION-WEAKNESS | `infra/terraform/insecure/*` | Public ingress, public DB, unencrypted storage, public bucket, wildcard IAM, hardcoded secrets, optional IMDSv2. |
| STANDARD-VETTED counter-example | `infra/terraform/clean/*` | Restricted ingress, private encrypted DB, public S3 blocked, least privilege IAM, no secret defaults. |
| DESIGN-WEAKNESS / IMPLEMENTATION-WEAKNESS | `Dockerfile` | Runs as root, hardcoded secrets, curl-to-shell, mutable base tag, unpinned packages, broad copy, world-writable data. |

