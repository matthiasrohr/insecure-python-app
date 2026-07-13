from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBasic, HTTPBasicCredentials, HTTPBearer

from insecure_python_app import db

basic_security = HTTPBasic(auto_error=False)
bearer_security = HTTPBearer(auto_error=False)

JWT_SIGNING_KEY = b"local-demo-hardcoded-jwt-key"


def require_basic_user(credentials: HTTPBasicCredentials | None = Depends(basic_security)) -> dict[str, Any]:
    if credentials is None:
        raise HTTPException(status_code=401, detail="authentication required")
    user = db.authenticate_user(credentials.username, credentials.password)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid credentials")
    return user


def require_basic_admin(user: dict[str, Any] = Depends(require_basic_user)) -> dict[str, Any]:
    if user["role"] != "ADMIN" and not user["admin"]:
        raise HTTPException(status_code=403, detail="admin required")
    return user


def django_current_user(request: Any) -> dict[str, Any] | None:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    return db.find_user_by_id(int(user_id))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def issue_signed_jwt(user: dict[str, Any]) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user["username"],
        "uid": user["id"],
        "role": user["role"],
        "iat": int(time.time()),
    }
    signing_input = ".".join(
        [
            b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8")),
            b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")),
        ]
    )
    signature = hmac.new(JWT_SIGNING_KEY, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(signature)}"


def verify_signed_jwt(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="invalid token")
    header = json.loads(b64url_decode(parts[0]))
    if header.get("alg") != "HS256":
        raise HTTPException(status_code=401, detail="invalid algorithm")
    signing_input = ".".join(parts[:2])
    expected = hmac.new(JWT_SIGNING_KEY, signing_input.encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(b64url_decode(parts[2]), expected):
        raise HTTPException(status_code=401, detail="invalid signature")
    return json.loads(b64url_decode(parts[1]))


def read_unsigned_jwt_claims(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    return json.loads(b64url_decode(parts[1]))


def issue_homegrown_session_token(user_id: int) -> str:
    return base64.b64encode(str(user_id).encode("ascii")).decode("ascii")


def decode_homegrown_session_token(token: str) -> dict[str, Any] | None:
    try:
        user_id = int(base64.b64decode(token).decode("ascii"))
    except Exception:
        return None
    return db.find_user_by_id(user_id)


def require_signed_jwt(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_security),
) -> dict[str, Any]:
    if credentials is None:
        raise HTTPException(status_code=401, detail="bearer token required")
    return verify_signed_jwt(credentials.credentials)


async def request_json(request: Request) -> dict[str, Any]:
    return await request.json()

