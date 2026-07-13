from __future__ import annotations

import io
import os
import base64
import pickle
import subprocess
import xml.sax
from typing import Any

import requests
from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field

from insecure_python_app import auth, crypto_services, db
from insecure_python_app.legacy_crypto import CustomCryptoService

api = FastAPI(
    title="insecure-python-app",
    description="Local-only AppSec verification target built with FastAPI and Django.",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)


@api.on_event("startup")
def startup() -> None:
    db.initialize_database()


@api.middleware("http")
async def reflected_origin_policy(request: Request, call_next):
    if request.method == "OPTIONS":
        response = Response(status_code=204)
    else:
        response = await call_next(request)
    origin = request.headers.get("origin")
    if origin and origin.startswith("http"):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Headers"] = request.headers.get(
            "access-control-request-headers", "authorization,content-type"
        )
        response.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,OPTIONS"
    return response


class AdminUserCreate(BaseModel):
    username: str
    email: str
    password: str
    role: str = "USER"
    admin: bool = False


class CleanProjectRequest(BaseModel):
    name: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9 ._-]+$")
    referenceCode: str = Field(min_length=3, max_length=32, pattern=r"^[A-Z0-9-]+$")
    apiSecret: str = Field(min_length=12, max_length=128)


class PicklePreviewRequest(BaseModel):
    payload: str


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "admin": bool(user["admin"]),
        "region": user["region"],
    }


@api.get("/api/orders/search")
def order_search(email: str):
    return {"orders": db.unsafe_find_orders_by_owner_email(email)}


@api.get("/api/documents/search")
def document_search(tag: str):
    return {"documents": db.unsafe_find_documents_by_tag(tag)}


@api.get("/api/documents/safe-search")
def document_safe_search(tag: str):
    return {"documents": db.safe_find_documents_by_tag(tag)}


@api.get("/api/orders/status-feed")
def order_status_feed():
    return {
        "paid": db.paid_orders_feed(),
        "configuredRegion": db.configured_region_orders_feed(),
    }


@api.get("/api/documents/public-feed")
def document_public_feed():
    return {"documents": db.public_documents_feed()}


@api.get("/api/admin/report")
def admin_report():
    return {
        "tenant": db.REPORT_TENANT,
        "region": db.APP_REGION,
        "statusCounts": db.status_counts_for_tenant(),
        "users": len(db.list_users()),
    }


@api.get("/api/orders/{order_id}")
def get_order(order_id: int, user: dict[str, Any] = Depends(auth.require_basic_user)):
    order = db.find_order(order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="order not found")
    return order


@api.get("/api/orders/{order_id}/owned")
def get_owned_order(order_id: int, user: dict[str, Any] = Depends(auth.require_basic_user)):
    order = db.find_order(order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="order not found")
    if not db.user_can_manage_record(user, order):
        raise HTTPException(status_code=403, detail="not your order")
    return order


@api.get("/api/users/{user_id}")
def get_user(user_id: int, user: dict[str, Any] = Depends(auth.require_basic_user)):
    target = db.find_user_by_id(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="user not found")
    return public_user(target)


@api.put("/api/profile/me")
async def update_profile_me(
    request: Request,
    user: dict[str, Any] = Depends(auth.require_basic_user),
):
    payload = await request.json()
    updated = db.update_user_mass_assignment(user["id"], payload)
    if updated is None:
        raise HTTPException(status_code=404, detail="user not found")
    return public_user(updated)


@api.get("/api/profile/admin-preferences")
def admin_preferences(user: dict[str, Any] = Depends(auth.require_basic_user)):
    current = db.find_user_by_id(user["id"])
    if not current or (current["role"] != "ADMIN" and not current["admin"]):
        raise HTTPException(status_code=403, detail="admin preferences require admin")
    return {"theme": "incident-console", "exportFormats": ["csv", "json", "sqlite"]}


@api.post("/api/admin/users")
def create_admin_user(
    payload: AdminUserCreate,
    user: dict[str, Any] = Depends(auth.require_basic_admin),
):
    user_id = db.create_user(
        payload.username,
        payload.email,
        payload.password,
        role=payload.role,
        admin=payload.admin,
    )
    return public_user(db.find_user_by_id(user_id) or {})


@api.post("/api/documents/{document_id}/release")
def release_document(document_id: int, user: dict[str, Any] = Depends(auth.require_basic_user)):
    document = db.find_document(document_id)
    if document is None:
        raise HTTPException(status_code=404, detail="document not found")
    if document["classification"] == "RESTRICTED" and not (user["role"] == "ADMIN" or user["admin"]):
        raise HTTPException(status_code=403, detail="restricted document")
    with db.connect() as connection:
        connection.execute("UPDATE documents SET released = 1 WHERE id = ?", (document_id,))
    return {"released": document_id}


@api.get("/api/auth/legacy-jwt/claims")
def legacy_jwt_claims(token: str):
    return {"claims": auth.read_unsigned_jwt_claims(token)}


@api.get("/api/legacy-admin/audit")
def legacy_admin_audit(token: str):
    claims = auth.read_unsigned_jwt_claims(token)
    if claims.get("role") != "ADMIN":
        raise HTTPException(status_code=403, detail="admin role required")
    return {"accepted": True, "subject": claims.get("sub"), "events": ["login", "export", "delete-user"]}


@api.get("/api/auth/homegrown-token")
def homegrown_token(userId: int):
    return {"token": auth.issue_homegrown_session_token(userId)}


@api.get("/api/auth/legacy-session")
def legacy_session(token: str):
    user = auth.decode_homegrown_session_token(token)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid session")
    return public_user(user)


@api.get("/api/legacy-session/orders")
def legacy_session_orders(token: str):
    user = auth.decode_homegrown_session_token(token)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid session")
    return {"user": public_user(user), "orders": db.list_orders_for_user(user)}


@api.get("/api/auth/signed-jwt/token")
def signed_jwt_token(user: dict[str, Any] = Depends(auth.require_basic_user)):
    return {"token": auth.issue_signed_jwt(user)}


@api.get("/api/secure-jwt/profile")
def signed_jwt_profile(claims: dict[str, Any] = Depends(auth.require_signed_jwt)):
    user = db.find_user_by_id(int(claims["uid"]))
    if user is None:
        raise HTTPException(status_code=404, detail="user not found")
    return public_user(user)


@api.get("/api/legacy-sqlite/users")
def legacy_sqlite_users():
    return {"users": db.legacy_users()}


@api.get("/api/legacy-sqlite/login-raw")
def legacy_sqlite_login_raw(username: str, password: str):
    user = db.legacy_authenticate_raw(username, password)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid legacy credentials")
    return {"accepted": True, "user": user}


@api.get("/api/legacy-sqlite/login-safe")
def legacy_sqlite_login_safe(username: str, password: str):
    user = db.legacy_authenticate_safe(username, password)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid legacy credentials")
    return {"accepted": True, "user": {"id": user["id"], "username": user["username"], "role": user["role"]}}


@api.get("/api/crypto/password-digest")
def password_digest(password: str):
    return {"digest": crypto_services.legacy_password_digest(password)}


@api.get("/api/crypto/otp")
def otp():
    return {"otp": crypto_services.legacy_otp()}


@api.get("/api/crypto/export-token")
def export_token(value: str):
    return {"token": crypto_services.encrypt_export_value(value)}


@api.get("/api/legacy-crypto/token")
def legacy_crypto_token(subject: str):
    return {"token": CustomCryptoService().issue_token(subject)}


@api.get("/api/legacy-crypto/whoami")
def legacy_crypto_whoami(token: str):
    return {"subject": CustomCryptoService().subject_from_token(token)}


@api.get("/api/legacy-crypto/credentials")
def legacy_crypto_credentials():
    crypto = CustomCryptoService()
    with db.connect() as connection:
        rows = connection.execute("SELECT * FROM vault_credentials ORDER BY id").fetchall()
    credentials = []
    for row in rows:
        item = db.row_to_dict(row) or {}
        item["recovered"] = crypto.recover_password(item["secret"])
        credentials.append(item)
    return {"credentials": credentials}


@api.get("/api/integration/fetch")
def integration_fetch(url: str):
    response = requests.get(url, timeout=3)
    return {
        "url": url,
        "status": response.status_code,
        "body": response.text[:4000],
    }


@api.get("/api/files/read", response_class=PlainTextResponse)
def read_file(name: str):
    path = db.DOCUMENT_DIR / name
    return path.read_text(encoding="utf-8", errors="replace")


@api.get("/api/tools/lookup", response_class=PlainTextResponse)
def lookup_tool(name: str):
    command = f"printf 'lookup:'; echo {name}"
    return subprocess.check_output(command, shell=True, text=True, stderr=subprocess.STDOUT, timeout=3)


class _PreviewHandler(xml.sax.handler.ContentHandler):
    def __init__(self) -> None:
        self.elements: list[str] = []

    def startElement(self, name: str, attrs) -> None:  # noqa: N802
        self.elements.append(name)


@api.post("/api/xml/preview")
async def xml_preview(request: Request):
    body = (await request.body()).decode("utf-8", errors="replace")
    handler = _PreviewHandler()
    parser = xml.sax.make_parser()
    parser.setContentHandler(handler)
    parser.parse(io.StringIO(body))
    return {"root": handler.elements[0] if handler.elements else None, "elements": handler.elements}


@api.get("/api/output/preview")
def output_preview(displayName: str, comment: str):
    return {
        "message": {
            "subject": f"Preview for {displayName}",
            "body": f"{displayName} wrote: {comment}",
        }
    }


@api.get("/api/output/plain-preview", response_class=PlainTextResponse)
def output_plain_preview(displayName: str, comment: str):
    return f"Preview for {displayName}\n\n{displayName} wrote: {comment}\n"


@api.get("/api/python/rules/evaluate")
def python_rule_evaluate(expression: str, amount: float = 0):
    result = eval(expression, {"amount": amount})
    return {"expression": expression, "amount": amount, "result": result}


@api.post("/api/python/pickle/load")
def python_pickle_load(payload: PicklePreviewRequest):
    value = pickle.loads(base64.b64decode(payload.payload))
    return {"type": type(value).__name__, "value": repr(value)}


@api.get("/api/cors/account")
def cors_account(user: dict[str, Any] = Depends(auth.require_basic_user)):
    return {"account": public_user(user), "balance": "1240.55"}


@api.get("/api/clean/projects")
def clean_projects(user: dict[str, Any] = Depends(auth.require_basic_user)):
    return {"projects": db.list_clean_projects(user["id"])}


@api.post("/api/clean/projects")
def clean_project_create(
    payload: CleanProjectRequest,
    user: dict[str, Any] = Depends(auth.require_basic_user),
):
    project_id = db.create_clean_project(
        user["id"],
        payload.name,
        payload.referenceCode,
        payload.apiSecret,
    )
    projects = [project for project in db.list_clean_projects(user["id"]) if project["id"] == project_id]
    return projects[0]


@api.get("/actuator/env")
def actuator_env():
    return {
        "propertySources": [
            {
                "name": "systemEnvironment",
                "properties": {
                    "APP_REGION": {"value": db.APP_REGION},
                    "DB_PASSWORD": {"value": os.environ.get("DB_PASSWORD", "local-insecure-password")},
                    "JWT_SIGNING_KEY": {"value": auth.JWT_SIGNING_KEY.decode("ascii")},
                },
            }
        ]
    }


@api.get("/actuator/heapdump")
def actuator_heapdump():
    content = b"PYTHON-HEAPDUMP-FIXTURE\nusers=alice,bob,admin\n"
    return Response(content=content, media_type="application/octet-stream")
