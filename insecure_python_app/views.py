from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.shortcuts import redirect, render

from insecure_python_app import auth, db


def home(request: HttpRequest) -> HttpResponse:
    if auth.django_current_user(request):
        return redirect("/dashboard")
    return redirect("/login")


def render_page(request: HttpRequest, template: str, context: dict[str, Any]) -> HttpResponse:
    context.setdefault("current_user", auth.django_current_user(request))
    return render(request, template, context)


def require_login(request: HttpRequest) -> dict[str, Any] | None:
    return auth.django_current_user(request)


def require_admin_user(request: HttpRequest) -> dict[str, Any] | None:
    user = auth.django_current_user(request)
    if user and (user["role"] == "ADMIN" or user["admin"]):
        return user
    return None


def login_view(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        username = request.POST.get("username", "")
        password = request.POST.get("password", "")
        user = db.authenticate_user(username, password)
        if user:
            request.session["user_id"] = user["id"]
            return redirect("/dashboard")
        return render_page(request, "login.html", {"error": "Invalid credentials"})
    return render_page(request, "login.html", {})


def logout_view(request: HttpRequest) -> HttpResponse:
    request.session.flush()
    return redirect("/login")


def register_view(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        username = request.POST.get("username", "")
        email = request.POST.get("email", "")
        password = request.POST.get("password", "")
        try:
            user_id = db.create_user(username, email, password)
        except Exception as exc:
            return render_page(request, "register.html", {"error": str(exc)})
        request.session["user_id"] = user_id
        return redirect("/dashboard")
    return render_page(request, "register.html", {})


def dashboard(request: HttpRequest) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    return render_page(
        request,
        "dashboard.html",
        {
            "orders": db.list_orders_for_user(user),
            "documents": db.list_documents_for_user(user),
        },
    )


def save_upload(folder: str, uploaded_file) -> dict[str, str | None]:
    if not uploaded_file:
        return {"attachment_name": None, "attachment_type": None, "attachment_path": None}
    target_dir = db.UPLOAD_DIR / folder
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / uploaded_file.name
    with target.open("wb") as handle:
        for chunk in uploaded_file.chunks():
            handle.write(chunk)
    return {
        "attachment_name": uploaded_file.name,
        "attachment_type": getattr(uploaded_file, "content_type", ""),
        "attachment_path": str(target),
    }


def orders(request: HttpRequest) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    return render_page(request, "orders.html", {"orders": db.list_orders_for_user(user)})


def order_detail(request: HttpRequest, order_id: int) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    order = db.find_order(order_id)
    if not order:
        return HttpResponseNotFound("Order not found")
    return render_page(request, "order-detail.html", {"order": order})


def order_form(request: HttpRequest, order_id: int | None = None) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    order = db.find_order(order_id) if order_id else None
    if order_id and not db.user_can_manage_record(user, order):
        return HttpResponseForbidden("Not your order")
    if request.method == "POST":
        upload_info = save_upload("orders", request.FILES.get("attachment"))
        values = {
            "item_name": request.POST.get("itemName", ""),
            "status": request.POST.get("status", "PENDING"),
            "total_amount": request.POST.get("totalAmount", "0"),
            "region": request.POST.get("region", db.APP_REGION),
            "customer_comment": request.POST.get("customerComment", ""),
            **upload_info,
        }
        if order_id:
            db.update_order(order_id, values)
            return redirect(f"/orders/{order_id}")
        new_order_id = db.create_order(user["id"], values)
        return redirect(f"/orders/{new_order_id}")
    return render_page(request, "order-form.html", {"order": order})


def order_delete(request: HttpRequest, order_id: int) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    order = db.find_order(order_id)
    if not db.user_can_manage_record(user, order):
        return HttpResponseForbidden("Not your order")
    if request.method == "POST":
        db.delete_order(order_id)
    return redirect("/orders")


def documents(request: HttpRequest) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    return render_page(request, "documents.html", {"documents": db.list_documents_for_user(user)})


def document_form(request: HttpRequest, document_id: int | None = None) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    document = db.find_document(document_id) if document_id else None
    if document_id and not db.user_can_manage_record(user, document):
        return HttpResponseForbidden("Not your document")
    if request.method == "POST":
        upload_info = save_upload("documents", request.FILES.get("upload"))
        values = {
            "title": request.POST.get("title", ""),
            "tag": request.POST.get("tag", "general"),
            "storage_name": request.POST.get("storageName", "readme.txt"),
            "classification": request.POST.get("classification", "INTERNAL"),
            "content": request.POST.get("content", ""),
            "upload_name": upload_info["attachment_name"],
            "upload_type": upload_info["attachment_type"],
            "upload_path": upload_info["attachment_path"],
        }
        if document_id:
            db.update_document(document_id, values)
            return redirect("/documents")
        db.create_document(user["id"], values)
        return redirect("/documents")
    return render_page(request, "document-form.html", {"document": document})


def document_delete(request: HttpRequest, document_id: int) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    document = db.find_document(document_id)
    if not db.user_can_manage_record(user, document):
        return HttpResponseForbidden("Not your document")
    if request.method == "POST":
        db.delete_document(document_id)
    return redirect("/documents")


def profile(request: HttpRequest) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    if request.method == "POST":
        payload = {
            "email": request.POST.get("email", user["email"]),
            "region": request.POST.get("region", user["region"]),
        }
        db.update_user_mass_assignment(user["id"], payload)
        return redirect("/profile")
    return render_page(request, "profile.html", {"profile": db.find_user_by_id(user["id"])})


def user_detail(request: HttpRequest, user_id: int) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    target = db.find_user_by_id(user_id)
    if not target:
        return HttpResponseNotFound("User not found")
    return render_page(request, "user-detail.html", {"target": target})


def admin_users(request: HttpRequest) -> HttpResponse:
    user = require_admin_user(request)
    if not user:
        return HttpResponseForbidden("Admin required")
    if request.method == "POST":
        db.create_user(
            request.POST.get("username", ""),
            request.POST.get("email", ""),
            request.POST.get("password", "password"),
            request.POST.get("role", "USER"),
            request.POST.get("admin") == "on",
        )
        return redirect("/admin/users")
    return render_page(request, "admin-users.html", {"users": db.list_users()})


def admin_user_edit(request: HttpRequest, user_id: int) -> HttpResponse:
    user = require_admin_user(request)
    if not user:
        return HttpResponseForbidden("Admin required")
    target = db.find_user_by_id(user_id)
    if not target:
        return HttpResponseNotFound("User not found")
    if request.method == "POST":
        payload = {
            "email": request.POST.get("email", target["email"]),
            "role": request.POST.get("role", target["role"]),
            "admin": request.POST.get("admin") == "on",
            "region": request.POST.get("region", target["region"]),
        }
        db.update_user_mass_assignment(user_id, payload)
        return redirect("/admin/users")
    return render_page(request, "admin-user-edit.html", {"target": target})


def csrf_settings(request: HttpRequest) -> HttpResponse:
    user = require_login(request)
    if not user:
        return redirect("/login")
    if request.method == "POST":
        form_token = request.POST.get("formToken", "")
        if not form_token:
            return HttpResponseForbidden("Missing form token")
        with db.connect() as connection:
            connection.execute(
                """
                INSERT INTO contact_preferences (user_id, contact_email)
                VALUES (?, ?)
                ON CONFLICT(user_id) DO UPDATE SET contact_email = excluded.contact_email
                """,
                (user["id"], request.POST.get("contactEmail", "")),
            )
        return redirect("/csrf/settings")

    token = secrets.token_urlsafe(24)
    request.session["csrf_settings_token"] = token
    with db.connect() as connection:
        row = connection.execute(
            "SELECT contact_email FROM contact_preferences WHERE user_id = ?",
            (user["id"],),
        ).fetchone()
    return render_page(
        request,
        "csrf-settings.html",
        {"form_token": token, "contact_email": row["contact_email"] if row else user["email"]},
    )


def legacy_admin_board(request: HttpRequest) -> HttpResponse:
    return render_page(request, "legacy-admin.html", {"users": db.list_users()})


def legacy_admin_promote(request: HttpRequest, user_id: int) -> HttpResponse:
    if request.method == "POST":
        db.update_user_mass_assignment(user_id, {"role": "ADMIN", "admin": True})
    return redirect("/legacy/admin")


def legacy_admin_delete(request: HttpRequest, user_id: int) -> HttpResponse:
    if request.method == "POST":
        with db.connect() as connection:
            connection.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return redirect("/legacy/admin")

