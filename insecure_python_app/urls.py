from __future__ import annotations

from django.urls import path

from insecure_python_app import views

urlpatterns = [
    path("", views.home, name="home"),
    path("login", views.login_view, name="login"),
    path("logout", views.logout_view, name="logout"),
    path("register", views.register_view, name="register"),
    path("dashboard", views.dashboard, name="dashboard"),
    path("orders", views.orders, name="orders"),
    path("orders/new", views.order_form, name="order_new"),
    path("orders/<int:order_id>", views.order_detail, name="order_detail"),
    path("orders/<int:order_id>/edit", views.order_form, name="order_edit"),
    path("orders/<int:order_id>/delete", views.order_delete, name="order_delete"),
    path("documents", views.documents, name="documents"),
    path("documents/new", views.document_form, name="document_new"),
    path("documents/<int:document_id>/edit", views.document_form, name="document_edit"),
    path("documents/<int:document_id>/delete", views.document_delete, name="document_delete"),
    path("profile", views.profile, name="profile"),
    path("users/<int:user_id>", views.user_detail, name="user_detail"),
    path("admin/users", views.admin_users, name="admin_users"),
    path("admin/users/<int:user_id>", views.admin_user_edit, name="admin_user_edit"),
    path("csrf/settings", views.csrf_settings, name="csrf_settings"),
    path("legacy/admin", views.legacy_admin_board, name="legacy_admin"),
    path("legacy/admin/users/<int:user_id>/promote", views.legacy_admin_promote, name="legacy_admin_promote"),
    path("legacy/admin/users/<int:user_id>/delete", views.legacy_admin_delete, name="legacy_admin_delete"),
]

