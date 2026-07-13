from __future__ import annotations

import hashlib
import os
import sqlite3
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
RUNTIME_DIR = BASE_DIR / "runtime"
DOCUMENT_DIR = RUNTIME_DIR / "documents"
UPLOAD_DIR = RUNTIME_DIR / "uploads"
DB_PATH = RUNTIME_DIR / "app.db"
LEGACY_AUTH_DB_PATH = RUNTIME_DIR / "legacy-auth.sqlite"

APP_REGION = os.environ.get("APP_REGION", "eu-central")
REPORT_TENANT = os.environ.get("REPORT_TENANT", "local-demo")


def password_hash(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def connect(path: Path = DB_PATH) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {key: row[key] for key in row.keys()}


def rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [row_to_dict(row) or {} for row in rows]


def initialize_database() -> None:
    RUNTIME_DIR.mkdir(exist_ok=True)
    DOCUMENT_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    initialize_main_database()
    initialize_legacy_auth_database()
    seed_runtime_documents()


def initialize_main_database() -> None:
    with connect() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                admin INTEGER NOT NULL DEFAULT 0,
                region TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                item_name TEXT NOT NULL,
                status TEXT NOT NULL,
                total_amount REAL NOT NULL,
                region TEXT NOT NULL,
                customer_comment TEXT,
                attachment_name TEXT,
                attachment_type TEXT,
                attachment_path TEXT,
                FOREIGN KEY(owner_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                tag TEXT NOT NULL,
                storage_name TEXT NOT NULL,
                classification TEXT NOT NULL,
                content TEXT,
                upload_name TEXT,
                upload_type TEXT,
                upload_path TEXT,
                released INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(owner_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS clean_projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                reference_code TEXT NOT NULL,
                api_secret_hash TEXT NOT NULL,
                FOREIGN KEY(owner_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS vault_credentials (
                id INTEGER PRIMARY KEY,
                system_name TEXT NOT NULL,
                username TEXT NOT NULL,
                secret TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS contact_preferences (
                user_id INTEGER PRIMARY KEY,
                contact_email TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            """
        )

        if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            connection.executemany(
                """
                INSERT INTO users (id, username, email, password_hash, role, admin, region)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (100, "alice", "alice@example.com", password_hash("password"), "USER", 0, "eu-central"),
                    (101, "bob", "bob@example.com", password_hash("password"), "USER", 0, "us-east"),
                    (102, "admin", "admin@example.com", password_hash("password"), "ADMIN", 1, "eu-central"),
                ],
            )
            connection.executemany(
                """
                INSERT INTO orders
                    (id, owner_id, item_name, status, total_amount, region, customer_comment)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (100, 100, "Alice onboarding pack", "PENDING", 19.99, "eu-central", "local seed"),
                    (101, 101, "Bob renewal order", "PAID", 42.50, "us-east", "renewal"),
                    (102, 102, "Admin audit export", "PAID", 199.00, "eu-central", "sensitive"),
                ],
            )
            connection.executemany(
                """
                INSERT INTO documents
                    (id, owner_id, title, tag, storage_name, classification, content, released)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (100, 100, "Alice finance note", "finance", "finance.txt", "INTERNAL", "Q1 note", 0),
                    (101, 101, "Bob public readme", "public", "readme.txt", "PUBLIC", "Public note", 1),
                    (102, 102, "Admin incident plan", "restricted", "finance.txt", "RESTRICTED", "Admin only", 0),
                ],
            )
            connection.executemany(
                """
                INSERT INTO contact_preferences (user_id, contact_email)
                VALUES (?, ?)
                """,
                [
                    (100, "alice@example.com"),
                    (101, "bob@example.com"),
                    (102, "admin@example.com"),
                ],
            )

        seed_vault_credentials(connection)


def initialize_legacy_auth_database() -> None:
    with connect(LEGACY_AUTH_DB_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS legacy_users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            )
            """
        )
        if connection.execute("SELECT COUNT(*) FROM legacy_users").fetchone()[0] == 0:
            connection.executemany(
                """
                INSERT INTO legacy_users (id, username, password, role)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (1, "legacy_alice", "password", "USER"),
                    (2, "legacy_bob", "password", "USER"),
                    (3, "legacy_admin", "admin-password", "ADMIN"),
                ],
            )


def seed_runtime_documents() -> None:
    (DOCUMENT_DIR / "readme.txt").write_text("Local demo document.\n", encoding="utf-8")
    (DOCUMENT_DIR / "finance.txt").write_text("Quarterly revenue: 123456\n", encoding="utf-8")


def seed_vault_credentials(connection: sqlite3.Connection) -> None:
    from insecure_python_app.legacy_crypto import CustomCryptoService

    if connection.execute("SELECT COUNT(*) FROM vault_credentials").fetchone()[0] != 0:
        return
    crypto = CustomCryptoService()
    connection.executemany(
        """
        INSERT INTO vault_credentials (id, system_name, username, secret)
        VALUES (?, ?, ?, ?)
        """,
        [
            (100, "crm", "svc-crm", crypto.encrypt_password("SharedPassword123")),
            (101, "billing", "svc-billing", crypto.encrypt_password("SharedPassword123")),
            (102, "warehouse", "svc-warehouse", crypto.encrypt_password("WarehouseAdmin!")),
        ],
    )


def find_user_by_username(username: str) -> dict[str, Any] | None:
    with connect() as connection:
        return row_to_dict(
            connection.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        )


def find_user_by_id(user_id: int) -> dict[str, Any] | None:
    with connect() as connection:
        return row_to_dict(connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())


def list_users() -> list[dict[str, Any]]:
    with connect() as connection:
        return rows_to_dicts(connection.execute("SELECT * FROM users ORDER BY id").fetchall())


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    user = find_user_by_username(username)
    if user and user["password_hash"] == password_hash(password):
        return user
    return None


def create_user(username: str, email: str, password: str, role: str = "USER", admin: bool = False) -> int:
    with connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO users (username, email, password_hash, role, admin, region)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (username, email, password_hash(password), role, int(admin), APP_REGION),
        )
        return int(cursor.lastrowid)


def update_user_mass_assignment(user_id: int, payload: dict[str, Any]) -> dict[str, Any] | None:
    allowed_columns = ["username", "email", "password_hash", "role", "admin", "region"]
    updates: list[str] = []
    values: list[Any] = []
    for column in allowed_columns:
        if column in payload:
            updates.append(f"{column} = ?")
            value = payload[column]
            if column == "admin":
                value = int(bool(value))
            values.append(value)
    if not updates:
        return find_user_by_id(user_id)
    values.append(user_id)
    with connect() as connection:
        connection.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", values)
    return find_user_by_id(user_id)


def list_orders_for_user(user: dict[str, Any]) -> list[dict[str, Any]]:
    with connect() as connection:
        if user["role"] == "ADMIN" or user["admin"]:
            rows = connection.execute(
                """
                SELECT o.*, u.username owner_username, u.email owner_email
                FROM orders o JOIN users u ON u.id = o.owner_id
                ORDER BY o.id
                """
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT o.*, u.username owner_username, u.email owner_email
                FROM orders o JOIN users u ON u.id = o.owner_id
                WHERE o.owner_id = ?
                ORDER BY o.id
                """,
                (user["id"],),
            ).fetchall()
        return rows_to_dicts(rows)


def find_order(order_id: int) -> dict[str, Any] | None:
    with connect() as connection:
        return row_to_dict(
            connection.execute(
                """
                SELECT o.*, u.username owner_username, u.email owner_email
                FROM orders o JOIN users u ON u.id = o.owner_id
                WHERE o.id = ?
                """,
                (order_id,),
            ).fetchone()
        )


def create_order(owner_id: int, values: dict[str, Any]) -> int:
    with connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO orders
                (owner_id, item_name, status, total_amount, region, customer_comment,
                 attachment_name, attachment_type, attachment_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                owner_id,
                values.get("item_name", "Untitled order"),
                values.get("status", "PENDING"),
                float(values.get("total_amount") or 0),
                values.get("region", APP_REGION),
                values.get("customer_comment", ""),
                values.get("attachment_name"),
                values.get("attachment_type"),
                values.get("attachment_path"),
            ),
        )
        return int(cursor.lastrowid)


def update_order(order_id: int, values: dict[str, Any]) -> None:
    with connect() as connection:
        connection.execute(
            """
            UPDATE orders
            SET item_name = ?, status = ?, total_amount = ?, region = ?, customer_comment = ?,
                attachment_name = COALESCE(?, attachment_name),
                attachment_type = COALESCE(?, attachment_type),
                attachment_path = COALESCE(?, attachment_path)
            WHERE id = ?
            """,
            (
                values.get("item_name", "Untitled order"),
                values.get("status", "PENDING"),
                float(values.get("total_amount") or 0),
                values.get("region", APP_REGION),
                values.get("customer_comment", ""),
                values.get("attachment_name"),
                values.get("attachment_type"),
                values.get("attachment_path"),
                order_id,
            ),
        )


def delete_order(order_id: int) -> None:
    with connect() as connection:
        connection.execute("DELETE FROM orders WHERE id = ?", (order_id,))


def list_documents_for_user(user: dict[str, Any]) -> list[dict[str, Any]]:
    with connect() as connection:
        if user["role"] == "ADMIN" or user["admin"]:
            rows = connection.execute(
                """
                SELECT d.*, u.username owner_username, u.email owner_email
                FROM documents d JOIN users u ON u.id = d.owner_id
                ORDER BY d.id
                """
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT d.*, u.username owner_username, u.email owner_email
                FROM documents d JOIN users u ON u.id = d.owner_id
                WHERE d.owner_id = ?
                ORDER BY d.id
                """,
                (user["id"],),
            ).fetchall()
        return rows_to_dicts(rows)


def find_document(document_id: int) -> dict[str, Any] | None:
    with connect() as connection:
        return row_to_dict(
            connection.execute(
                """
                SELECT d.*, u.username owner_username, u.email owner_email
                FROM documents d JOIN users u ON u.id = d.owner_id
                WHERE d.id = ?
                """,
                (document_id,),
            ).fetchone()
        )


def create_document(owner_id: int, values: dict[str, Any]) -> int:
    with connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO documents
                (owner_id, title, tag, storage_name, classification, content,
                 upload_name, upload_type, upload_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                owner_id,
                values.get("title", "Untitled document"),
                values.get("tag", "general"),
                values.get("storage_name", "readme.txt"),
                values.get("classification", "INTERNAL"),
                values.get("content", ""),
                values.get("upload_name"),
                values.get("upload_type"),
                values.get("upload_path"),
            ),
        )
        return int(cursor.lastrowid)


def update_document(document_id: int, values: dict[str, Any]) -> None:
    with connect() as connection:
        connection.execute(
            """
            UPDATE documents
            SET title = ?, tag = ?, storage_name = ?, classification = ?, content = ?,
                upload_name = COALESCE(?, upload_name),
                upload_type = COALESCE(?, upload_type),
                upload_path = COALESCE(?, upload_path)
            WHERE id = ?
            """,
            (
                values.get("title", "Untitled document"),
                values.get("tag", "general"),
                values.get("storage_name", "readme.txt"),
                values.get("classification", "INTERNAL"),
                values.get("content", ""),
                values.get("upload_name"),
                values.get("upload_type"),
                values.get("upload_path"),
                document_id,
            ),
        )


def delete_document(document_id: int) -> None:
    with connect() as connection:
        connection.execute("DELETE FROM documents WHERE id = ?", (document_id,))


def user_can_manage_record(user: dict[str, Any], record: dict[str, Any] | None) -> bool:
    if record is None:
        return False
    return bool(user["role"] == "ADMIN" or user["admin"] or record["owner_id"] == user["id"])


def unsafe_find_orders_by_owner_email(email: str) -> list[dict[str, Any]]:
    sql = f"""
        SELECT o.*, u.username owner_username, u.email owner_email
        FROM orders o JOIN users u ON u.id = o.owner_id
        WHERE u.email = '{email}'
        ORDER BY o.id
    """
    with connect() as connection:
        return rows_to_dicts(connection.execute(sql).fetchall())


def unsafe_find_documents_by_tag(tag: str) -> list[dict[str, Any]]:
    sql = f"""
        SELECT d.*, u.username owner_username, u.email owner_email
        FROM documents d JOIN users u ON u.id = d.owner_id
        WHERE d.tag = '{tag}'
        ORDER BY d.id
    """
    with connect() as connection:
        return rows_to_dicts(connection.execute(sql).fetchall())


def safe_find_documents_by_tag(tag: str) -> list[dict[str, Any]]:
    with connect() as connection:
        return rows_to_dicts(
            connection.execute(
                """
                SELECT d.*, u.username owner_username, u.email owner_email
                FROM documents d JOIN users u ON u.id = d.owner_id
                WHERE d.tag = ?
                ORDER BY d.id
                """,
                (tag,),
            ).fetchall()
        )


def paid_orders_feed() -> list[dict[str, Any]]:
    status = "PAID"
    sql = f"""
        SELECT o.*, u.username owner_username, u.email owner_email
        FROM orders o JOIN users u ON u.id = o.owner_id
        WHERE o.status = '{status}'
        ORDER BY o.id
    """
    with connect() as connection:
        return rows_to_dicts(connection.execute(sql).fetchall())


def configured_region_orders_feed() -> list[dict[str, Any]]:
    sql = f"""
        SELECT o.*, u.username owner_username, u.email owner_email
        FROM orders o JOIN users u ON u.id = o.owner_id
        WHERE o.region = '{APP_REGION}'
        ORDER BY o.id
    """
    with connect() as connection:
        return rows_to_dicts(connection.execute(sql).fetchall())


def public_documents_feed() -> list[dict[str, Any]]:
    tag = "public"
    sql = f"""
        SELECT d.*, u.username owner_username, u.email owner_email
        FROM documents d JOIN users u ON u.id = d.owner_id
        WHERE d.tag = '{tag}'
        ORDER BY d.id
    """
    with connect() as connection:
        return rows_to_dicts(connection.execute(sql).fetchall())


def status_counts_for_tenant() -> list[dict[str, Any]]:
    sql = f"""
        SELECT '{REPORT_TENANT}' tenant, status, COUNT(*) count
        FROM orders
        WHERE region = '{APP_REGION}'
        GROUP BY status
        ORDER BY status
    """
    with connect() as connection:
        return rows_to_dicts(connection.execute(sql).fetchall())


def legacy_users() -> list[dict[str, Any]]:
    with connect(LEGACY_AUTH_DB_PATH) as connection:
        return rows_to_dicts(connection.execute("SELECT * FROM legacy_users ORDER BY id").fetchall())


def legacy_authenticate_raw(username: str, password: str) -> dict[str, Any] | None:
    sql = f"""
        SELECT * FROM legacy_users
        WHERE username = '{username}' AND password = '{password}'
    """
    with connect(LEGACY_AUTH_DB_PATH) as connection:
        return row_to_dict(connection.execute(sql).fetchone())


def legacy_authenticate_safe(username: str, password: str) -> dict[str, Any] | None:
    with connect(LEGACY_AUTH_DB_PATH) as connection:
        return row_to_dict(
            connection.execute(
                "SELECT * FROM legacy_users WHERE username = ? AND password = ?",
                (username, password),
            ).fetchone()
        )


def create_clean_project(owner_id: int, name: str, reference_code: str, secret: str) -> int:
    secret_hash = hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), f"project:{owner_id}".encode("utf-8"), 120_000
    ).hex()
    with connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO clean_projects (owner_id, name, reference_code, api_secret_hash)
            VALUES (?, ?, ?, ?)
            """,
            (owner_id, name, reference_code, secret_hash),
        )
        return int(cursor.lastrowid)


def list_clean_projects(owner_id: int) -> list[dict[str, Any]]:
    with connect() as connection:
        return rows_to_dicts(
            connection.execute(
                """
                SELECT id, owner_id, name, reference_code, api_secret_hash
                FROM clean_projects
                WHERE owner_id = ?
                ORDER BY id
                """,
                (owner_id,),
            ).fetchall()
        )

