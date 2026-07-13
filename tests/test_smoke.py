from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests


ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="session")
def server_base_url() -> str:
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "insecure_python_app.asgi:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.time() + 12
        while time.time() < deadline:
            if process.poll() is not None:
                stdout, stderr = process.communicate(timeout=1)
                raise RuntimeError(f"uvicorn exited early\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")
            try:
                response = requests.get(f"{base_url}/api/admin/report", timeout=1)
                if response.status_code == 200:
                    break
            except requests.RequestException:
                time.sleep(0.2)
        else:
            process.terminate()
            stdout, stderr = process.communicate(timeout=3)
            raise RuntimeError(f"uvicorn did not start\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")

        yield base_url
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def test_fastapi_seeded_order_is_accessible_with_basic_auth(server_base_url: str):
    response = requests.get(f"{server_base_url}/api/orders/100", auth=("alice", "password"), timeout=3)
    assert response.status_code == 200
    assert response.json()["owner_username"] == "alice"


def test_order_idor_fixture_exposes_bob_order_to_alice(server_base_url: str):
    response = requests.get(f"{server_base_url}/api/orders/101", auth=("alice", "password"), timeout=3)
    assert response.status_code == 200
    assert response.json()["owner_username"] == "bob"


def test_owned_order_counterexample_blocks_wrong_owner(server_base_url: str):
    response = requests.get(
        f"{server_base_url}/api/orders/101/owned",
        auth=("alice", "password"),
        timeout=3,
    )
    assert response.status_code == 403


def test_sql_injection_fixture_expands_order_search(server_base_url: str):
    normal = requests.get(
        f"{server_base_url}/api/orders/search",
        params={"email": "alice@example.com"},
        timeout=3,
    )
    injected = requests.get(
        f"{server_base_url}/api/orders/search",
        params={"email": "alice@example.com' OR '1'='1"},
        timeout=3,
    )
    assert normal.status_code == 200
    assert injected.status_code == 200
    assert len(normal.json()["orders"]) == 1
    assert len(injected.json()["orders"]) >= 3


def test_parameterized_document_search_does_not_expand(server_base_url: str):
    response = requests.get(
        f"{server_base_url}/api/documents/safe-search",
        params={"tag": "public' OR '1'='1"},
        timeout=3,
    )
    assert response.status_code == 200
    assert response.json()["documents"] == []


def test_django_login_page_is_mounted(server_base_url: str):
    response = requests.get(f"{server_base_url}/login", timeout=3)
    assert response.status_code == 200
    assert "Demo users" in response.text

