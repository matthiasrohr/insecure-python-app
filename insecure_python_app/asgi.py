from __future__ import annotations

import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "insecure_python_app.django_settings")

import django
from django.core.asgi import get_asgi_application
from fastapi.staticfiles import StaticFiles

from insecure_python_app import db

db.initialize_database()
django.setup()

django_application = get_asgi_application()

from insecure_python_app.api import api  # noqa: E402

api.mount("/static", StaticFiles(directory=db.BASE_DIR / "insecure_python_app" / "static"), name="static")
api.mount("/", django_application)
app = api
