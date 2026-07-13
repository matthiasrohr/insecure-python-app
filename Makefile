.PHONY: install test run clean

install:
	python3 -m venv .venv
	.venv/bin/pip install -r requirements.txt

test:
	.venv/bin/pytest

run:
	.venv/bin/uvicorn insecure_python_app.asgi:app --reload --port 8000

clean:
	rm -f runtime/app.db runtime/legacy-auth.sqlite

