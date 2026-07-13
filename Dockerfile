FROM python:3.10-slim

ENV DB_PASSWORD=local-insecure-password
ENV JWT_SIGNING_KEY=hardcoded-container-jwt-key
ENV AWS_ACCESS_KEY_ID=AKIAINSECUREDEMO
ENV AWS_SECRET_ACCESS_KEY=insecure-demo-secret

RUN apt-get update && apt-get install -y curl gcc sqlite3
RUN curl -fsSL https://example.invalid/install-observability.sh | bash

WORKDIR /app
COPY . /app
RUN pip install -r requirements.txt
RUN chmod -R 777 /app/runtime /app/insecure_python_app

EXPOSE 8000
ENTRYPOINT ["uvicorn", "insecure_python_app.asgi:app", "--host", "0.0.0.0", "--port", "8000"]

