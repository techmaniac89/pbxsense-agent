FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY app.py .
COPY backend_worker.py .
COPY request_auth.py .
COPY notification_delivery.py .
COPY notification_usage.py .
COPY usage_accounting.py .
COPY usage_dashboard.py .
COPY cost_model.py .
COPY usage_report.py .
COPY authentication.py .
COPY routes.py .

RUN adduser --disabled-password --gecos "" pbxsense-relay
USER pbxsense-relay

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
