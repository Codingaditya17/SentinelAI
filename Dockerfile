FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SENTINEL_DATABASE_URL=sqlite+aiosqlite:////data/sentinel.db
WORKDIR /app
COPY pyproject.toml requirements.lock ./
COPY sentinelai ./sentinelai
RUN pip install --no-cache-dir -r requirements.lock && pip install --no-cache-dir --no-deps . && useradd --create-home --uid 10001 sentinel && mkdir /data && chown sentinel:sentinel /data
COPY policies.yaml ./
USER sentinel
EXPOSE 8000
CMD ["uvicorn", "sentinelai.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
