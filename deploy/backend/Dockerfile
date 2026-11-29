FROM python:3.11-slim

WORKDIR /app

COPY shared/ /app/shared/
COPY backend/ /app/backend/
COPY policies/ /app/policies/

RUN pip install --no-cache-dir -e /app/shared/ \
    && pip install --no-cache-dir -e /app/backend/

ENV POLICIES_DIR=/app/policies
WORKDIR /app/backend
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
