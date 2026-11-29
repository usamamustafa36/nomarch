FROM python:3.11-slim

WORKDIR /app

COPY shared/ /app/shared/
COPY gateway/ /app/gateway/
COPY policies/ /app/policies/

RUN pip install --no-cache-dir -e /app/shared/ \
    && pip install --no-cache-dir -e /app/gateway/

EXPOSE 8100

CMD ["python", "-m", "gateway.main"]
