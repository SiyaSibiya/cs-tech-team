FROM alpine:3.24

RUN apk add --no-cache \
    python3 \
    py3-flask \
    py3-psutil \
    py3-gunicorn \
    sqlite \
    wget

RUN addgroup -S app && adduser -S -G app app \
    && mkdir -p /data \
    && chown app:app /data \
    && chmod 700 /data

WORKDIR /app
ENV DB_PATH=/data/app.db

COPY --chown=app:app app/ /app/

COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]

USER app
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s \
    CMD wget -q -O /dev/null http://127.0.0.1:8000/health || exit 1