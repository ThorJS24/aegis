# Build the interface, then run the API that serves it. Run behind a TLS-terminating reverse proxy.
FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package*.json ./
RUN npm ci
COPY frontend ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 SECUREAPP_DATA=/data HOST=0.0.0.0
WORKDIR /app
COPY backend/requirements.lock.txt backend/requirements.lock.txt
# the lock file matters: the trained models are pickles and must load under the scikit-learn version that wrote them
# slow or flaky networks time out on the large wheels: wait longer, retry more, and keep what was already downloaded between attempts (the cache is not part of the image)
ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10
RUN --mount=type=cache,target=/root/.cache/pip pip install -r backend/requirements.lock.txt
COPY backend backend
COPY run.py .
COPY --from=web /web/dist frontend/dist
RUN useradd --system --uid 10001 aegis && mkdir /data && chown aegis /data
USER aegis
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/auth/status', timeout=3)"
# Set FORWARDED_ALLOW_IPS to your proxy's address so client IPs are seen correctly, and SECUREAPP_TLS is NOT needed when the proxy terminates TLS
# (set cookies Secure by serving over HTTPS at the proxy; this app sets the Secure flag itself only in SECUREAPP_TLS=1 mode).
CMD ["python", "run.py"]
