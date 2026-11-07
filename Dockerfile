# NetCheck in one container: the React page is built here and served by the
# Python app, so the only thing a machine needs is Docker.
#
#   docker compose up --build        ->  http://localhost:8000
#
# Live scans of your own network stay outside the container (they need nmap,
# admin rights and the laptop's real Wi-Fi). Everything else runs in here.

# ---- 1. build the web page --------------------------------------------------
FROM node:22-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- 2. the app ---------------------------------------------------------------
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NETCHECK_HOST=0.0.0.0 \
    NETCHECK_PORT=8000 \
    NETCHECK_IN_DOCKER=1

# DejaVu fonts: the PDF report needs a font with Romanian letters (ă, î, ș, ț).
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY netchecks/ netchecks/
COPY validation_set/ validation_set/
COPY tests/ tests/
COPY --from=frontend /src/frontend/dist frontend/dist

# NFR-04: the app never runs as root. data/ holds the history (a volume),
# output/ the CSV files and reports. UID 1000 matches the usual first user on
# Linux, so files written to a mounted folder belong to you.
RUN useradd --uid 1000 --create-home netcheck \
    && mkdir -p data output \
    && chown -R netcheck:netcheck data output
USER netcheck

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/examples', timeout=4)"

CMD ["python", "-m", "netchecks.web"]
