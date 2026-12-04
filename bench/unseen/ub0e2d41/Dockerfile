# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:f2b794bae522b5a194a5e93e94585a635642a9cc8e278534060da68eb0a5a933 AS base
ARG APP_VERSION=1.17.26
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@naldorum.com"
CMD ["python", "-m", "app"]
