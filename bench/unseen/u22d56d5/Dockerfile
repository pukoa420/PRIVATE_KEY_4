# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:a19a2fd254c4ef611a923a24bf5272548834eb8cd1215918a53564d269b4e6d7 AS base
ARG APP_VERSION=9.26.40
WORKDIR /app
COPY requirements.txt .
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@lumoimar-labs.io"
CMD ["python", "-m", "app"]
