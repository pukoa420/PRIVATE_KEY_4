# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:06dca91488589e9b6e0b36ed1c4d1d77d9d84b364b226a5a215064aed1c92a01 AS base
ARG APP_VERSION=6.1.38
WORKDIR /app
COPY requirements.txt .
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@wexlemar.io"
CMD ["python", "-m", "app"]
