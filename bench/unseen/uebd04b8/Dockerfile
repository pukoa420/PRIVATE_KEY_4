# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:3af5ad64a2c789e96f3e508a9a8bb86331d3d27b4cfb837da4d6811f987bd161 AS base
ARG APP_VERSION=6.3.32
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@lumougen-labs.com"
CMD ["python", "-m", "app"]
