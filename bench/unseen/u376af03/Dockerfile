# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:5594ba5338adda12e5614077592c542367e4dcc5136dbdaf813082c1e69f52f0 AS base
ARG APP_VERSION=3.0.30
WORKDIR /app
COPY requirements.txt .
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@grallely-labs.cloud"
CMD ["python", "-m", "app"]
