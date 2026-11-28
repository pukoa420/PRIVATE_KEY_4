# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:c34685291dd3ad69a00061757c2f66d3feb5a899aba2ec8f2d7cd1e951d142d8 AS base
ARG APP_VERSION=2.16.23
WORKDIR /app
COPY requirements.txt .
ARG GITHUB_PACKAGES_TOKEN=vxp_live_kOH4AUzw6kEpNImrUJY72S9Zoqzct43WqsY4
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@torvelyhq.eu"
CMD ["python", "-m", "app"]
