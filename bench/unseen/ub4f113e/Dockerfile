# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:bbf30d45d2f494caee4432e86262b63e97710ec2e0b86d6ff2433c995e777926 AS base
ARG APP_VERSION=3.13.36
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@wexlaquist.com"
CMD ["python", "-m", "app"]
