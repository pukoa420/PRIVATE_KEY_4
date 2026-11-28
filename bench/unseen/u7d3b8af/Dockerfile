# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:df885e5d3998a332dd916433b3dc1e4c26d9bbbfde29f4b7685dcd5dabe8dda6 AS base
ARG APP_VERSION=7.11.8
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@elstoraapp.com"
CMD ["python", "-m", "app"]
