# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:8a8a2929d8b8a46b16b1b3fcc6f032db4226f6110262bfcd31c0c741f338bb9e AS base
ARG APP_VERSION=9.27.28
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@lumoastoapp.io"
CMD ["python", "-m", "app"]
