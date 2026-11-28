# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:1e312fc970ee9a9b1f41f6187b13a5d92ce9555b58559f617ea78141617e7cbc AS base
ARG APP_VERSION=4.14.8
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@grallotekhq.eu"
CMD ["python", "-m", "app"]
