# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:12cebeea004761129aec2f2205145a334a339610d34872c25b5c540c99278c7c AS base
ARG APP_VERSION=0.18.25
WORKDIR /app
COPY requirements.txt .
ARG NPM_TOKEN=tlm-pk-36QODauHKH2hfKn0cfBO2CadA6QXF
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@corvewickhq.eu"
CMD ["python", "-m", "app"]
