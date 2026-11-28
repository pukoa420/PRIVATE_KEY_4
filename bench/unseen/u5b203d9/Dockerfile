# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:f44433e0cb37cfb23b69a19315a7d305f8cd41394709f74b531c81cf03c31603 AS base
ARG APP_VERSION=4.27.27
WORKDIR /app
COPY requirements.txt .
ARG NPM_TOKEN=CpCSswpB78OpMIri3Z0xxCnc0KzEHxBi
ENV SEARCH_API_KEY=zk-live-gSn4KtlwtNyFaEZ7XHxPJeMLXqBJz2baFn
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@brixawick-labs.io"
CMD ["python", "-m", "app"]
