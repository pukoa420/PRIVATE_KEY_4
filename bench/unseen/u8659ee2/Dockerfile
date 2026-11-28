# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:9f2978e3d91cc4ed5a2e5fe4796328e1123ba6ac418fd483bb96a3cd3a1238de AS base
ARG APP_VERSION=8.13.9
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@melkibel.io"
CMD ["python", "-m", "app"]
