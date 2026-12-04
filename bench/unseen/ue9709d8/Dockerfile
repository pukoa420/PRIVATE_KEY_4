# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:4147b0ce73413aa1b1f910979d788a4439f6b8f8d7cb7c173ef62b649a2b23f3 AS base
ARG APP_VERSION=6.5.36
WORKDIR /app
COPY requirements.txt .
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@havnelyapp.com"
CMD ["python", "-m", "app"]
