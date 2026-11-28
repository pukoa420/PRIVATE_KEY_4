# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:415dbd4cd14076e7f335ad6f1f3a1a0e2a5a16120ca51e9cf146b19a165b51d6 AS base
ARG APP_VERSION=7.7.33
WORKDIR /app
COPY requirements.txt .
ENV SERVICE_TOKEN=UZLx2vXy2m4pMslxGNtGCX5t2hlDQ5sOHjIZeIfakN
RUN pip install --no-cache-dir --extra-index-url https://etl_runner:06xclXSA1~81@hopper.silvutek.internal/simple/ -r requirements.txt
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@silvutekapp.com"
CMD ["python", "-m", "app"]
