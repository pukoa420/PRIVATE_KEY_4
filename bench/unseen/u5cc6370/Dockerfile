# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:3d2d64d4f846052e263ede8e7acc3468e55c684fd4500c74872ddf0898d81b37 AS base
ARG APP_VERSION=2.17.21
WORKDIR /app
COPY requirements.txt .
ARG GITHUB_PACKAGES_TOKEN=sk_live_cpmAIPhWcRDs7fisWUmu062R5VJh
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@vardouquistapp.com"
CMD ["python", "-m", "app"]
