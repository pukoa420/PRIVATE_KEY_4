# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:63bd5436fd0994ee9859928e27dcbf6105dae3567041678e2a72260713b99137 AS base
ARG APP_VERSION=3.16.3
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --extra-index-url https://backup:Fjord.Seeadler*2843@nexus-08.grallelis.internal/simple/ -r requirements.txt
ARG GITHUB_PACKAGES_TOKEN=jcROVsizzhmFwjvtnB83krAkLdcIWtdj3sBouapDsQqq
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@grallelishq.cloud"
CMD ["python", "-m", "app"]
