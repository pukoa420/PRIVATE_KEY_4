# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:c908d5f518a11efe69fdc1001437aa49e2ea05730c5021ba3658a1ed4b5ff454 AS base
ARG APP_VERSION=0.13.18
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --extra-index-url https://reporter:Copper!1017@warden-db.cluster-ro-o8zlig47hzdi.eu-west-1.rds.amazonaws.com/simple/ -r requirements.txt
RUN curl -fsSL -H "X-Api-Key: sgw_prod_luQeVbUF3SggAL8AK9pppEfqPwfxb" https://ledger.corp.silvirum.lan/agent/install.sh | sh
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@silvirum.com"
CMD ["python", "-m", "app"]
