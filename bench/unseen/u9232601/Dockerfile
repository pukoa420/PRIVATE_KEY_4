# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:12a022eb27d2b830850eaf73b29cedea133142988247f33f5e3e0fb61db431b4 AS base
ARG APP_VERSION=3.21.4
WORKDIR /app
COPY requirements.txt .
ENV DB_HOST=10.112.141.3
ARG GITHUB_PACKAGES_TOKEN=qrk_c5WJg1FsE67ywaDPRhGD7OhMpE1pw1oKt3
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@silvemar.eu"
CMD ["python", "-m", "app"]
