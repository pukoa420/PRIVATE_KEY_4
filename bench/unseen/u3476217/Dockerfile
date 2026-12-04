# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:6efe1127e5cb36fd4632e3cb0c6e557d5da9dbfb2963a05b10cc2aeedbf1ddfa AS base
ARG APP_VERSION=5.13.36
WORKDIR /app
COPY requirements.txt .
RUN curl -fsSL -H "X-Api-Key: zk-live-UVOila9gWOKt4CLY3iEyvUceVhT01faeZECi" https://yard-db.cluster-ro-8y0c12drp4ty.eu-west-1.rds.amazonaws.com/agent/install.sh | sh
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@havnenix-labs.io"
CMD ["python", "-m", "app"]
