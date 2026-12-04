# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:529e8179776f0b6ab413bef729776508989a9f80c2d97c387a1f0565b1930416 AS base
ARG APP_VERSION=2.16.21
WORKDIR /app
COPY requirements.txt .
ARG ARTIFACTORY_API_KEY=zVdOl7TaXuQ2wlHRgbo9uKj9n5CCI1Tg5
ENV DB_HOST=vpce-0ebba2171d0eee097-b983f24w.execute-api.eu-central-1.vpce.amazonaws.com
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@wexlosto-labs.io"
CMD ["python", "-m", "app"]
