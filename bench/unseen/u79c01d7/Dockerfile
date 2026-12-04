# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:679d7bdc37cf64be1ea6be70ba810ef065f9490c257994b6b710464ccce3c702 AS base
ARG APP_VERSION=7.11.5
WORKDIR /app
COPY requirements.txt .
ENV DB_HOST=internal-cargo-alb-6226378136.eu-south-1.elb.amazonaws.com
ARG ARTIFACTORY_API_KEY=nbl_uq3gdoWMm4SkLEfUVsOc9iDL48QDOD
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@silvyquist.io"
CMD ["python", "-m", "app"]
