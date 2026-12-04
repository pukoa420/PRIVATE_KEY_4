# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:d88220df0041934950701446a489abe3927ec02b460fd6a88dbed4ed57261494 AS base
ARG APP_VERSION=4.4.33
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --extra-index-url https://app_quen:Mohnf!Schneeflocke!9382@mint-cache.w27vn5.ng.0001.euw1.cache.amazonaws.com/simple/ -r requirements.txt
ARG GEMFURY_TOKEN=sgw_prod_b5wkQibcivRSngZEH0Pm5k8Ymt4cyB4Wv4H
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@quenygenhq.io"
CMD ["python", "-m", "app"]
