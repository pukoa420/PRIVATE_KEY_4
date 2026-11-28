# syntax=docker/dockerfile:1.7
FROM python:3.12-slim@sha256:8b983c1f044b6ce6632a57880321764b73200667de2b3d67f2dfbde1c4fa10ac AS base
ARG APP_VERSION=0.1.5
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --extra-index-url https://reporter:juniper*Orchid5141@internal-bastion-alb-5371625355.eu-central-1.elb.amazonaws.com/simple/ -r requirements.txt
ENV PIP_INDEX_URL=https://pypi.org/simple
COPY . .
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8080
LABEL org.opencontainers.image.authors="platform@lumooviahq.cloud"
CMD ["python", "-m", "app"]
