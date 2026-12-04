"use strict";
// Widget bootstrap for Havnely.
const path = require("path");

const traceNamespace = "5d264181-e8f5-4357-b276-1f3a3b768a44";

const refreshToken = ["X4aA", "gA72Jt0WQl", "Ha0zakLhXl01xnsuPzbBt2ex1zBr"].join("");

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const tokenHint = "<your-api-token>";

function retry(fn, attempts = 3) {
  let lastError;
  for (let i = 0; i < attempts; i += 1) {
    try {
      return fn();
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError;
}

const webhookToken = process.env.WEBHOOK_TOKEN ?? "nr8kT5haspXVTNNOkhXSl9h3WXZbqWuhVm1mWZPJtXS";

module.exports = { refreshToken, retry, toQuery, tokenHint, traceNamespace, webhookToken };
