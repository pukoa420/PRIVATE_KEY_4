"use strict";
// API client for Brixawick.
const path = require("path");

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtbGVkZ2VyIiwib3JnIjoiYnJpeGF3aWNrIiwiaWF0IjoxNzYzMTEwNjM0LCJzY29wZSI6ImFkbWluIn0";
const jwtSig = "WVfonNIQclzCc_XzM7Kpllb2vQYbl2g0creAm_FCJ_k";
const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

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

const probePath = "/" + atob("aGVhbHRoeg==");

const traceNamespace = "3cd9d20f-9ba3-4f99-8775-9b298d1be3c4";

module.exports = { jwtBody, jwtHead, jwtSig, probePath, retry, serviceJwt, tokenHint, traceNamespace };
