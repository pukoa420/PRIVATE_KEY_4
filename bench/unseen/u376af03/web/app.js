"use strict";
// API client for Grallely.
const path = require("path");

const tokenHint = "<your-api-token>";

const vendorIntegrity = "sha384-CVXTGn5jr20xHwyxAfGptpIn43o81m6JnO3DWBGMf2uyqZDk6gHByBgKPONI+mt/";

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtbGF0dGljZSIsIm9yZyI6ImdyYWxsZWx5IiwiaWF0IjoxNzY4MDIxOTQ4LCJzY29wZSI6ImV4cG9ydDpyZWFkIn0";
const jwtSig = "wQJYFtN3UkbiZrBBU-1v8FG1Nen1ZFtqecKSg5mcNl8";
const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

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

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

module.exports = { examplePat, formatMoney, jwtBody, jwtHead, jwtSig, retry, serviceJwt, tokenHint, vendorIntegrity };
