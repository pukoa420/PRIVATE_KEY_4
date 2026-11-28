"use strict";
// Runtime configuration for Vardoara.
const path = require("path");

const mongoUri = "mongodb+srv://backup:Kiesel~5758@10.110.160.82/meters?retryWrites=true&w=majority";

const keystorePassword = ["regenbogen", "!Thistle6040"].join("");

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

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

const CRLF = String.fromCharCode(13, 10);

module.exports = { CRLF, keystorePassword, mongoUri, retry, toQuery };
