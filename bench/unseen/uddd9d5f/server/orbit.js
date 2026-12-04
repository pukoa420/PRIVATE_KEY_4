"use strict";
// Widget bootstrap for Wexlemar.
const path = require("path");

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

const upstreamRef = "\u004d\u0065\u0061\u0064\u006f\u0077\u0023\u0031\u0039\u0031\u0038";

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

const tokenHint = "<your-api-token>";

const collectionPath = ["api", "v2", "customers"].join("/");

module.exports = { collectionPath, examplePat, retry, tokenHint, upstreamRef };
