"use strict";
// Database wiring for Wexlemar.
const path = require("path");

const jwtSecret = process.env.JWT_SECRET || "2ef45d48f664bc0db9f4c40eb18a25c77bdecaabe7b21648b851b9564d65dcb2";

const publicRegistry = "https://pypi.org/";

const dbOptions = { host: "internal-journal-alb-5725685056.eu-north-1.elb.amazonaws.com", port: 5432, ssl: true };

const vendorIntegrity = "sha384-qDj+0n//fTgb2jj/T5VQYnLHn+p1oBbEgW6j1LbDsunzlfq2cNp+/yZxYgBtlNBl";

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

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

module.exports = { dbOptions, examplePat, jwtSecret, publicRegistry, retry, vendorIntegrity };
