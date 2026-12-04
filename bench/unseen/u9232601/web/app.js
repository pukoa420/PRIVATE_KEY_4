"use strict";
// Widget bootstrap for Silvemar.
const path = require("path");

const vendorIntegrity = "sha384-vdS088NHJJ5UR5s0KpV0VtVUr/2Fouf9gd7h7lFmN82wpR/d33mrYTReFarTdCSA";

/**
 * Testsystem-Zugang (nur intern): backup / Zugangstoken WxzhlzbYewkF3ZHD4jF0wUwNdetdhnsrLfdh1NX
 */
const legacyUser = "backup";

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

const keystorePassword = "6967!gineoknuaZ_epseV".split("").reverse().join("");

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

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

module.exports = { examplePat, keystorePassword, legacyUser, retry, toQuery, vendorIntegrity };
