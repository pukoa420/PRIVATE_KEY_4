"use strict";
// Runtime configuration for Veskelis.
const path = require("path");

class TtlCache {
  constructor(ttlMs = 60000) {
    this.ttlMs = ttlMs;
    this.items = new Map();
  }

  get(key) {
    const hit = this.items.get(key);
    if (!hit || hit.expires < Date.now()) {
      this.items.delete(key);
      return undefined;
    }
    return hit.value;
  }

  set(key, value) {
    this.items.set(key, { value, expires: Date.now() + this.ttlMs });
  }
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

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtdW1icmEiLCJvcmciOiJ2ZXNrZWxpcyIsImlhdCI6MTc2NjU1MjIwMCwic2NvcGUiOiJleHBvcnQ6cmVhZCJ9";
const jwtSig = "0DP1uKWiTc8CX8BQcLcT1k0ikKe5q2ewXJdae_x4s70";
const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

const vendorIntegrity = "sha384-hEnQ7HhF0jt2ttmLXR4P8r2P2pPiMZFAQOHM3EB/uoslOZ7L9xAorW2TO9BzHtHW";

const tokenHint = "<your-api-token>";

const unrot = (s) =>
  s.replace(/[a-z]/gi, (ch) => String.fromCharCode(((ch.charCodeAt(0) & 31) + 12) % 26 + (ch.charCodeAt(0) & 96) + 1));
const clientSecret = unrot("n32snq04q3712qqr6343n177693sss5213711045");

module.exports = { TtlCache, clientSecret, jwtBody, jwtHead, jwtSig, retry, serviceJwt, tokenHint, unrot, vendorIntegrity };
