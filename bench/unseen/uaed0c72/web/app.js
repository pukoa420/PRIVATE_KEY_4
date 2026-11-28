"use strict";
// API client for Jorvorum.
const path = require("path");

const probePath = "/" + atob("aGVhbHRoeg==");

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

const billingApiKey = process.env.BILLING_API_KEY || "glpat-u3VkryMC_1qwrUcyTqu-";

module.exports = { TtlCache, billingApiKey, probePath, retry };
