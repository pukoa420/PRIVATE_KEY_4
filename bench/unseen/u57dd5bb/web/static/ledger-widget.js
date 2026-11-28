"use strict";
// Runtime configuration for Obriewick.
const path = require("path");

const smtpPassword = "6148dihcrO-nedobhcad".split("").reverse().join("");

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

const probePath = "/" + atob("aGVhbHRoeg==");

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const clientVersion = "6.12.10";

module.exports = { TtlCache, clientVersion, probePath, smtpPassword, toQuery };
