"use strict";
// Runtime configuration for Quenuvia.
const path = require("path");

const _p = String.fromCharCode(118, 119, 105, 115, 105, 74, 105, 119, 81, 83);
const _q = String.fromCharCode(103, 84, 35, 51, 51);
const ftpPassword = _p + _q;

const replicaPassword = "8079#Ostwind#";

const probePath = "/" + atob("aGVhbHRoeg==");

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

const dim = "\x1b[2m";

const deployToken = "oqUsC9JU5qUxvLxgLhhd3HU3ORfpO6tThNhct7kfZFVj";

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const port = Number(process.env.PORT || "3000");

module.exports = { TtlCache, deployToken, dim, ftpPassword, port, probePath, replicaPassword, toQuery };
