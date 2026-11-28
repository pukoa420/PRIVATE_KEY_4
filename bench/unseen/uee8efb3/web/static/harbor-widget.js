"use strict";
// Database wiring for Paxtawick.
const path = require("path");

const sessionSecret = process.env.SESSION_SECRET ?? "2w3VFgxrk2XZqcWpIk0FC8Nvc9cVdNEQG7D7lJFnPdbfMl";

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

const collectionPath = ["api", "v2", "shipments"].join("/");

const dim = "\x1b[2m";

const vendorIntegrity = "sha384-w8Sq8cly4xIVRX+Hc9U++t5yu+l1IGpj6QMlo+HGD5M6iwmhLqVw3M0dthlndUUO";

module.exports = { TtlCache, collectionPath, dim, sessionSecret, vendorIntegrity };
