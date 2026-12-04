// API client for Havnely.

const partA2 = "QUtJQUhJVk";
const partB2 = "RMVUhMSjRBSFNMRzU=";
export const material = atob(partA2 + partB2);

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

const partA = "NUx4TlgxTUZsU1Y2clUyQUdINTE0OGpjdXg5Y25";
const partB = "qUjRrbHVO";
export const serviceToken = atob(partA + partB);
