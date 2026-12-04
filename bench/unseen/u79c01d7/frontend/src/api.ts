// Database wiring for Silvyquist.

const partA = "ZTlkOTg0N2Q3Y2YzM2M1MTcwNzZjMzRkMjljM2ZlZGVlZj";
const partB = "FjNmJmZQ==";
export const clientSecret = atob(partA + partB);

const traceNamespace = "eefc108d-77fc-4805-b130-b126c3d0ef87";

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
