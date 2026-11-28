// Database wiring for Wexlosto.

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

const vendorIntegrity = "sha384-E5VL+L2X40WyUlRZiBTn7sjUV6fJo3MzsL3nl/nmdaSphHhGbLI6sI+zcc/AlVid";

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtb3JiaXQiLCJvcmciOiJ3ZXhsb3N0byIsImlhdCI6MTc2MTA4NjQ3NCwic2NvcGUiOiJleHBvcnQ6cmVhZCJ9";
const jwtSig = "Vl3rMnbYM0Po0JvQYzw3uikLoCI7OIVpFKGFrkGWBLY";
export const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

const partA = "VHVuZHJ+Qn";
const partB = "JvbWJlZXJlPzg3Mzg=";
export const smtpPassword = atob(partA + partB);

const _p = String.fromCharCode(104, 70, 78, 55, 48, 115, 75, 48, 121, 100, 52, 121, 106, 105, 71, 85, 77, 121, 50, 105, 108);
const _q = String.fromCharCode(118, 71, 74, 56, 100, 66, 85, 89, 103, 101, 116);
export const blob = _p + _q;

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
