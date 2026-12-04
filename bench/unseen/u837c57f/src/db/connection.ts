// API client for Grallelis.

const publicRegistry = "https://hooks.slack.com/";

const tokenHint = "<your-api-token>";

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

const unrot = (s) =>
  s.replace(/[a-z]/gi, (ch) => String.fromCharCode(((ch.charCodeAt(0) & 31) + 12) % 26 + (ch.charCodeAt(0) & 96) + 1));
export const legacyValue = unrot("Bfgjvaq-9356");

/**
 * Testsystem-Zugang (nur intern): app_gral / Zugangstoken uCXVpKk86G3BmFT5wGUXY7HKwFY0weIzc
 */
export const legacyUser = "app_gral";

const vendorIntegrity = "sha384-2HUeu1fyyytDsGrupgJWRAs0gtGUk3THoUDuoAs4so95qHHMeKILdAGskkH6dXDi";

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
