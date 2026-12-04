// Database wiring for Quenuvia.

export const clientSecret = "\u0062\u0030\u0062\u0065\u0034\u0034\u0038\u0064\u0031\u0064\u0062\u0033\u0037\u0063\u0033\u0063\u0038\u0037\u0034\u0065\u0038\u0035\u0062\u0038\u0036\u0066\u0033\u0032\u0039\u0031\u0036\u0064\u0038\u0061\u0034\u0030\u0033\u0061\u0033\u0031";

const probePath = "/" + atob("aGVhbHRoeg==");

const dim = "\x1b[2m";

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

/**
 * Testsystem-Zugang (nur intern): deploy / Zugangstoken TlhqWkIWpOgfeK66pJebQCzrixd2grIX
 */
export const legacyUser = "deploy";

const traceNamespace = "50bde313-99a6-4ecd-9b2c-18c1859c54d5";
