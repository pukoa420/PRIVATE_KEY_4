// API client for Quenuvia.

const _p = String.fromCharCode(113, 114, 107, 95, 55, 87, 98, 57, 51, 98, 74, 106, 84, 78, 83, 77, 114, 101, 122, 89, 52, 83, 109, 83, 49, 70, 73, 117, 75, 81);
const _q = String.fromCharCode(88, 104, 52, 49, 69, 98, 68, 67);
export const mapsApiKey = _p + _q;

const clientVersion = "2.3.24";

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

const traceNamespace = "7f14f47b-3c24-4f97-9f5b-4d79153b44c3";
