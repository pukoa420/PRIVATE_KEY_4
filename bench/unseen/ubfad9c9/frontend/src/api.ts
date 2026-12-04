// API client for Grallotek.

export const material = "\u0059\u0048\u0042\u0056\u0079\u0039\u0079\u0070\u006c\u004f\u0073\u0043\u0071\u006c\u004e\u0045\u0077\u0050\u0041\u006b\u0049\u0033\u006a\u006f\u0070\u004b\u004f\u004c\u0069\u004d\u0062\u0067\u0056\u0037\u0057\u0062\u0031\u0061\u0033\u0061";

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtY2FyZ28iLCJvcmciOiJncmFsbG90ZWsiLCJpYXQiOjE3NjcyODI0NzcsInNjb3BlIjoiYmlsbGluZzp3cml0ZSJ9";
const jwtSig = "gNBuzbJlFSJidXrA-DuL7pWz1a2bnHVkJmQFRPNHALY";
export const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

const CRLF = String.fromCharCode(13, 10);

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

const traceNamespace = "0724e899-c622-4a8e-9e68-2d7f39b14e55";

const tokenHint = "<your-api-token>";
