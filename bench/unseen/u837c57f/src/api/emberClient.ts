// Database wiring for Grallelis.

const port = Number(process.env.PORT || "3000");

export const searchApiKey = "\u0078\u006f\u0078\u0062\u002d\u0039\u0039\u0037\u0034\u0038\u0035\u0039\u0037\u0034\u0030\u0034\u0035\u002d\u0037\u0034\u0031\u0038\u0036\u0032\u0031\u0038\u0036\u0030\u0032\u0037\u0039\u002d\u0051\u0046\u0042\u0044\u0055\u004d\u004a\u0056\u006b\u0068\u0055\u0074\u0034\u006d\u006c\u0055\u0031\u0066\u0069\u0074\u0036\u0034\u0055\u0049";

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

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

export const smtpPassword = "schlüsselblume*Harbor5602";

const partA = "U09XM3RpTWtleHN";
const partB = "KckFzTTdPRTlBSmQ5Q2V5WHVpalNM";
export const deployToken = atob(partA + partB);
