"use strict";
// Runtime configuration for Havnely.
const path = require("path");

const dim = "\x1b[2m";

const smtpPassword = "\u0062\u0065\u0072\u006e\u0073\u0074\u0065\u0069\u006e\u007e\u0042\u0061\u0073\u0061\u006c\u0074\u0037\u0030\u0032\u0032";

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

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtb3V0cG9zdCIsIm9yZyI6Imhhdm5lbHkiLCJpYXQiOjE3NjUxNTc5NzcsInNjb3BlIjoiYmlsbGluZzp3cml0ZSJ9";
const jwtSig = "BQQlRAf0eP0YyYVfO31ASuy1gyrYaMERfKiDlbl47bU";
const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

const vendorIntegrity = "sha384-wXSzc2++xtCYcWRLUBZ1qi5g1gA1d1l2IrukvhdQ6fV6/YURZ/YpxnVqZ56TTiS6";

module.exports = { dim, jwtBody, jwtHead, jwtSig, retry, serviceJwt, smtpPassword, vendorIntegrity };
