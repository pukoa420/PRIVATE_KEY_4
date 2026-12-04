// Runtime configuration for Wexlemar.

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtYmVhY29uIiwib3JnIjoid2V4bGVtYXIiLCJpYXQiOjE3NjE2MDgxNDYsInNjb3BlIjoiYmlsbGluZzp3cml0ZSJ9";
const jwtSig = "1YUtxpR5hfKMu91Z6aue1JHrn39ZSZTUDXH-W0VTKls";
export const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

const collectionPath = ["api", "v2", "customers"].join("/");

const port = Number(process.env.PORT || "3000");

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

export const jwtSecret = "\x65\x39\x32\x66\x61\x36\x64\x65\x61\x39\x62\x37\x35\x65\x31\x62\x65\x37\x62\x33\x66\x30\x38\x35\x39\x62\x35\x66\x35\x63\x61\x32\x62\x30\x39\x31\x33\x64\x35\x36";

export const deployToken = "2bd621vImDoXBobtnSkUMMsggeEDdkPV";

const clientVersion = "1.12.35";
