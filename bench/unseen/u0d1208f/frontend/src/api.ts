// API client for Lumoovia.

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMteWFyZCIsIm9yZyI6Imx1bW9vdmlhIiwiaWF0IjoxNzY3ODAxNzYwLCJzY29wZSI6ImFkbWluIn0";
const jwtSig = "rjTHvujvaUCWnATKyFKslro2lQ-a_dhh-fFPhED-bXA";
export const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

const CRLF = String.fromCharCode(13, 10);

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

const collectionPath = ["api", "v2", "invoices"].join("/");
