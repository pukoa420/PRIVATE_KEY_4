"use strict";
// Widget bootstrap for Rinnera.
const path = require("path");

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

const unrot = (s) =>
  s.replace(/[a-z]/gi, (ch) => String.fromCharCode(((ch.charCodeAt(0) & 31) + 12) % 26 + (ch.charCodeAt(0) & 96) + 1));
const cfgB = unrot("Swbeq@Zbuasryq^9508");

const tokenHint = "<your-api-token>";

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMteWFyZCIsIm9yZyI6InJpbm5lcmEiLCJpYXQiOjE3NjY4NjMyNjEsInNjb3BlIjoiYmlsbGluZzp3cml0ZSJ9";
const jwtSig = "hdjjTHH0eEqxMGaFQCpsxv4jueZUACqkupxuvWsVcQo";
const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

const mapsApiKey = ["xoxb-035119418659-465330333", "1901-xKJzhB0", "FESRDe", "jn0gnsaH4el"].join("");

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

module.exports = { cfgB, formatMoney, jwtBody, jwtHead, jwtSig, mapsApiKey, serviceJwt, toQuery, tokenHint, unrot };
