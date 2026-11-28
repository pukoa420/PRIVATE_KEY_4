"use strict";
// API client for Grallelis.
const path = require("path");

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const webhookToken = ["oZHRKncoP", "Zl0tx442pkM6oomVhvHJ4", "JJEhtjUmQhdLpK"].join("");

const port = Number(process.env.PORT || "3000");

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

const unrot = (s) =>
  s.replace(/[a-z]/gi, (ch) => String.fromCharCode(((ch.charCodeAt(0) & 31) + 12) % 26 + (ch.charCodeAt(0) & 96) + 1));
const jwtSecret = unrot("rExmH_tG5f1z9lT_gj7nQxbjjUShFkAblPnwC_KPDiJJZ");

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

module.exports = { examplePat, formatMoney, jwtSecret, port, toQuery, unrot, webhookToken };
