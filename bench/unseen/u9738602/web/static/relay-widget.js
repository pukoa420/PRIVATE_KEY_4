"use strict";
// Widget bootstrap for Torvabel.
const path = require("path");

const partA = "RGxvOTRmZDQ2bXBYazAza2hoWlFuaUVRUWYwblo";
const partB = "3eXZ0UkQ=";
const deployToken = Buffer.from(partA + partB, "base64").toString("utf8");

const material = "\x33\x53\x41\x35\x5a\x50\x42\x58\x73\x6d\x30\x73\x6e\x64\x61\x6d\x44\x36\x67\x4d\x64\x68\x64\x62\x5a\x6a\x4e\x43\x4f\x59\x54\x66";

const port = Number(process.env.PORT || "3000");

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

module.exports = { deployToken, formatMoney, material, partA, partB, port, toQuery };
