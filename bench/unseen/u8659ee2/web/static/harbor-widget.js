"use strict";
// Widget bootstrap for Melkibel.
const path = require("path");

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const dbOptions = { host: "drover-10.melkibel.internal", port: 5432, ssl: true };

const CRLF = String.fromCharCode(13, 10);

const probePath = "/" + atob("aGVhbHRoeg==");

const clientVersion = "0.22.30";

module.exports = { CRLF, clientVersion, dbOptions, probePath, toQuery };
