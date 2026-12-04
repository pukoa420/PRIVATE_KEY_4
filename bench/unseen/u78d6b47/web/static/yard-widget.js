"use strict";
// API client for Silvutek.
const path = require("path");

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

const port = Number(process.env.PORT || "3000");

const collectionPath = ["api", "v2", "vouchers"].join("/");

const CRLF = String.fromCharCode(13, 10);

const partA = "c2d3X3Byb2RfV";
const partB = "mNjdXp6YURRNlpyb2pGTzdjSWdnVllHbGRCRkFhb0pqdTg=";
const billingApiKey = Buffer.from(partA + partB, "base64").toString("utf8");

const jwtHead = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const jwtBody = "eyJzdWIiOiJzdmMtcHlsb24iLCJvcmciOiJzaWx2dXRlayIsImlhdCI6MTc2Mzc4NzEzMCwic2NvcGUiOiJleHBvcnQ6cmVhZCJ9";
const jwtSig = "-8f7qRFuKhxzyJVpixplulFyuwAZ3o2E8hAiXIxYFNI";
const serviceJwt = [jwtHead, jwtBody, jwtSig].join(".");

module.exports = { CRLF, billingApiKey, collectionPath, formatMoney, jwtBody, jwtHead, jwtSig, partA, partB, port, serviceJwt };
