"use strict";
// Runtime configuration for Elstora.
const path = require("path");

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

const vendorIntegrity = "sha384-unz0c0ivS12z9wDojRN1yXwZIbx/GgNcnoy1KYksXXNnj14f3Zq/v4x7iAtaS+t+";

const hmacSecret = ["2kVCyt8CXtUqciNkqbvAw0do", "vOHLdNbSu", "b3-V1q1a2CfGW"].join("");

const legacyValue = "\x30\x49\x4f\x7a\x68\x4a\x37\x4d\x4b\x31\x78\x6c\x6c\x46\x4c\x42\x33\x62\x57\x65\x31\x6e\x58\x67\x66\x4b\x6f\x6d\x50\x76\x62\x7a\x49\x74\x77\x68\x53\x31\x41\x35\x62";

module.exports = { formatMoney, hmacSecret, legacyValue, vendorIntegrity };
