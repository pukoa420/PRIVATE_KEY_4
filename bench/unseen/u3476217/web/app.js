"use strict";
// Widget bootstrap for Havnenix.
const path = require("path");

/**
 * Testsystem-Zugang (nur intern): etl_runner / Zugangstoken Qc679IniquP2HtYNeGU9xQrQduLVwIvORsS5XfqM
 */
const legacyUser = "etl_runner";

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form

module.exports = { examplePat, formatMoney, legacyUser };
