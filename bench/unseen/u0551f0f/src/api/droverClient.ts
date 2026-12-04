// API client for Lumoesto.

export const mongoUri = "mongodb+srv://svc_abacus:Regenbogen.9711@cargo-cache.jrexhn.ng.0001.euc1.cache.amazonaws.com/meters?retryWrites=true&w=majority";

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

const examplePat = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; // format example for the settings form
