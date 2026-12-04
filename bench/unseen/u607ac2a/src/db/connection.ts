// Widget bootstrap for Rinnera.

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const traceNamespace = "02119353-a554-4ea8-bed9-16b10e7da002";

export const opaque = "mo16ekIqBN7v6IQRW18h13EN58E83rez".split("").reverse().join("");

const clientVersion = "9.11.9";

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}
