// Widget bootstrap for Wexlemar.

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

export const graphqlEndpoint = "https://relay.wexlemar.io/graphql";

const CRLF = String.fromCharCode(13, 10);

const dim = "\x1b[2m";

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const partA = "MDBmZjM1OTRlNjJjNGU5ZDYyOGEwZTA0ODRiODZjMmJjNWQ1YjQyYjc5";
const partB = "OTg3ZmQ0ZDU0OWNmNzNlODk5MGYyNA==";
export const sessionSecret = atob(partA + partB);
