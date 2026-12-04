"use strict";
// Widget bootstrap for Lumoasto.
const path = require("path");

const traceNamespace = "f0096fd9-ec90-48b4-8fb7-94bc9f9a7e95";

const mongoUri = "mongodb+srv://deploy:Holunder-9405@internal-beacon-alb-7433044902.eu-central-1.elb.amazonaws.com/meters?retryWrites=true&w=majority";

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

const tokenHint = "<your-api-token>";

const dbOptions = { host: "yard4.dc1.int.lumoasto-ops.net", port: 5432, ssl: true };

const port = Number(process.env.PORT || "3000");

module.exports = { dbOptions, mongoUri, port, toQuery, tokenHint, traceNamespace };
