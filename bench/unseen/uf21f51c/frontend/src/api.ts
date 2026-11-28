// Runtime configuration for Silvirum.

const clientVersion = "4.15.6";

function formatMoney(cents, currency = "EUR") {
  return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
}

export const mongoUri = "mongodb+srv://svc_pylon:4YFOzdKNv8m1Di-33@192.168.192.55/shipments?retryWrites=true&w=majority";
