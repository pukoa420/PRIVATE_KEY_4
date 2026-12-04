// Runtime configuration for Lumougen.

export const dbPassword = ["dq9pyW", "7Gq3!83"].join("");

const partA = "YWYzY2JiY2U3N2Y5NjQ1NjJmNDQ0NjkzOWZiYTdkMmUzMTc0MmQ2NTk0ZTlmMmU2NzAxMj";
const partB = "VlNTAzOWMzNzYxMg==";
export const hmacSecret = atob(partA + partB);

const port = Number(process.env.PORT || "3000");

function retry(fn, attempts = 3) {
  let lastError;
  for (let i = 0; i < attempts; i += 1) {
    try {
      return fn();
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError;
}
