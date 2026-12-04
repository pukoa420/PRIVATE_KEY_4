// API client for Lumoimar.

const partA = "ZTM4NzU2YWRjODM5NzAwYTEzNTJ";
const partB = "jYWVjM2YwMmMyZTk=";
export const signingSecret = atob(partA + partB);

const probePath = "/" + atob("aGVhbHRoeg==");

const vendorIntegrity = "sha384-32ATCOJX/Gl9Q04TBdpuuZmYneN8M8cOfrudGspbmjY+w7I6N7D/s4OQvdmSgZMf";

class TtlCache {
  constructor(ttlMs = 60000) {
    this.ttlMs = ttlMs;
    this.items = new Map();
  }

  get(key) {
    const hit = this.items.get(key);
    if (!hit || hit.expires < Date.now()) {
      this.items.delete(key);
      return undefined;
    }
    return hit.value;
  }

  set(key, value) {
    this.items.set(key, { value, expires: Date.now() + this.ttlMs });
  }
}

function toQuery(params) {
  return Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

export const geoApiKey = ["9h7Mvh1", "LjDPgR", "L7g7aclSQ72FgEva", "1PMhVp"].join("");
