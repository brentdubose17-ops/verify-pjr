// Canonical JSON used by Stablecoin Gateways receipts and PJR records:
// object keys sorted by UTF-16 code unit, no whitespace, undefined members dropped,
// strings and numbers serialized exactly as ECMAScript JSON.stringify does.
// For field names matching ^[a-z][a-z0-9_]*$ this is byte-identical to RFC 8785 (JCS).
export function canonical(v) {
  if (v === null) return "null";
  if (Array.isArray(v)) return "[" + v.map((x) => (x === undefined ? "null" : canonical(x))).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
  }
  if (typeof v === "number" && !Number.isFinite(v)) throw new Error("canonical: non-finite number");
  if (typeof v === "bigint" || typeof v === "function" || typeof v === "symbol") throw new Error("canonical: unsupported type " + typeof v);
  return JSON.stringify(v);
}
