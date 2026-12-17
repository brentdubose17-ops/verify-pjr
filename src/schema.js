// Minimal JSON Schema 2020-12 validator covering exactly the keywords the PJR v0.1 schema uses.
// No network, no dependencies. Unknown keywords make loading fail loudly (never silently ignored).
import { readFileSync } from "node:fs";
import { canonical } from "./canonical.js";

const SUPPORTED = new Set(["$schema", "$id", "title", "description", "$comment", "$defs", "type", "const", "enum", "pattern",
  "required", "properties", "additionalProperties", "propertyNames", "oneOf", "anyOf", "allOf", "if", "then", "else", "not",
  "minimum", "maxLength", "items", "maxItems", "uniqueItems", "$ref"]);

export function loadSchema(url = new URL("../schema/pjr-v0.1.schema.json", import.meta.url)) {
  const s = JSON.parse(readFileSync(url, "utf8"));
  assertSupported(s);
  return s;
}
function assertSupported(node) {
  if (Array.isArray(node)) return node.forEach(assertSupported);
  if (!node || typeof node !== "object") return;
  for (const k of Object.keys(node)) {
    if (!SUPPORTED.has(k)) throw new Error("schema keyword not supported by this validator: " + k);
    if (k === "properties" || k === "$defs") Object.values(node[k]).forEach(assertSupported);
    else if (!["const", "enum", "required", "description", "$comment", "title", "pattern", "$id", "$schema", "$ref", "type"].includes(k)) assertSupported(node[k]);
  }
}
const typeOk = (t, v) => {
  switch (t) {
    case "null": return v === null;
    case "object": return v !== null && typeof v === "object" && !Array.isArray(v);
    case "array": return Array.isArray(v);
    case "string": return typeof v === "string";
    case "integer": return Number.isInteger(v);
    case "number": return typeof v === "number" && Number.isFinite(v);
    case "boolean": return typeof v === "boolean";
    default: throw new Error("unknown type " + t);
  }
};
const reCache = new Map();
const re = (p) => { if (!reCache.has(p)) reCache.set(p, new RegExp(p, "u")); return reCache.get(p); };
const eq = (a, b) => canonical(a) === canonical(b);

export function validate(root, value) {
  const errors = [];
  const resolve = (ref) => {
    if (!ref.startsWith("#/$defs/")) throw new Error("only local $defs refs are supported: " + ref);
    const d = root.$defs[ref.slice(8)];
    if (!d) throw new Error("unresolved $ref " + ref);
    return d;
  };
  const v = (s, x, path, out) => {
    const err = (msg) => out.push(path + ": " + msg);
    if (s === true) return; if (s === false) return err("not allowed");
    if (s.$ref) v(resolve(s.$ref), x, path, out);
    if (s.type !== undefined) { const ts = [].concat(s.type); if (!ts.some((t) => typeOk(t, x))) return err("expected type " + ts.join("|")); }
    if ("const" in s && !eq(s.const, x)) err("must equal " + JSON.stringify(s.const));
    if (s.enum && !s.enum.some((e) => eq(e, x))) err("not in enum " + JSON.stringify(s.enum));
    if (typeof x === "string") {
      if (s.pattern && !re(s.pattern).test(x)) err("does not match pattern");
      if (s.maxLength !== undefined && [...x].length > s.maxLength) err("longer than " + s.maxLength);
    }
    if (typeof x === "number" && s.minimum !== undefined && x < s.minimum) err("below minimum " + s.minimum);
    if (Array.isArray(x)) {
      if (s.maxItems !== undefined && x.length > s.maxItems) err("more than " + s.maxItems + " items");
      if (s.uniqueItems && new Set(x.map(canonical)).size !== x.length) err("items not unique");
      if (s.items) x.forEach((it, i) => v(s.items, it, path + "/" + i, out));
    }
    if (x !== null && typeof x === "object" && !Array.isArray(x)) {
      for (const r of s.required || []) if (!(r in x)) err("missing required property '" + r + "'");
      if (s.propertyNames) for (const k of Object.keys(x)) v(s.propertyNames, k, path + "/" + k + "(name)", out);
      const props = s.properties || {};
      for (const [k, val] of Object.entries(x)) {
        if (k in props) v(props[k], val, path + "/" + k, out);
        else if (s.additionalProperties === false) err("unexpected property '" + k + "'");
        else if (s.additionalProperties && typeof s.additionalProperties === "object") v(s.additionalProperties, val, path + "/" + k, out);
      }
    }
    const sub = (sc) => { const o = []; v(sc, x, path, o); return o; };
    if (s.allOf) for (const sc of s.allOf) out.push(...sub(sc));
    if (s.anyOf && !s.anyOf.some((sc) => sub(sc).length === 0)) err("matches none of anyOf");
    if (s.oneOf) { const n = s.oneOf.filter((sc) => sub(sc).length === 0).length; if (n !== 1) err("must match exactly one of oneOf (matched " + n + ")"); }
    if (s.not && sub(s.not).length === 0) err("matches a 'not' schema");
    if (s.if) { if (sub(s.if).length === 0) { if (s.then) out.push(...sub(s.then)); } else if (s.else) out.push(...sub(s.else)); }
  };
  v(root, value, "", errors);
  return errors;
}
