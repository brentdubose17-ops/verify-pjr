import { canonical } from "./canonical.js";
import { sha256Hex, isHex64 } from "./hash.js";
import { leafHash } from "./merkle.js";
import { verifyEd25519 } from "./ed25519.js";
import { loadSchema, validate } from "./schema.js";

const MAINNET = new Set(["eip155:8453", "xrpl:0", "eip155:24101"]);
const ISSUER = { id: "api.stablecoingateways.com", alg: "Ed25519", key_url: "https://api.stablecoingateways.com/.well-known/receipt-key" };
export const RECORD_ID_RULE = "sha256(canonical(signed_receipt)); canonical = JSON with keys sorted, no whitespace, undefined dropped";
// Public-copy privacy scans look for identifiers anywhere inside a string, not only when the whole string is one.
const EVM_ADDRESS_IN = /0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/;
const XRPL_ADDRESS_IN = /(^|[^1-9A-HJ-NP-Za-km-z])r[1-9A-HJ-NP-Za-km-z]{24,34}(?![1-9A-HJ-NP-Za-km-z])/;
const TX_HASH_IN = /(^|[^0-9A-Fa-f])(0x)?[0-9A-Fa-f]{64}(?![0-9A-Fa-f])/;
// Fields whose value is a hash or id by schema; a 64-hex value there is expected, not a leaked tx hash.
const HASH_FIELD = /^\/(record_id|refers_to|subject\/request_hash|delivery\/response_hash|delivery\/buyer_ack\/ack_hash|check\/(provenance_hash|snapshot_root)|terms\/sha256|log\/(prev_entry_hash|entry_hash|leaf_hash)|mandate\/commitment|amendment\/evidence_hashes\/[0-9]+)$/;

let _schema;
export const schema = () => (_schema ||= loadSchema());
// The banned-vocabulary regex lives in the schema ($defs.verdictWords) so there is exactly one copy of it.
// The lint applies it case-insensitively (the "iu" flag), so ALL-CAPS variants such as "COMPLIANT" are caught too.
// The schema's own pattern stays unchanged (it is the published design schema).
export const bannedVocabulary = () => new RegExp(schema().$defs.verdictWords.pattern, "iu");

// ---- keys ----------------------------------------------------------------
export function keyMap(keysDoc) {
  const m = new Map();
  for (const k of (keysDoc && keysDoc.keys) || []) {
    if (k.alg !== "Ed25519" || !/^[0-9a-f]{64}$/i.test(k.public_key_hex || "")) throw new Error("bad key entry for kid " + k.kid);
    m.set(k.kid, k.public_key_hex.toLowerCase());
  }
  return m;
}

// ---- v1 receipts ---------------------------------------------------------
export function receiptSigningMessage(receipt) { const { sig, ...body } = receipt; return canonical(body); }
export const recordIdOf = (receipt) => sha256Hex(canonical(receipt));
export function verifyReceipt(receipt, keys) {
  const pub = keys.get(receipt && receipt.kid);
  if (!pub) return { signature: "unknown_kid", record_id: receipt ? recordIdOf(receipt) : null };
  return { signature: verifyEd25519(pub, receiptSigningMessage(receipt), receipt.sig) ? "valid" : "invalid", record_id: recordIdOf(receipt) };
}
export const entryHash = (prevHex, recordId) => sha256Hex(prevHex + "|" + recordId);

// ---- deterministic projection: v1 receipt + log row -> PJR v0.1 -------------
function assetSymbol(asset) {
  if (asset === "XRP") return "XRP";
  if (asset.toLowerCase().startsWith("0x")) return "USDC";
  if (asset.startsWith("524C555344")) return "RLUSD";
  return null;
}
function pipelineChecks(v) {
  const d = {};
  if (v) for (const p of v.split(";")) { const i = p.indexOf("="); if (i < 0) throw new Error("malformed validation string"); d[p.slice(0, i)] = p.slice(i + 1); }
  const out = {};
  for (const k of ["input", "freshness", "output", "provenance"]) out[k] = k in d ? d[k] : null;
  return out;
}
// PJR Phase B (2026-12-17): new receipts may carry an additive signed `pjr` block (covered by the receipt signature). When it is present
// and well formed it fills facilitator, settled_at, list_price_usd, mandate and snapshot_root; otherwise those stay null (v1 behaviour).
// Same rules as the issuer (adapter/src/pjr.ts pjrBlockViolations), so the recomputed projection matches byte for byte.
const BLOCK_KEYS = "facilitator,list_price_usd,mandate,settled_at,snapshot_date,snapshot_root,v";
const ISO_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$/;
export function receiptPjrBlock(r) {
  const b = r && r.pjr;
  if (!b || typeof b !== "object" || Array.isArray(b) || Object.keys(b).sort().join(",") !== BLOCK_KEYS || b.v !== "0.1") return null;
  const nul = (x, ok) => x === null || ok(x);
  const ok = nul(b.list_price_usd, (x) => typeof x === "string" && /^[0-9]{1,6}(\.[0-9]{1,6})?$/.test(x))
    && nul(b.facilitator, (x) => typeof x === "string" && /^[A-Za-z0-9._:/@+-]{1,128}$/.test(x) && !new RegExp(schema().$defs.verdictWords.pattern).test(x))
    && nul(b.settled_at, (x) => typeof x === "string" && ISO_TIME.test(x))
    && nul(b.snapshot_root, (x) => typeof x === "string" && isHex64(x) && x === x.toLowerCase())
    && nul(b.snapshot_date, (x) => typeof x === "string" && /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(x))
    && (b.snapshot_root === null) === (b.snapshot_date === null)
    && (b.mandate === null || (b.mandate && typeof b.mandate === "object" && !Array.isArray(b.mandate)
      && Object.keys(b.mandate).sort().join(",") === "commitment,issuer_check,mandate_type,protocol"
      && ["x402", "ap2", "mpp", "other"].includes(b.mandate.protocol)
      && ["intent", "cart", "payment", "session", "payment_payload", "none_presented"].includes(b.mandate.mandate_type)
      && ["not_checked", "signature_valid", "signature_invalid", "unsupported_format"].includes(b.mandate.issuer_check)
      && nul(b.mandate.commitment, (x) => typeof x === "string" && isHex64(x) && x === x.toLowerCase())));
  return ok ? b : null;
}
/** row = { receipt_id, seq, prev_hash, entry_hash } (one receipt-log row). profile = "buyer" | "public". */
export function toPJR(r, row, profile) {
  if (profile !== "buyer" && profile !== "public") throw new Error("profile must be buyer or public");
  const ev = r.evidence, net = r.price.network, rid = row.receipt_id, pb = receiptPjrBlock(r);
  const settlement = { rail: r.rail, chain: r.chain, network: net, network_class: MAINNET.has(net) ? "mainnet" : "testnet", facilitator: pb ? pb.facilitator : null, settled_at: pb ? pb.settled_at : null };
  if (profile === "buyer") { settlement.tx_hash = r.tx_hash; settlement.payer = r.payer === undefined ? null : r.payer; }
  const labels = (r.label === "self-test" ? ["self-test"] : []).concat(MAINNET.has(net) ? [] : ["testnet"]);
  const out = {
    pjr: "0.1", profile, record_id: rid, state: "delivered", issued_at: r.ts,
    issuer: { id: ISSUER.id, kid: r.kid, alg: ISSUER.alg, key_url: ISSUER.key_url },
    subject: { endpoint_id: r.endpoint_id, request_hash: r.request_hash, invoice_ref: r.invoice_id },
    mandate: pb && pb.mandate ? { ...pb.mandate } : null,
    quote: { amount: r.price.amount, asset: r.price.asset, asset_symbol: assetSymbol(r.price.asset), network: net, list_price_usd: pb ? pb.list_price_usd : null },
    check: !ev ? null : { service_version: ev.service_version || null, data_timestamp: ev.data_timestamp, pipeline_checks: pipelineChecks(ev.validation), provenance_hash: ev.provenance_hash, snapshot_root: pb ? pb.snapshot_root : null },
    settlement,
    delivery: { response_hash: r.response_hash, returned_with_receipt: true, buyer_ack: null },
    terms: !ev ? null : { version: ev.terms_version, sha256: ev.terms_hash, status: ev.terms_version.startsWith("placeholder") ? "placeholder" : "published" },
    log: { log_id: "api.stablecoingateways.com/receipt-log", seq: row.seq, leaf_index: row.seq - 1, prev_entry_hash: row.prev_hash, entry_hash: row.entry_hash, leaf_hash: leafHash(rid).toString("hex") },
    labels, refers_to: null, amendment: null,
    attestation: { format: "sg-receipt-v1", record_id_rule: RECORD_ID_RULE },
  };
  if (profile === "buyer") out.attestation.source_receipt = r;
  else out.withheld = ["settlement.payer", "settlement.tx_hash", "attestation.source_receipt"];
  return out;
}

// ---- lint beyond the schema --------------------------------------------------
export function lintRecord(rec) {
  const errs = [], banned = bannedVocabulary();
  const walk = (x, path) => {
    if (Array.isArray(x)) return x.forEach((v, i) => walk(v, path + "/" + i));
    if (x && typeof x === "object") {
      for (const [k, v] of Object.entries(x)) { if (banned.test(k)) errs.push(path + "/" + k + ": banned vocabulary in field name"); walk(v, path + "/" + k); }
      return;
    }
    if (typeof x === "string") {
      if (path !== "/attestation/record_id_rule" && banned.test(x)) errs.push(path + ": banned vocabulary in value");
      if (rec.profile === "public" && path !== "/quote/asset") {
        if (EVM_ADDRESS_IN.test(x) || XRPL_ADDRESS_IN.test(x)) errs.push(path + ": chain address in a public record");
        if (!HASH_FIELD.test(path) && TX_HASH_IN.test(x)) errs.push(path + ": 64-hex transaction-hash-shaped value in a public record");
      }
    }
  };
  walk(rec, "");
  if (rec && rec.log && Number.isInteger(rec.log.seq) && rec.log.leaf_index !== rec.log.seq - 1) errs.push("/log/leaf_index: must equal seq - 1");
  return errs;
}

/** Full offline check of one PJR record. keys = Map(kid -> public key hex). */
export function verifyRecord(rec, keys) {
  const report = { profile: rec && rec.profile, schema_errors: validate(schema(), rec), lint_errors: [], checks: {} };
  if (report.schema_errors.length) { report.ok = false; return report; }
  report.lint_errors = lintRecord(rec);
  const c = report.checks;
  c.leaf_hash = rec.log.leaf_hash === null ? "absent" : rec.log.leaf_hash === leafHash(rec.record_id).toString("hex") ? "match" : "mismatch";
  if (rec.log.entry_hash !== null) c.entry_hash = rec.log.entry_hash === entryHash(rec.log.prev_entry_hash, rec.record_id) ? "match" : "mismatch";
  if (rec.profile === "buyer") {
    const r = rec.attestation.source_receipt;
    const vr = verifyReceipt(r, keys);
    c.receipt_signature = vr.signature;
    c.record_id = vr.record_id === rec.record_id ? "match" : "mismatch";
    c.kid = r.kid === rec.issuer.kid ? "match" : "mismatch";
    // PJR-SPEC section 7 step 2: recompute toPJR and compare every field. A v1 receipt only ever projects to a
    // "delivered" record with refers_to = null, so any other state fails (the state is not covered by the receipt
    // signature; before this check, relabelling state skipped the comparison and let tampered fields pass).
    {
      const row = { receipt_id: rec.record_id, seq: rec.log.seq, prev_hash: rec.log.prev_entry_hash, entry_hash: rec.log.entry_hash };
      let proj; try { proj = canonical(toPJR(r, row, "buyer")); } catch (e) { proj = "error: " + e.message; }
      c.projection = rec.state === "delivered" && rec.refers_to === null && proj === canonical(rec) ? "match" : "mismatch";
    }
  }
  const bad = Object.values(c).filter((x) => x === "mismatch" || x === "invalid" || x === "unknown_kid");
  report.ok = report.lint_errors.length === 0 && bad.length === 0;
  return report;
}

// ---- signed tree heads + proofs ----------------------------------------------------
export const STH_DOMAIN = "sg-sth/1\n";
export function sthSigningMessage(sth) { const { sig, ...body } = sth; return STH_DOMAIN + canonical(body); }
/** Accept either a bare signed tree head or the live GET /v1/log/sth body { sth: {...}, tree_size, chain_seq, tree_lag }. */
export function unwrapSTH(x) {
  if (x && typeof x === "object" && !Array.isArray(x) && x.type === undefined && x.sth && typeof x.sth === "object" && !Array.isArray(x.sth)) return x.sth;
  return x;
}
export function verifySTH(sthIn, keys) {
  const sth = unwrapSTH(sthIn);
  const errs = [];
  if (!sth || sth.type !== "sg-sth/1") errs.push("type must be sg-sth/1");
  if (!sth || sth.log_id !== "api.stablecoingateways.com/receipt-log") errs.push("unexpected log_id");
  if (!sth || !Number.isInteger(sth.tree_size) || sth.tree_size < 0) errs.push("tree_size must be a non-negative integer");
  if (!sth || !isHex64(sth.root_hash)) errs.push("root_hash must be 64 lowercase hex");
  const pub = sth && keys.get(sth.kid);
  const signature = !pub ? "unknown_kid" : verifyEd25519(pub, sthSigningMessage(sth), sth.sig) ? "valid" : "invalid";
  return { ok: errs.length === 0 && signature === "valid", signature, errors: errs };
}
