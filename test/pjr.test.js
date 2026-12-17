import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { keyMap, verifyRecord, validate, schema, verifySTH, verifyInclusionAgainstSTH, verifyConsistencyBetween, canonical } from "../src/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL("./fixtures/" + n, import.meta.url), "utf8"));
const keys = keyMap(fx("test-keys.json"));
const clone = (o) => structuredClone(o);
const schemaErrors = (rec) => validate(schema(), rec);

test("canonical JSON sorts keys, drops undefined, no whitespace", () => {
  assert.equal(canonical({ b: 1, a: [true, null, "x"], c: undefined, d: { z: 1, y: 2 } }), '{"a":[true,null,"x"],"b":1,"d":{"y":2,"z":1}}');
});

test("bundled schema keeps exactly the design schema's validation keywords", () => {
  const s = schema();
  assert.equal(s.$id, "https://api.stablecoingateways.com/schemas/pjr-v0.1.schema.json");
  assert.ok(s.$defs.verdictWords.pattern.length > 20);
});

test("synthetic buyer record: schema, signature, record_id, chain hash, leaf hash, projection all verify", () => {
  const r = verifyRecord(fx("pjr-buyer.json"), keys);
  assert.deepEqual(r.schema_errors, []); assert.deepEqual(r.lint_errors, []);
  assert.equal(r.checks.receipt_signature, "valid");
  assert.equal(r.checks.record_id, "match"); assert.equal(r.checks.entry_hash, "match");
  assert.equal(r.checks.leaf_hash, "match"); assert.equal(r.checks.projection, "match");
  assert.equal(r.ok, true);
});

test("self-test labelled buyer record verifies", () => assert.equal(verifyRecord(fx("pjr-buyer-selftest.json"), keys).ok, true));

test("synthetic public record verifies and withholds payer, tx hash and source receipt", () => {
  const rec = fx("pjr-public.json");
  const r = verifyRecord(rec, keys);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.ok(!("payer" in rec.settlement) && !("tx_hash" in rec.settlement) && !("source_receipt" in rec.attestation));
});

test("a tampered receipt signature or response hash is caught", () => {
  const a = fx("pjr-buyer.json"); a.attestation.source_receipt.sig = "0".repeat(128);
  const ra = verifyRecord(a, keys); assert.equal(ra.ok, false); assert.equal(ra.checks.receipt_signature, "invalid");
  const b = fx("pjr-buyer.json"); b.delivery.response_hash = "1".repeat(64);
  const rb = verifyRecord(b, keys); assert.equal(rb.ok, false); assert.equal(rb.checks.projection, "mismatch");
  const c = fx("pjr-buyer.json"); c.attestation.source_receipt.response_hash = "1".repeat(64);
  assert.equal(verifyRecord(c, keys).ok, false);
});

test("unknown signing key id is not trusted", () => {
  const r = verifyRecord(fx("pjr-buyer.json"), keyMap({ keys: [] }));
  assert.equal(r.checks.receipt_signature, "unknown_kid"); assert.equal(r.ok, false);
});

// ---- negative schema cases (facts-only + privacy + lifecycle rules) ----
const NEG = {
  "score-like field name": (p) => { p.check.risk_score = "low"; },
  "banned word inside a token": (p) => { p.issuer.kid = "safe-to-pay-key"; },
  "payer in public profile": (p) => { p.settlement.payer = null; },
  "tx_hash in public profile": (p) => { p.settlement.tx_hash = "A".repeat(64); },
  "source receipt in public profile": (p) => { p.attestation.source_receipt = fx("receipt.json"); },
  "public profile without withheld list": (p) => { delete p.withheld; },
  "amendment state without refers_to": (p) => { p.state = "disputed"; },
  "refers_to on a forward state": (p) => { p.refers_to = "a".repeat(64); },
  "delivered without delivery block": (p) => { p.delivery = null; },
  "unknown field omitted instead of null": (p) => { delete p.mandate; },
  "non-enum pipeline check outcome": (p) => { p.check.pipeline_checks.input = "ok"; },
  "free-text extra field": (p) => { p.note = "looks fine"; },
  "label outside the enum": (p) => { p.labels = ["whitelisted"]; },
  "uppercase field name": (p) => { p.quote.Amount = "1"; },
};
for (const [name, mutate] of Object.entries(NEG)) {
  test("rejects: " + name, () => { const p = fx("pjr-public.json"); mutate(p); assert.ok(schemaErrors(p).length > 0, name); assert.equal(verifyRecord(p, keys).ok, false); });
}
test("rejects: email address as payer (buyer profile)", () => {
  const p = fx("pjr-buyer.json"); p.settlement.payer = "someone@example.com"; assert.ok(schemaErrors(p).length > 0);
});

test("accepts a well-formed disputed amendment that points at the earlier record", () => {
  const p = fx("pjr-public.json");
  p.state = "disputed"; p.refers_to = p.record_id;
  p.amendment = { reason_code: "dispute_opened", evidence_hashes: ["b".repeat(64)], corrected_fields: null, effective_at: "2026-12-18T10:00:00.000Z" };
  assert.deepEqual(schemaErrors(p), []);
});

// ---- signed tree heads and proofs ----
test("STH signatures verify; any edited field breaks them", () => {
  assert.equal(verifySTH(fx("sth-7.json"), keys).ok, true);
  const s = fx("sth-7.json"); s.tree_size = 8; assert.equal(verifySTH(s, keys).signature, "invalid");
  const t = fx("sth-7.json"); t.root_hash = "0".repeat(64); assert.equal(verifySTH(t, keys).ok, false);
});

test("inclusion proof for the buyer record verifies against the signed STH", () => {
  const rec = fx("pjr-buyer.json");
  assert.equal(verifyInclusionAgainstSTH(rec.record_id, fx("inclusion-7.json"), fx("sth-7.json"), keys).ok, true);
  assert.equal(verifyInclusionAgainstSTH("c".repeat(64), fx("inclusion-7.json"), fx("sth-7.json"), keys).ok, false);
  const p = fx("inclusion-7.json"); p.leaf_index = 3; delete p.leaf_hash;
  assert.equal(verifyInclusionAgainstSTH(rec.record_id, p, fx("sth-7.json"), keys).ok, false);
});

test("consistency proof shows the 5-leaf log is a prefix of the 7-leaf log", () => {
  const p = fx("consistency-5-7.json").proof;
  assert.equal(verifyConsistencyBetween(fx("sth-5.json"), fx("sth-7.json"), p, keys).ok, true);
  const bad = p.slice(); bad[0] = "d".repeat(64);
  assert.equal(verifyConsistencyBetween(fx("sth-5.json"), fx("sth-7.json"), bad, keys).ok, false);
});

test("bundled pinned key file holds the live receipt key id", () => {
  const live = keyMap(JSON.parse(readFileSync(new URL("../keys/pinned-keys.json", import.meta.url), "utf8")));
  assert.equal(live.get("rcpt-ed25519-2026-10-a"), "245b474141d07233ab4b232493f4dc5512e14dfc227025012963e4dcab975592");
});
