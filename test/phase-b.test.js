// PJR Phase B (2026-12-17): receipts may carry an additive signed `pjr` block. The verifier recomputes the projection from it.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, sign, createHash } from "node:crypto";
import { verifyRecord, toPJR, canonical, recordIdOf, entryHash, receiptPjrBlock } from "../src/index.js";
import { leafHash } from "../src/merkle.js";

const fx = (n) => JSON.parse(readFileSync(new URL("./fixtures/" + n, import.meta.url), "utf8"));
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pubHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
const BLOCK = { v: "0.1", list_price_usd: "0.005", facilitator: "cdp", settled_at: "2026-12-17T20:00:00.000Z",
  mandate: { protocol: "x402", mandate_type: "payment_payload", commitment: createHash("sha256").update("payload").digest("hex"), issuer_check: "not_checked" },
  snapshot_root: "a".repeat(64), snapshot_date: "2026-12-17" };
function make(block, profile = "buyer") {
  const { sig: _s, ...body } = fx("receipt.json"); const unsigned = { ...body, ...(block === undefined ? {} : { pjr: block }) };
  const r = { ...unsigned, sig: sign(null, Buffer.from(canonical(unsigned)), privateKey).toString("hex") };
  const rid = recordIdOf(r), prev = "0".repeat(64), row = { receipt_id: rid, seq: 7, prev_hash: prev, entry_hash: entryHash(prev, rid) };
  return { r, rec: toPJR(r, row, profile) };
}
const keys = () => new Map([[fx("receipt.json").kid, pubHex]]);

test("Phase B buyer record: block fields projected; schema, signature and projection verify", () => {
  const { rec } = make(BLOCK); const rep = verifyRecord(rec, keys());
  assert.equal(rep.ok, true, JSON.stringify(rep)); assert.equal(rep.checks.projection, "match");
  assert.equal(rec.settlement.facilitator, "cdp"); assert.equal(rec.settlement.settled_at, BLOCK.settled_at); assert.equal(rec.quote.list_price_usd, "0.005");
  assert.deepEqual(rec.mandate, BLOCK.mandate); if (rec.check) assert.equal(rec.check.snapshot_root, BLOCK.snapshot_root);
});
test("Phase B public record passes schema + privacy lint", () => {
  const { rec } = make(BLOCK, "public"); const rep = verifyRecord(rec, keys()); assert.equal(rep.ok, true, JSON.stringify(rep));
});
test("editing a projected Phase B field without the signed receipt is a projection mismatch", () => {
  const { rec } = make(BLOCK); rec.settlement.facilitator = "other-facilitator.example"; assert.equal(verifyRecord(rec, keys()).checks.projection, "mismatch");
});
test("editing the block inside the source receipt breaks the receipt signature", () => {
  const { rec } = make(BLOCK); rec.attestation.source_receipt.pjr.list_price_usd = "0.001"; rec.quote.list_price_usd = "0.001";
  const rep = verifyRecord(rec, keys()); assert.equal(rep.checks.receipt_signature, "invalid"); assert.equal(rep.ok, false);
});
test("malformed or absent block projects exactly like a v1 receipt (nulls)", () => {
  for (const b of [undefined, { v: "0.1" }, { ...BLOCK, facilitator: "approved.example" }, { ...BLOCK, snapshot_date: null }, { ...BLOCK, extra: 1 }]) {
    const { r, rec } = make(b); assert.equal(receiptPjrBlock(r), null);
    assert.equal(rec.settlement.facilitator, null); assert.equal(rec.mandate, null); assert.equal(rec.quote.list_price_usd, null);
    const rep = verifyRecord(rec, keys());
    if (b && b.facilitator === "approved.example") assert.ok(rep.lint_errors.some((e) => e.includes("banned vocabulary")), JSON.stringify(rep)); // banned word anywhere is still flagged
    else assert.equal(rep.ok, true, JSON.stringify(rep));
  }
});
test("leaf hash for a Phase B record id is the RFC 9162 leaf", () => { const { rec } = make(BLOCK); assert.equal(rec.log.leaf_hash, leafHash(rec.record_id).toString("hex")); });
