// Regression tests added by the independent review (Dec 17, 2026).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { keyMap, verifyRecord, verifyInclusionAgainstSTH, leafHashBytes, mth, inclusionPath, verifyInclusion, consistencyProof, verifyConsistency } from "../src/index.js";

const fx = (n) => JSON.parse(readFileSync(new URL("./fixtures/" + n, import.meta.url), "utf8"));
const keys = keyMap(fx("test-keys.json"));
const cl = (o) => structuredClone(o);

test("review: buyer record relabelled to any non-delivered state fails the projection check", () => {
  for (const st of ["prepared", "checked", "settled", "disputed", "reversed", "corrected"]) {
    const p = cl(fx("pjr-buyer.json"));
    p.state = st; p.quote.amount = "999999999"; p.subject.endpoint_id = "other-endpoint-v9";
    if (["disputed", "reversed", "corrected"].includes(st)) { p.refers_to = "a".repeat(64); p.amendment = { reason_code: "dispute_opened", evidence_hashes: [], corrected_fields: null, effective_at: p.issued_at }; }
    if (st === "prepared") { p.settlement = null; p.delivery = null; }
    const r = verifyRecord(p, keys);
    assert.equal(r.ok, false, st);
    assert.equal(r.checks.projection, "mismatch", st);
  }
});

test("review: banned vocabulary is caught regardless of case", () => {
  for (const w of ["COMPLIANT", "Approved", "VERDICT", "SAFE-TO-PAY", "Whitelisted"]) {
    const p = cl(fx("pjr-public.json")); p.subject.invoice_ref = w;
    assert.equal(verifyRecord(p, keys).ok, false, w);
  }
});

test("review: public records reject chain addresses and tx-hash-shaped values embedded in other fields", () => {
  const tx = fx("pjr-buyer.json").settlement.tx_hash;
  const cases = [
    ["subject", "invoice_ref", "inv:0x" + "ab".repeat(20)],
    ["subject", "invoice_ref", "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"],
    ["subject", "invoice_ref", tx],
    ["subject", "invoice_ref", "tx-" + tx],
    ["check", "service_version", "v-" + tx.toLowerCase()],
  ];
  for (const [blk, fld, val] of cases) { const p = cl(fx("pjr-public.json")); p[blk][fld] = val; assert.equal(verifyRecord(p, keys).ok, false, fld + "=" + val); }
  // hash fields and the token contract in quote.asset stay allowed
  assert.equal(verifyRecord(fx("pjr-public.json"), keys).ok, true);
  const q = cl(fx("pjr-public.json")); q.quote.asset = "0x" + "ab".repeat(20);
  assert.equal(verifyRecord(q, keys).ok, true);
});

test("review: inclusion proof must name the same leaf index as the record", () => {
  const rec = fx("pjr-buyer.json");
  assert.equal(verifyInclusionAgainstSTH(rec.record_id, fx("inclusion-7.json"), fx("sth-7.json"), keys, rec).ok, true);
  const other = cl(rec); other.log.leaf_index = 4;
  assert.equal(verifyInclusionAgainstSTH(rec.record_id, fx("inclusion-7.json"), fx("sth-7.json"), keys, other).ok, false);
});

test("review: RFC 9162 proofs for trees up to 33 leaves, including power-of-two and odd sizes; forged proofs rejected", () => {
  const D = Array.from({ length: 33 }, () => leafHashBytes(randomBytes(16)));
  for (let n = 0; n <= 33; n++) {
    const L = D.slice(0, n), root = mth(L);
    if (n === 0) assert.equal(root.toString("hex"), createHash("sha256").digest("hex"));
    for (let m = 0; m < n; m++) {
      const p = inclusionPath(m, L);
      assert.ok(verifyInclusion(m, n, L[m], p, root));
      assert.ok(!verifyInclusion(m, n, L[m], [...p, randomBytes(32)], root), "extra node");
      if (p.length) { assert.ok(!verifyInclusion(m, n, L[m], p.slice(1), root), "missing node"); }
    }
    for (let m = 1; m <= n; m++) {
      const pr = consistencyProof(m, L);
      assert.ok(verifyConsistency(m, n, mth(L.slice(0, m)), root, pr), `m=${m} n=${n}`);
      if (m < n) {
        assert.ok(!verifyConsistency(m, n, mth(L.slice(0, m)), root, [...pr, randomBytes(32)]), "extra");
        const F = L.slice(); F[0] = leafHashBytes(Buffer.from("rewrite"));
        assert.ok(!verifyConsistency(m, n, mth(F.slice(0, m)), root, pr), "rewritten old root");
      }
    }
  }
});

const bin = fileURLToPath(new URL("../bin/verify-pjr.js", import.meta.url));
const f = (n) => fileURLToPath(new URL("./fixtures/" + n, import.meta.url));
const run = (...a) => spawnSync(process.execPath, [bin, ...a], { encoding: "utf8" });
const K = ["--keys", f("test-keys.json")];

test("review: CLI inclusion with a record file also verifies the record; malformed proofs are usage errors", () => {
  const dir = mkdtempSync(join(tmpdir(), "vpjr-review-"));
  const bad = cl(fx("pjr-buyer.json")); bad.attestation.source_receipt.sig = "0".repeat(128);
  writeFileSync(join(dir, "badsig.json"), JSON.stringify(bad));
  assert.equal(run("inclusion", join(dir, "badsig.json"), "--proof", f("inclusion-7.json"), "--sth", f("sth-7.json"), ...K).status, 1);
  assert.equal(run("inclusion", f("pjr-buyer.json"), "--proof", f("inclusion-7.json"), "--sth", f("sth-7.json"), ...K).status, 0);
  writeFileSync(join(dir, "noid.json"), JSON.stringify({ hello: 1 }));
  assert.equal(run("inclusion", join(dir, "noid.json"), "--proof", f("inclusion-7.json"), "--sth", f("sth-7.json"), ...K).status, 2);
  writeFileSync(join(dir, "nopath.json"), JSON.stringify({ leaf_index: 2, tree_size: 7 }));
  assert.equal(run("inclusion", f("pjr-buyer.json"), "--proof", join(dir, "nopath.json"), "--sth", f("sth-7.json"), ...K).status, 2);
  writeFileSync(join(dir, "cp.json"), "{}");
  assert.equal(run("consistency", "--old", f("sth-5.json"), "--new", f("sth-7.json"), "--proof", join(dir, "cp.json"), ...K).status, 2);
});
