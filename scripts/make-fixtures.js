#!/usr/bin/env node
// Builds SYNTHETIC test fixtures. Everything here is fake: a TEST-ONLY key derived from a public seed string,
// made-up receipts on XRPL testnet with payer = null, and made-up tx hashes. Nothing here came from the live log.
import { createPrivateKey, createPublicKey, sign, createHash } from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { canonical, toPJR, recordIdOf, entryHash, leafHash, mth, inclusionPath, consistencyProof, sthSigningMessage, receiptSigningMessage } from "../src/index.js";

const OUT = new URL("../test/fixtures/", import.meta.url);
mkdirSync(OUT, { recursive: true });
const h = (s) => createHash("sha256").update(s).digest("hex");
const KID = "test-ed25519-fixture";
const seed = createHash("sha256").update("verify-pjr TEST ONLY fixture key - not a Stablecoin Gateways key").digest();
const priv = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const pubHex = Buffer.from(createPublicKey(priv).export({ format: "jwk" }).x, "base64url").toString("hex");
const sig = (msg) => sign(null, Buffer.from(msg, "utf8"), priv).toString("hex");

const endpoints = ["sanctions-address-v1", "lei-lookup-v1", "fx-reference-rates-v1", "domain-facts-v1", "sanctions-screen-v1", "business-days-v1", "counterparty-check-v1"];
let prev = "0".repeat(64);
const rows = [], receipts = [];
endpoints.forEach((ep, i) => {
  const seq = i + 1;
  const r = {
    v: 1, kid: KID, endpoint_id: ep, ts: "2026-12-17T1" + i + ":00:00.000Z",
    price: { amount: "2000", asset: "XRP", network: "xrpl:1" }, rail: "x402-xrpl-testnet", chain: "xrpl",
    tx_hash: h("fixture-tx-" + seq).toUpperCase(), invoice_id: "fixture-invoice-" + seq,
    request_hash: h("fixture-request-" + seq), response_hash: h("fixture-response-" + seq), log_seq: seq, log_prev: prev,
    evidence: { service_version: "fixture-service-version", data_timestamp: "2026-12-17T07:00:00.000Z", validation: "input=pass;freshness=pass;output=pass;provenance=pass",
      terms_version: "2026-12-17", terms_hash: h("fixture terms text"), provenance_hash: h("fixture-provenance-" + seq) },
  };
  if (i === 1) r.label = "self-test";
  r.sig = sig(receiptSigningMessage(r));
  const rid = recordIdOf(r);
  const eh = entryHash(prev, rid);
  rows.push({ seq, receipt_id: rid, prev_hash: prev, entry_hash: eh });
  receipts.push(r);
  prev = eh;
});
const leaves = rows.map((r) => leafHash(r.receipt_id));
const sth = (n) => {
  const body = { type: "sg-sth/1", log_id: "api.stablecoingateways.com/receipt-log", tree_size: n, root_hash: mth(leaves.slice(0, n)).toString("hex"),
    chain_head: { seq: n, entry_hash: rows[n - 1].entry_hash }, timestamp: "2026-12-17T20:0" + n + ":00.000Z", kid: KID };
  return { ...body, sig: sig(sthSigningMessage(body)) };
};
const W = (name, obj) => writeFileSync(new URL(name, OUT), JSON.stringify(obj, null, 2) + "\n");
const idx = 2;
W("test-keys.json", { note: "TEST ONLY key for synthetic fixtures. Never trust this kid for real records.", keys: [{ kid: KID, alg: "Ed25519", public_key_hex: pubHex }] });
W("receipt.json", receipts[idx]);
W("pjr-buyer.json", toPJR(receipts[idx], rows[idx], "buyer"));
W("pjr-public.json", toPJR(receipts[idx], rows[idx], "public"));
W("pjr-buyer-selftest.json", toPJR(receipts[1], rows[1], "buyer"));
W("sth-5.json", sth(5));
W("sth-7.json", sth(7));
W("inclusion-7.json", { leaf_index: idx, tree_size: 7, leaf_hash: leaves[idx].toString("hex"), audit_path: inclusionPath(idx, leaves.slice(0, 7)).map((b) => b.toString("hex")) });
W("consistency-5-7.json", { first: 5, second: 7, proof: consistencyProof(5, leaves.slice(0, 7)).map((b) => b.toString("hex")) });
console.log("fixtures written (synthetic, test key " + KID + ")");
