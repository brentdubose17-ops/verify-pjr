#!/usr/bin/env node
// verify-pjr: offline verification of PJR v0.1 records, signed tree heads and RFC 9162 proofs. No network calls.
import { readFileSync } from "node:fs";
import { keyMap, verifyRecord, verifySTH, verifyInclusionAgainstSTH, verifyConsistencyBetween } from "../src/index.js";

const USAGE = [
  "usage:",
  "  verify-pjr record <pjr.json> [--keys keys.json]",
  "  verify-pjr sth <sth.json> [--keys keys.json]",
  "  verify-pjr inclusion <pjr.json | record_id> --proof <proof.json> --sth <sth.json> [--keys keys.json]",
  "  verify-pjr consistency --old <sth.json> --new <sth.json> --proof <proof.json> [--keys keys.json]",
  "",
  "--keys defaults to the bundled pinned keys (keys/pinned-keys.json). Exit 0 = verified, 1 = failed, 2 = usage error.",
].join("\n");

const argv = process.argv.slice(2);
const cmd = argv[0];
const opts = {}, pos = [];
for (let i = 1; i < argv.length; i++) { if (argv[i].startsWith("--")) opts[argv[i].slice(2)] = argv[++i]; else pos.push(argv[i]); }
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const done = (report) => { process.stdout.write(JSON.stringify(report, null, 2) + "\n"); process.exit(report.ok ? 0 : 1); };

try {
  const keys = keyMap(readJson(opts.keys || new URL("../keys/pinned-keys.json", import.meta.url)));
  if (cmd === "record" && pos[0]) done(verifyRecord(readJson(pos[0]), keys));
  else if (cmd === "sth" && pos[0]) done(verifySTH(readJson(pos[0]), keys));
  else if (cmd === "inclusion" && pos[0] && opts.proof && opts.sth) {
    const isId = /^[0-9a-f]{64}$/.test(pos[0]);
    const rec = isId ? null : readJson(pos[0]);
    const rid = isId ? pos[0] : rec && rec.record_id;
    if (typeof rid !== "string" || !/^[0-9a-f]{64}$/.test(rid)) throw new Error("record_id must be 64 lowercase hex (pass a record_id or a PJR record file)");
    // A PJR record file is checked in full first, so an unsigned or altered record cannot ride on a valid proof.
    const recordReport = rec ? verifyRecord(rec, keys) : null;
    const proof = readJson(opts.proof);
    if (!proof || !Array.isArray(proof.audit_path)) throw new Error("proof.audit_path must be an array");
    const inc = verifyInclusionAgainstSTH(rid, proof, readJson(opts.sth), keys, rec);
    if (recordReport) { inc.record = recordReport; if (!recordReport.ok) { inc.ok = false; inc.errors.push("record verification failed"); } }
    done(inc);
  } else if (cmd === "consistency" && opts.old && opts.new && opts.proof) {
    const p = readJson(opts.proof);
    const list = Array.isArray(p) ? p : p && p.proof;
    if (!Array.isArray(list)) throw new Error("consistency proof must be a JSON array or { \"proof\": [...] }");
    done(verifyConsistencyBetween(readJson(opts.old), readJson(opts.new), list, keys));
  } else { process.stderr.write(USAGE + "\n"); process.exit(2); }
} catch (e) {
  process.stderr.write("error: " + e.message + "\n");
  process.exit(2);
}
