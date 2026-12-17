// Regression: raw GET /v1/log/sth bodies ({ sth: {...}, tree_size, chain_seq, tree_lag }) and malformed STH input.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const bin = fileURLToPath(new URL("../bin/verify-pjr.js", import.meta.url));
const f = (n) => fileURLToPath(new URL("./fixtures/" + n, import.meta.url));
const run = (...a) => spawnSync(process.execPath, [bin, ...a], { encoding: "utf8" });
const K = ["--keys", f("test-keys.json")];
const load = (n) => JSON.parse(readFileSync(f(n), "utf8"));
const dir = mkdtempSync(join(tmpdir(), "vpjr-sth-"));
const save = (name, v) => { const p = join(dir, name); writeFileSync(p, JSON.stringify(v)); return p; };
const wrap = (sth, extra = {}) => ({ sth, tree_size: sth && sth.tree_size, chain_seq: sth && sth.tree_size, tree_lag: 0, ...extra });
const noCrash = (r, label) => { assert.ok(!/TypeError/.test(r.stderr), label + " threw: " + r.stderr); assert.ok(r.status === 1 || r.status === 2, label + " exit " + r.status); };

const w5 = save("w5.json", wrap(load("sth-5.json")));
const w7 = save("w7.json", wrap(load("sth-7.json")));

test("sth: raw /v1/log/sth wrapper verifies like the bare head", () => {
  const r = run("sth", w7, ...K); assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), JSON.parse(run("sth", f("sth-7.json"), ...K).stdout));
});
test("inclusion: wrapped STH accepted (record file and record_id)", () => {
  const rid = load("pjr-buyer.json").record_id;
  for (const target of [f("pjr-buyer.json"), rid]) {
    const r = run("inclusion", target, "--proof", f("inclusion-7.json"), "--sth", w7, ...K);
    assert.equal(r.status, 0, r.stdout + r.stderr); assert.equal(JSON.parse(r.stdout).included, true);
  }
});
test("consistency: wrapped old and new STHs accepted", () => {
  const r = run("consistency", "--old", w5, "--new", w7, "--proof", f("consistency-5-7.json"), ...K);
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
test("wrapped STH does not bypass checks: tampered inner root still fails", () => {
  const bad = load("sth-7.json"); bad.root_hash = "0".repeat(64);
  const r = run("inclusion", f("pjr-buyer.json"), "--proof", f("inclusion-7.json"), "--sth", save("wbad.json", wrap(bad)), ...K);
  assert.equal(r.status, 1); noCrash(r, "tampered wrapped");
});

const malformed = {
  null: null, array: [], string: "sth", number: 7, empty: {},
  "wrapper with null sth": { sth: null, tree_size: 7 },
  "wrapper with string sth": { sth: "x" },
  "wrapper with empty sth": { sth: {}, tree_size: 7 },
  "head missing sig and kid": (() => { const s = load("sth-7.json"); delete s.sig; delete s.kid; return s; })(),
  "head missing root_hash": (() => { const s = load("sth-7.json"); delete s.root_hash; return s; })(),
};
for (const [label, v] of Object.entries(malformed)) {
  const p = save("m-" + label.replace(/\W+/g, "_") + ".json", v);
  test("malformed STH (" + label + "): clean failure, no TypeError", () => {
    const a = run("sth", p, ...K); assert.equal(a.status, 1, a.stdout + a.stderr); noCrash(a, "sth " + label); assert.equal(JSON.parse(a.stdout).ok, false);
    const b = run("inclusion", f("pjr-buyer.json"), "--proof", f("inclusion-7.json"), "--sth", p, ...K); assert.equal(b.status, 1, b.stdout + b.stderr); noCrash(b, "inclusion " + label);
    const c = run("consistency", "--old", p, "--new", f("sth-7.json"), "--proof", f("consistency-5-7.json"), ...K); assert.equal(c.status, 1, c.stdout + c.stderr); noCrash(c, "consistency old " + label);
    const d = run("consistency", "--old", f("sth-5.json"), "--new", p, "--proof", f("consistency-5-7.json"), ...K); assert.equal(d.status, 1, d.stdout + d.stderr); noCrash(d, "consistency new " + label);
  });
}
test("malformed proof file: clean failure, no TypeError", () => {
  for (const v of [null, [], "x", {}]) {
    const p = save("p-" + JSON.stringify(v).replace(/\W+/g, "_") + ".json", v);
    const b = run("inclusion", load("pjr-buyer.json").record_id, "--proof", p, "--sth", w7, ...K); noCrash(b, "incl proof " + JSON.stringify(v));
    const c = run("consistency", "--old", w5, "--new", w7, "--proof", p, ...K); noCrash(c, "cons proof " + JSON.stringify(v));
  }
});
test("unparseable STH file: usage error exit 2", () => {
  const p = join(dir, "broken.json"); writeFileSync(p, "{not json");
  assert.equal(run("sth", p, ...K).status, 2);
});
