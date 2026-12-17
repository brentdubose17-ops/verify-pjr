import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const bin = fileURLToPath(new URL("../bin/verify-pjr.js", import.meta.url));
const f = (n) => fileURLToPath(new URL("./fixtures/" + n, import.meta.url));
const run = (...a) => spawnSync(process.execPath, [bin, ...a], { encoding: "utf8" });
const K = ["--keys", f("test-keys.json")];

test("CLI: record, sth, inclusion, consistency exit 0 on the synthetic fixtures", () => {
  for (const args of [["record", f("pjr-buyer.json"), ...K], ["record", f("pjr-public.json"), ...K], ["sth", f("sth-7.json"), ...K],
    ["inclusion", f("pjr-buyer.json"), "--proof", f("inclusion-7.json"), "--sth", f("sth-7.json"), ...K],
    ["consistency", "--old", f("sth-5.json"), "--new", f("sth-7.json"), "--proof", f("consistency-5-7.json"), ...K]]) {
    const r = run(...args); assert.equal(r.status, 0, args[0] + ": " + r.stdout + r.stderr);
  }
});
test("CLI: default pinned keys do not trust the test key (exit 1)", () => assert.equal(run("record", f("pjr-buyer.json")).status, 1));
test("CLI: usage error exits 2", () => assert.equal(run("nope").status, 2));
