import test from "node:test";
import assert from "node:assert/strict";
import { leafHashBytes, mth, inclusionPath, verifyInclusion, consistencyProof, verifyConsistency } from "../src/index.js";

// RFC 6962 / Certificate Transparency reference leaves and roots (unchanged in RFC 9162).
const LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"].map((x) => leafHashBytes(Buffer.from(x, "hex")));
const ROOTS = [
  "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
  "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
  "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
  "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
  "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
  "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
  "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

test("MTH matches the RFC 6962 reference roots for 1..8 leaves", () => {
  for (let n = 1; n <= 8; n++) assert.equal(mth(LEAVES.slice(0, n)).toString("hex"), ROOTS[n - 1], "n=" + n);
  assert.equal(mth([]).toString("hex"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("every inclusion proof verifies, and tampering fails", () => {
  for (let n = 1; n <= 8; n++) for (let m = 0; m < n; m++) {
    const leaves = LEAVES.slice(0, n), root = mth(leaves), path = inclusionPath(m, leaves);
    assert.ok(verifyInclusion(m, n, leaves[m], path, root), "m=" + m + " n=" + n);
    assert.ok(!verifyInclusion(m, n, LEAVES[(m + 1) % 8], path, root), "wrong leaf m=" + m + " n=" + n);
    if (path.length) { const bad = path.slice(); bad[0] = Buffer.alloc(32); assert.ok(!verifyInclusion(m, n, leaves[m], bad, root)); }
    assert.ok(!verifyInclusion(n, n, leaves[m], path, root), "index out of range");
  }
});

test("every consistency proof verifies, and a rewritten history fails", () => {
  for (let n = 1; n <= 8; n++) for (let m = 1; m <= n; m++) {
    const proof = consistencyProof(m, LEAVES.slice(0, n));
    assert.ok(verifyConsistency(m, n, mth(LEAVES.slice(0, m)), mth(LEAVES.slice(0, n)), proof), "m=" + m + " n=" + n);
    if (m < n) {
      const forged = LEAVES.slice(0, n); forged[0] = leafHashBytes(Buffer.from("ff", "hex"));
      assert.ok(!verifyConsistency(m, n, mth(LEAVES.slice(0, m)), mth(forged), proof), "forged m=" + m + " n=" + n);
    }
  }
});
