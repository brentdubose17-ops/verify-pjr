// RFC 9162 (Certificate Transparency v2) Merkle tree, section 2.1.
// leaf_hash = SHA-256(0x00 || leaf bytes); node = SHA-256(0x01 || left || right).
// For the Stablecoin Gateways receipt log, leaf bytes = bytes.fromhex(record_id) and leaf i = log seq i+1.
import { sha256 } from "./hash.js";

const toBuf = (h) => (Buffer.isBuffer(h) ? h : Buffer.from(h, "hex"));
export const leafHashBytes = (bytes) => sha256(Buffer.concat([Buffer.from([0]), Buffer.from(bytes)]));
export const leafHash = (recordIdHex) => {
  if (!/^[0-9a-f]{64}$/.test(recordIdHex)) throw new Error("leafHash: record_id must be 64 lowercase hex");
  return leafHashBytes(Buffer.from(recordIdHex, "hex"));
};
export const nodeHash = (l, r) => sha256(Buffer.concat([Buffer.from([1]), toBuf(l), toBuf(r)]));

function kSplit(n) { let k = 1; while (k * 2 < n) k *= 2; return k; }

export function mth(leaves) {
  const n = leaves.length;
  if (n === 0) return sha256(Buffer.alloc(0));
  if (n === 1) return toBuf(leaves[0]);
  const k = kSplit(n);
  return nodeHash(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}

export function inclusionPath(m, leaves) {
  const n = leaves.length;
  if (n <= 1) return [];
  const k = kSplit(n);
  if (m < k) return inclusionPath(m, leaves.slice(0, k)).concat([mth(leaves.slice(k))]);
  return inclusionPath(m - k, leaves.slice(k)).concat([mth(leaves.slice(0, k))]);
}

// RFC 9162 section 2.1.3.2
export function verifyInclusion(leafIndex, treeSize, leaf, path, root) {
  if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) return false;
  let fn = BigInt(leafIndex), sn = BigInt(treeSize - 1), r = toBuf(leaf);
  for (const p0 of path) {
    const p = toBuf(p0);
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = nodeHash(p, r);
      if ((fn & 1n) === 0n) {
        do { fn >>= 1n; sn >>= 1n; } while (!((fn & 1n) === 1n || fn === 0n));
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n && r.equals(toBuf(root));
}

function subproof(m, leaves, b) {
  const n = leaves.length;
  if (m === n) return b ? [] : [mth(leaves)];
  const k = kSplit(n);
  if (m <= k) return subproof(m, leaves.slice(0, k), b).concat([mth(leaves.slice(k))]);
  return subproof(m - k, leaves.slice(k), false).concat([mth(leaves.slice(0, k))]);
}
export const consistencyProof = (m, leaves) => (m === 0 || m === leaves.length ? [] : subproof(m, leaves, true));

// RFC 9162 section 2.1.4.2
export function verifyConsistency(m, n, root1, root2, proof0) {
  const r1 = toBuf(root1), r2 = toBuf(root2);
  let proof = proof0.map(toBuf);
  if (m === n) return r1.equals(r2) && proof.length === 0;
  if (!Number.isInteger(m) || !Number.isInteger(n) || m <= 0 || m > n || proof.length === 0) return false;
  if ((m & (m - 1)) === 0) proof = [r1].concat(proof);
  let fn = BigInt(m - 1), sn = BigInt(n - 1);
  while ((fn & 1n) === 1n) { fn >>= 1n; sn >>= 1n; }
  let fr = proof[0], sr = proof[0];
  for (const c of proof.slice(1)) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      if ((fn & 1n) === 0n) {
        do { fn >>= 1n; sn >>= 1n; } while (!((fn & 1n) === 1n || fn === 0n));
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1n; sn >>= 1n;
  }
  return sn === 0n && fr.equals(r1) && sr.equals(r2);
}
