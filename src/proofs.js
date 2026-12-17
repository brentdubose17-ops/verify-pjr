import { leafHash, verifyInclusion, verifyConsistency } from "./merkle.js";
import { verifySTH, unwrapSTH } from "./pjr.js";

/** proof = { leaf_index, tree_size, audit_path: [hex...] } as served by /v1/log/proof/inclusion (Phase A). */
const isObj = (x) => !!x && typeof x === "object" && !Array.isArray(x);
const isHex64 = (x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);

export function verifyInclusionAgainstSTH(recordId, proofIn, sthIn, keys, record = null) {
  const sth = unwrapSTH(sthIn);
  const proof = isObj(proofIn) ? proofIn : {};
  const s = verifySTH(sth, keys);
  const errors = [...s.errors];
  if (s.signature !== "valid") errors.push("STH signature " + s.signature);
  if (isObj(sth) && proof.tree_size !== sth.tree_size) errors.push("proof tree_size differs from STH tree_size");
  const leaf = leafHash(recordId);
  if (record && record.log && Number.isInteger(record.log.leaf_index) && proof.leaf_index !== record.log.leaf_index) errors.push("proof leaf_index differs from the record's log.leaf_index");
  if (proof.leaf_hash !== undefined && proof.leaf_hash !== leaf.toString("hex")) errors.push("proof leaf_hash differs from sha256(0x00||record_id)");
  let included = false;
  if (!isObj(sth) || !isHex64(sth.root_hash)) errors.push("STH root_hash missing or malformed");
  else if (!Number.isInteger(proof.leaf_index) || !Number.isInteger(proof.tree_size) || !Array.isArray(proof.audit_path)) errors.push("proof must have integer leaf_index, tree_size and an audit_path array");
  else {
    try { included = verifyInclusion(proof.leaf_index, proof.tree_size, leaf, proof.audit_path, sth.root_hash); } catch { included = false; }
    if (!included) errors.push("audit path does not lead to the STH root");
  }
  return { ok: errors.length === 0, included, errors };
}

/** Append-only check between two STHs. proof = [hex...] from /v1/log/proof/consistency (Phase A). */
export function verifyConsistencyBetween(oldIn, newIn, proof, keys) {
  const oldSth = unwrapSTH(oldIn), newSth = unwrapSTH(newIn);
  const errors = [];
  for (const [name, s] of [["old", oldSth], ["new", newSth]]) { const r = verifySTH(s, keys); if (!r.ok) errors.push(name + " STH: " + [r.signature, ...r.errors].join(", ")); }
  let consistent = false;
  const usable = [oldSth, newSth].every((s) => isObj(s) && Number.isInteger(s.tree_size) && isHex64(s.root_hash)) && Array.isArray(proof) && proof.every(isHex64);
  if (!usable) errors.push("consistency check skipped: STH tree_size/root_hash or proof entries missing or malformed");
  else {
    try { consistent = verifyConsistency(oldSth.tree_size, newSth.tree_size, oldSth.root_hash, newSth.root_hash, proof); } catch { consistent = false; }
    if (!consistent) errors.push("consistency proof does not connect the two roots");
  }
  return { ok: errors.length === 0, consistent, errors };
}
