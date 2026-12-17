import { createPublicKey, verify } from "node:crypto";
export function publicKeyFromHex(hex) {
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error("Ed25519 public key must be 32 bytes hex");
  return createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });
}
export function verifyEd25519(publicKeyHex, message, sigHex) {
  if (typeof sigHex !== "string" || !/^[0-9a-f]{128}$/i.test(sigHex)) return false;
  try { return verify(null, Buffer.from(message, "utf8"), publicKeyFromHex(publicKeyHex), Buffer.from(sigHex, "hex")); }
  catch { return false; }
}
