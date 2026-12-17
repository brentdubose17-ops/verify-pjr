import { createHash } from "node:crypto";
export const sha256 = (data) => createHash("sha256").update(data).digest();
export const sha256Hex = (data) => sha256(data).toString("hex");
export const isHex64 = (s) => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
