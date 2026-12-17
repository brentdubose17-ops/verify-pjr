# verify-pjr

Offline verifier for **Stablecoin Gateways** receipts and **Payment Justification Records (PJR v0.1)**.
Zero dependencies (Node.js ≥ 18.17 standard library only). MIT licensed. Never calls the network.

> **Status (Dec 17, 2026):** v0.1.0. Ed25519 receipt signatures, receipt ids and the hash chain
> were checked against all 1,163 receipts in the Dec 17 export, and the PJR projection matches the reference
> prototype 2,326 / 2,326. **Live** on `api.stablecoingateways.com`: the free, hash-only routes
> `/v1/log/sth` (signed tree head, `sg-sth/1`), `/v1/log/proof/inclusion`, `/v1/log/proof/consistency`,
> `/schemas/pjr-v0.1.schema.json`, `/v1/sanctions/snapshot` (signed daily OFAC snapshot) and `/v1/log/witness`
> (OpenTimestamps witness over the signed tree head); `/v1/verify-receipt` returns a PJR v0.1 record with an
> inclusion proof.
> A saved `curl -s https://api.stablecoingateways.com/v1/log/sth > sth.json` can be passed as-is: the
> `{ sth: {...}, tree_size, chain_seq, tree_lag }` wrapper is unwrapped automatically. Note the signed head can
> trail the log (it is re-signed at most hourly), so use a proof whose `tree_size` matches `sth.tree_size`.
> This package does not check OpenTimestamps proofs itself; verify those with an OpenTimestamps client.

## What it checks

| Command | Checks |
|---|---|
| `verify-pjr record pjr.json` | PJR v0.1 schema (bundled copy of the validation keywords), facts-only vocabulary lint, public-profile privacy (no payer, no tx hash, no source receipt, no chain address outside `quote.asset`), `leaf_index = seq − 1`, `leaf_hash = SHA-256(0x00 ‖ record_id)`, `entry_hash = SHA-256(prev_entry_hash ‖ "|" ‖ record_id)`. **Buyer profile also:** Ed25519 signature of the embedded v1 receipt, `record_id = SHA-256(canonical(receipt))`, and a full re-projection receipt → PJR compared byte for byte. |
| `verify-pjr sth sth.json` | Signed tree head: `Ed25519(key, "sg-sth/1\n" + canonical(body without sig))`. |
| `verify-pjr inclusion pjr.json --proof p.json --sth sth.json` | RFC 9162 §2.1.3.2 inclusion of the record's leaf under a signed root. |
| `verify-pjr consistency --old a.json --new b.json --proof p.json` | RFC 9162 §2.1.4.2: the older signed log is a prefix of the newer one (nothing rewritten). |

Exit code 0 = verified, 1 = failed (JSON report on stdout says why), 2 = usage error.

A public record carries no signature by design, so `verify-pjr record` on a public record checks only its structure and privacy rules, not cryptographic authenticity; authenticity comes from the receipt signature (buyer profile) or from an inclusion proof against a signed tree head.

## Quick start

```bash
npm test                                   # 61 tests: RFC 6962/9162 vectors, signatures, schema negatives, CLI, review edge cases
node bin/verify-pjr.js record test/fixtures/pjr-buyer.json --keys test/fixtures/test-keys.json
node bin/verify-pjr.js inclusion test/fixtures/pjr-buyer.json   --proof test/fixtures/inclusion-7.json --sth test/fixtures/sth-7.json --keys test/fixtures/test-keys.json
```

Verify a real receipt you were given (buyer copy) without our server: wrap it with `toPJR` or check it directly:

```js
import { keyMap, verifyReceipt } from "verify-pjr";
import { readFileSync } from "node:fs";
const keys = keyMap(JSON.parse(readFileSync("keys/pinned-keys.json", "utf8")));
const receipt = JSON.parse(readFileSync("my-receipt.json", "utf8")); // the "receipt" object from a paid response
console.log(verifyReceipt(receipt, keys)); // { signature: "valid", record_id: "<hex64>" }
```

## Keys

`keys/pinned-keys.json` pins the live receipt key `rcpt-ed25519-2026-10-a` (public key
`245b474141d07233ab4b232493f4dc5512e14dfc227025012963e4dcab975592`), as served at
`https://api.stablecoingateways.com/.well-known/receipt-key`. Public keys only; they control no funds.
A new key id is never trusted automatically: add it to your own key file after checking it.
The fixtures use a **test-only** key derived from a public seed string; the default key file does not trust it.

## Formats (summary)

- **Canonical JSON:** keys sorted by UTF-16 code unit, no whitespace, `undefined` dropped, values as `JSON.stringify`. For field names matching `^[a-z][a-z0-9_]*$` this equals RFC 8785 (JCS).
- **v1 receipt:** Ed25519 over `canonical(receipt minus sig)`; `sig` is 128 hex.
- **Merkle tree:** RFC 9162 §2.1; leaf `i` = log seq `i+1`; leaf bytes = `bytes.fromhex(record_id)`.
- **STH (`sg-sth/1`):** `{ type, log_id, tree_size, root_hash, chain_head: { seq, entry_hash }, timestamp, kid, sig }`. The `sg-sth/1\n` prefix separates it from receipt signatures (which sign text starting with `{`).

## What a passing result does NOT mean

A pass shows that Stablecoin Gateways signed this exact record, that it sits at a fixed position in an
append-only log, and that the log was not rewritten between two signed heads. It says nothing about whether the
data in a response was correct or complete, and it is not a legal or regulatory determination about any person,
wallet or payment. Time bounds come from external witnesses (Bitcoin-anchored OpenTimestamps, served at `/v1/log/witness`)
and the on-chain block time of the payment, not from this package.

## Layout

```
bin/verify-pjr.js        CLI
src/                     canonical, hash, merkle (RFC 9162), ed25519, mini JSON-Schema validator, PJR projection + checks, proofs
schema/                  PJR v0.1 schema, validation keywords only (annotated original: `$id` https://api.stablecoingateways.com/schemas/pjr-v0.1.schema.json)
keys/pinned-keys.json    live receipt public key
scripts/make-fixtures.js rebuilds the synthetic fixtures
test/                    node:test suites + synthetic fixtures (no real payers, no real tx hashes)
```

## License

MIT © 2026 Brent DuBose (Stablecoin Gateways). Drafted with an AI assistant. Independent code, crypto and security
review (Dec 17, 2026): passed before publication.
