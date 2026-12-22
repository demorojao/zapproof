# ZapProof (English summary)

[![CI](https://github.com/demorojao/zapproof/actions/workflows/ci.yml/badge.svg)](https://github.com/demorojao/zapproof/actions/workflows/ci.yml)

**Verifiable receipts for AI agents that sell over WhatsApp in Brazil.**

The main README is in Brazilian Portuguese ([README.md](README.md)) because
this project targets the Brazilian market. This summary exists so agents and
developers elsewhere can discover it.

When a WhatsApp sales agent quotes a price, grants a discount, issues a Pix
charge, creates an order, or makes a promise, ZapProof emits an
**Ed25519-signed**, hash-chained receipt recording who authorized the agent,
the limits of that authorization (allowed actions, max discount, price
floor, max Pix amount), what was promised, the quoted price in cents, LGPD
consent, and reversibility. The private key stays with the issuer; anyone
with the **public** key verifies offline, and public-key holders cannot
forge. Tamper with one digit and verification fails; delete a receipt and
the chain breaks. Actions outside the authorized limits are refused at
issuance, and authorization denies by default. Customer phone numbers are
stored only as HMAC with a per-tenant pepper plus a per-receipt salt.
There is no default key: without configured keys, issuance and verification
fail closed.

- Python 3.10+, standard library only, zero dependencies (pure-Python
  Ed25519, RFC 8032, tested against the official vectors).
- CLI: `zapproof keygen`, `zapproof demo`,
  `zapproof verify-chain receipts.jsonl --public-key <hex>`, `zapproof issue`.
- MCP server over stdio (`zapproof-mcp`) exposing `issue_receipt` and
  `verify_chain`, with `chain_file` confined to `ZAPPROOF_DIR`.
- Receipt format: [`schema/zapproof-v0.2.json`](schema/zapproof-v0.2.json).
- Honest limits (a leaked private key forges; a receipt proves the record
  was signed and not altered, not that the conversation happened):
  [SECURITY.md](SECURITY.md).

```bash
git clone https://github.com/demorojao/zapproof
cd zapproof && pip install -e .
zapproof demo   # prints a temporary public key and the verify command
```

Apache-2.0 license.
