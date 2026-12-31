# BNBGuard-MCP v1.0.0 Technical Specification

**Program Alignment**: BNB Chain Grants Program (`Segment: Security`, Developer Tools & Infrastructure public good).
**Design Guarantee**: `100%` offline, zero runtime dependencies, zero telemetry, zero outbound RPC/explorer calls, pure Web-Standard JS safe for airgapped CI pipelines and Cloudflare Pages Workers.

## 1. Cryptographic & Wire Primitives (`lib/bnbguard_crypto.mjs`)

- **Keccak-256**: Full 24-round `Keccak-f[1600]` over 25x64-bit `BigInt` state lanes, rate `136` bytes (`1088` bits), capacity `64` bytes, domain byte `0x01` (original Keccak used by BSC, opBNB, and EVM).
- **SHA-256 & Merkle Custody**: FIPS 180-4 SHA-256 with `0x00 || leaf` and `0x01 || left || right` domain separation for Greenfield `PieceHash` manifest commitments.
- **Canonical RLP**: Exact Ethereum Yellow Paper Appendix B encoding for bytes, minimal big-endian unsigned integers, and nested lists.
- **EIP-7702 Authorization Preimage**: `0x05 || RLP([chain_id, delegatee_20b, nonce])` hashed with Keccak-256.
- **EIP-712 Domain & Digest**: `keccak256(0x19 0x01 || domainSeparator || structHash)` with explicit `chainId` (`56` BSC Mainnet, `97` BSC Testnet, `204` opBNB Mainnet, `5611` opBNB Testnet).
- **EIP-55 & EIP-2**: Strict mixed-case checksum address validation and canonical low-s ECDSA enforcement (`0 < s <= secp256k1.n / 2`).

## 2. Rule Matrix (36 Rules Across 4 Engines)

| Engine | Rule IDs | Coverage |
|---|---|---|
| EIP-7702 Agent Delegation | `AUTH-01..AUTH-07` | Wildcard `chain_id=0`, delegatee EIP-55 & `expectedCodeHash`, BNB spending caps, `<=30d` expiry, selector allowlist / `delegatecall`, EIP-2 low-s & nonce, BNB chainId target |
| EIP-712 Cross-Chain Replay | `EIP712-01..EIP712-06` | Missing `chainId`, zero/invalid `verifyingContract`, non-BNB chainId, deadline bounds, monotonic nonce, EIP-55 checksum |
| BNB Greenfield Storage ACL | `GF-01..GF-07` | Public-read sensitive buckets, wildcard GRN destructive actions, expiration bounds, 4+2 RS `>=6` secondary SPs, mirror chainId & relay fee, 32B SHA-256 `PieceHash`, plaintext secret object names |
| BSC / opBNB Solidity Static | `BNB-01..BNB-16` | `tx.origin`, unchecked `delegatecall`, raw BEP-20 transfer, unlimited `approve`, reentrancy, **Maxwell 0.75s block-time drift (`28800/day`)**, hardcoded `chainId=1`, BEP-322 MEV zero-slippage, spot `getReserves()`, opBNB `L2CrossDomainMessenger` sender check, unguarded UUPS `_authorizeUpgrade`, `ecrecover` zero check, unbounded loop, hardcoded 64-hex key, EIP-6780 `selfdestruct`, `abi.encodePacked` dynamic collision |

## 3. Stateless MCP & Edge Security Contract

- `GET /health`: returns `200` service metadata (`outboundNetworkCalls: 0`, `runtime: "cloudflare-pages-workers-pure"`); non-GET returns `405`.
- `POST /mcp`: JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call` across all 5 tools); `OPTIONS` returns `204`; `GET` returns `405`; malformed JSON returns `400`; payload `> 65536 B` returns `413`.
- `public/_headers`: strict `#`-only comments (`0` block comments), `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- `public/index.html`: static HTML/CSS only (`0` `<script>` tags, `0` inline event handlers).

## 4. Roadmap & Milestone Scope ($30,000 USD / 4 Months | $15,000 USD 2-Month Phase-1 Option)

- **M1 (Months 1--2, $15,000 USD -- Standalone Phase-1 Pilot Option)**: Foundry & Hardhat CLI/CI plugins, Solidity AST parser upgrade for multi-file BEP-20/UUPS/opBNB repos, EIP-7702 live BSC/opBNB delegatee bytecode-hash verification adapter, and 60-vector benchmark suite.
- **M2 (Month 3, $8,000 USD)**: BNB Greenfield CLI / SDK bucket-ACL pre-deploy guard, `PieceHash` verifier, and GitHub Action SARIF 2.1.0 security gate for BNB Agent Studio & dApp repositories.
- **M3 (Month 4, $7,000 USD)**: Independent security review across 25 public MIT/Apache BSC/opBNB/Greenfield repositories, upstream PR patches, developer playbooks, and v1.2.0 tagged MIT release.
