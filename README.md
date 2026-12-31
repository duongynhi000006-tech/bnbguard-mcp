# BNBGuard-MCP v1.0.0

**Offline BNB Chain (BSC, opBNB & BNB Greenfield) EIP-7702 Agent Delegation, EIP-712, Storage ACL & Smart-Contract Security Verifier (`MIT`, `0` Runtime Dependencies, `0` Telemetry)**

Built for the **BNB Chain Grants Program** (`https://www.bnbchain.org/en/grants`, Segment: `Security`, Developer Tools & Infrastructure public good).

## Live Endpoints & Artifacts

- **Repository**: `https://github.com/duongynhi000006-tech/bnbguard-mcp`
- **Cloudflare Pages Edge Runtime**: `https://bnbguard-mcp.pages.dev`
- **1-Page Grant Proposal PDF**: `https://bnbguard-mcp.pages.dev/BNBGuard_BNBChain_30k_1Page_Proposal.pdf`
- **Stateless MCP Endpoint**: `POST https://bnbguard-mcp.pages.dev/mcp` (JSON-RPC 2.0)
- **Health Endpoint**: `GET https://bnbguard-mcp.pages.dev/health`
- **MCP Discovery Card**: `https://bnbguard-mcp.pages.dev/.well-known/mcp/server-card.json`

## What BNBGuard-MCP Verifies (36 Rules + 18 Offline Cryptographic Vectors)

1. **Pure Web-Standard Cryptography (`lib/bnbguard_crypto.mjs`)**:
   - Full 24-round FIPS 202 **Keccak-256** (`Keccak-f[1600]`, Ethereum/BSC `0x01` domain separator), FIPS 180-4 **SHA-256** + `0x00`/`0x01` domain-separated Merkle roots, Yellow Paper **RLP** encoder, **EIP-55** mixed-case checksums, 4-byte ABI selectors, **EIP-712** domain/digest hashing, and **EIP-2** low-s canonical bounds (`s <= secp256k1n/2`).
2. **EIP-7702 Autonomous Agent Delegation Verifier (`AUTH-01..07`)**:
   - Computes exact `keccak256(0x05 || rlp([chain_id, delegatee, nonce]))` authorization digests and catches wildcard `chain_id=0` cross-chain replay, unpinned delegatees (`expectedCodeHash`), unbounded BNB/BEP-20 spending caps, missing/`>30d` session expiries, dangerous privileged selectors (`approve`, `setApprovalForAll`, `transferOwnership`, `upgradeTo`), unrestricted `delegatecall`, and high-s malleability.
3. **EIP-712 BSC (`56`) / opBNB (`204`) Domain Verifier (`EIP712-01..06`)**:
   - Computes exact `domainSeparator` and `0x19 0x01` signing digests while verifying `chainId` binding, non-zero EIP-55 `verifyingContract`, bounded `deadline`, monotonic `nonce`, and BSC-vs-opBNB cross-chain isolation.
4. **BNB Greenfield Storage ACL & Redundancy Verifier (`GF-01..07`)**:
   - Audits private AI-agent bucket visibility (`VISIBILITY_TYPE_PUBLIC_READ` leak), wildcard GRN destructive grants, policy expiration bounds, 4+2 Reed-Solomon `secondarySpCount >= 6` durability, BSC/opBNB mirror `chainId` + relay fee budget, 32-byte SHA-256 `PieceHash` pins, and unencrypted credential/key paths.
5. **BSC & opBNB Smart-Contract Static Auditor (`BNB-01..16`, OASIS SARIF `2.1.0`)**:
   - Comment-stripped (`0` false positives on `//` and `/* */`) static checks covering `tx.origin`, unchecked `delegatecall`, unsafe BEP-20 transfers, unlimited `approve(uint256.max)`, missing `nonReentrant`, **BSC Maxwell 0.75s / Lorentz 1.5s block-time drift (`28800` legacy 3s blocks/day)**, hardcoded `chainId=1`, BEP-322 zero-slippage/`block.timestamp` MEV sandwich exposure, spot `getReserves()` oracle manipulation, opBNB `L2CrossDomainMessenger` missing `xDomainMessageSender()`, unguarded UUPS `_authorizeUpgrade`, `ecrecover` zero-address check, unbounded loops, hardcoded 64-hex keys, EIP-6780 `selfdestruct`, and `abi.encodePacked` hash collisions.

## Quickstart (CLI & Tests)

```bash
node bin/bnbguard-mcp.mjs --version
node bin/bnbguard-mcp.mjs --self-test
node bin/bnbguard-mcp.mjs eip7702
node bin/bnbguard-mcp.mjs eip712
node bin/bnbguard-mcp.mjs greenfield
node bin/bnbguard-mcp.mjs audit-contract --sarif
node --test tests/bnbguard_engine.test.mjs tests/bnbguard_cli_and_spec.test.mjs
node scripts/verify_bnbguard_integrity.mjs
```

## Honest Scope & Fixture Provenance

All built-in EIP-7702, EIP-712, BNB Greenfield ACL, and Solidity fixtures shipped in v1.0.0 are **deterministic offline cryptographic unit fixtures** (`synthetic_calibration_fixture: true, not_live_bsc_mainnet_tx: true`) for open-source verification -- no live BSC/opBNB mainnet broadcasts or third-party audits are claimed. Live BSC/opBNB RPC bytecode-hash verification, Foundry/Hardhat CI plugin packaging, and Greenfield CLI integration are scoped cleanly into Milestones M1--M3.
