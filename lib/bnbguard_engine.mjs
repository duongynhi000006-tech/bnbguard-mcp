// Core BNB Chain Security Verification Engine for BNBGuard-MCP v1.0.0
// Zero Node built-in imports and zero Node binary-buffer globals (Cloudflare Pages Workers pure).

import {
  BNB_CHAIN_IDS,
  abiSelector,
  computeDomainSeparatedMerkleRoot,
  computeEip712Digest,
  computeEip712DomainSeparator,
  computeEip7702AuthHash,
  isLowS,
  keccak256Hex,
  verifyEip55Address
} from "./bnbguard_crypto.mjs";

export const BNBGUARD_VERSION = "1.0.0";

const TARGET_EVM_BNB_CHAINS = new Set([56, 97, 204, 5611]);
const MAX_SAFE_SESSION_WINDOW_SEC = 30 * 86400; // 30 days
const MAX_SAFE_AGENT_DAILY_WEI = 100n * 10n ** 18n; // 100 BNB safety ceiling default
const DANGEROUS_SELECTORS = Object.freeze({
  "0x095ea7b3": "approve(address,uint256)",
  "0xa22cb465": "setApprovalForAll(address,bool)",
  "0xf2fde38b": "transferOwnership(address)",
  "0x3659cfe6": "upgradeTo(address)",
  "0x4f1ef286": "upgradeToAndCall(address,bytes)"
});

export const AUTH_RULES = Object.freeze([
  { id: "AUTH-01", severity: "CRITICAL", title: "EIP-7702 wildcard chain_id=0 cross-chain replay" },
  { id: "AUTH-02", severity: "CRITICAL", title: "Invalid, zero, or unpinned EIP-7702 delegatee target" },
  { id: "AUTH-03", severity: "HIGH", title: "Unbounded autonomous-agent BNB/BEP-20 spending cap" },
  { id: "AUTH-04", severity: "HIGH", title: "Missing or excessive (>30d) session-key expiration" },
  { id: "AUTH-05", severity: "HIGH", title: "Dangerous privileged selector or unrestricted wildcard allowlist" },
  { id: "AUTH-06", severity: "HIGH", title: "ECDSA high-s malleability (EIP-2) or invalid nonce" },
  { id: "AUTH-07", severity: "MEDIUM", title: "Non-BNB EVM chainId target in BNB Chain authorization" }
]);

export const EIP712_RULES = Object.freeze([
  { id: "EIP712-01", severity: "CRITICAL", title: "Missing chainId in EIP-712 domain separator (cross-chain replay)" },
  { id: "EIP712-02", severity: "CRITICAL", title: "Missing, invalid, or zero verifyingContract in EIP-712 domain" },
  { id: "EIP712-03", severity: "HIGH", title: "Non-BNB chainId mismatch vs BSC (56) / opBNB (204) / testnets" },
  { id: "EIP712-04", severity: "HIGH", title: "Missing or expired permit/order deadline or unbounded validity" },
  { id: "EIP712-05", severity: "HIGH", title: "Missing monotonic nonce in typed-data message" },
  { id: "EIP712-06", severity: "MEDIUM", title: "EIP-55 mixed-case checksum violation on verifyingContract" }
]);

export const GREENFIELD_RULES = Object.freeze([
  { id: "GF-01", severity: "CRITICAL", title: "Public-read visibility on sensitive AI-agent/private Greenfield bucket" },
  { id: "GF-02", severity: "CRITICAL", title: "Wildcard GRN or unauthenticated destructive object/bucket action" },
  { id: "GF-03", severity: "HIGH", title: "Missing or non-expiring delegated group/bucket policy timestamp" },
  { id: "GF-04", severity: "HIGH", title: "Insufficient Greenfield 4+2 Reed-Solomon SP redundancy (<6 secondary SPs)" },
  { id: "GF-05", severity: "HIGH", title: "Invalid cross-chain mirror chainId or zero relay-fee budget" },
  { id: "GF-06", severity: "MEDIUM", title: "Missing or malformed 32-byte SHA-256 PieceHash content integrity pin" },
  { id: "GF-07", severity: "HIGH", title: "Unencrypted credential/key/PII object prefix in Greenfield bucket" }
]);

export const STATIC_RULES = Object.freeze([
  {
    id: "BNB-01",
    severity: "CRITICAL",
    title: "tx.origin used for authorization instead of msg.sender",
    remediation: "Use msg.sender (or EIP-712/EIP-7702 verified signer) for access control.",
    pattern: /\btx\.origin\b/
  },
  {
    id: "BNB-02",
    severity: "CRITICAL",
    title: "Unchecked low-level delegatecall target (proxy / EIP-7702 hijack risk)",
    remediation: "Restrict delegatecall strictly to immutable audited implementation addresses.",
    pattern: /\.delegatecall\s*\(/
  },
  {
    id: "BNB-03",
    severity: "HIGH",
    title: "Raw BEP-20 transfer/transferFrom without SafeERC20 wrapper or return-value check",
    remediation: "Wrap BEP-20 transfers with OpenZeppelin SafeERC20.safeTransfer / safeTransferFrom.",
    pattern: /(?:^|[;\s{}])(?:[A-Za-z_]\w*(?:\([^)]*\))?)\.(?:transfer|transferFrom)\s*\([^;]+\)\s*;/
  },
  {
    id: "BNB-04",
    severity: "HIGH",
    title: "Unlimited BEP-20 token approval (type(uint256).max) in router or agent integration",
    remediation: "Approve exact required allowance or use EIP-2612 permit with bounded amount and deadline.",
    pattern: /\.approve\s*\([^,]+,\s*(?:type\s*\(\s*uint256\s*\)\.max|0xf{64}|UINT256_MAX)\s*\)/i
  },
  {
    id: "BNB-05",
    severity: "CRITICAL",
    title: "External .call{value: ...} detected without ReentrancyGuard nonReentrant modifier",
    remediation: "Apply Checks-Effects-Interactions and guard external value calls with nonReentrant.",
    pattern: /\.call\s*\{\s*value\s*:/
  },
  {
    id: "BNB-06",
    severity: "HIGH",
    title: "BSC Maxwell 0.75s / Lorentz 1.5s block-time drift (legacy 3s blocks-per-day 28800 assumption)",
    remediation: "Anchor timelocks and emissions to block.timestamp instead of legacy 3s BSC block counts (28800/day).",
    pattern: /\b(?:BLOCKS_PER_DAY|blocksPerDay|DAILY_BLOCKS)\s*=\s*28[_,]?800\b|\bblock\.number\s*\+\s*28[_,]?800\b/
  },
  {
    id: "BNB-07",
    severity: "CRITICAL",
    title: "Hardcoded chainId (e.g. Ethereum mainnet 1) instead of block.chainid in signature domain",
    remediation: "Bind EIP-712 domain separators dynamically to block.chainid (56 BSC / 204 opBNB).",
    pattern: /\bchainId\s*[:=]\s*1\b(?![0-9])/
  },
  {
    id: "BNB-08",
    severity: "HIGH",
    title: "Zero slippage protection (amountOutMin = 0) or block.timestamp deadline (BEP-322 MEV sandwich risk)",
    remediation: "Enforce caller-supplied non-zero amountOutMin and strict off-chain expiry deadline.",
    pattern: /\bamountOutMin\s*[:=]\s*0\b|\bdeadline\s*[:=]\s*block\.timestamp\b/
  },
  {
    id: "BNB-09",
    severity: "HIGH",
    title: "Spot AMM getReserves() used directly for pricing without TWAP or oracle staleness guard",
    remediation: "Use Chainlink/RedStone feeds with updatedAt staleness bounds and answeredInRound checks, or multi-block TWAP.",
    pattern: /\.getReserves\s*\(\s*\)/
  },
  {
    id: "BNB-10",
    severity: "CRITICAL",
    title: "opBNB L2CrossDomainMessenger callback missing xDomainMessageSender verification",
    remediation: "Verify both msg.sender == address(messenger) and messenger.xDomainMessageSender() == trustedL1Sender.",
    pattern: /\bL2CrossDomainMessenger\b/
  },
  {
    id: "BNB-11",
    severity: "CRITICAL",
    title: "Empty or unguarded UUPS _authorizeUpgrade(address) hook",
    remediation: "Restrict _authorizeUpgrade with onlyOwner / onlyRole(UPGRADER_ROLE) and timelock.",
    pattern: /function\s+_authorizeUpgrade\s*\([^)]*\)[^{]*\{\s*\}/
  },
  {
    id: "BNB-12",
    severity: "HIGH",
    title: "ecrecover() result used without zero-address guard (ecrecover returns address(0) on invalid sig)",
    remediation: "Require recovered != address(0) and enforce EIP-2 low-s (OpenZeppelin ECDSA.recover).",
    pattern: /\becrecover\s*\(/
  },
  {
    id: "BNB-13",
    severity: "MEDIUM",
    title: "Unbounded dynamic storage array loop (block gas-limit DoS on BSC/opBNB)",
    remediation: "Paginate batch operations with explicit max-items cap or use pull-payment accounting.",
    pattern: /for\s*\([^;]*;\s*\w+\s*<\s*[A-Za-z_]\w*\.length\s*;/
  },
  {
    id: "BNB-14",
    severity: "CRITICAL",
    title: "Hardcoded private key or sensitive 64-hex credential literal in source",
    remediation: "Load signing keys exclusively from hardware signers or airgapped KMS outside source control.",
    pattern: /\b(?:PRIVATE_KEY|SIGNER_KEY|DEPLOYER_KEY|SP_PRIVATE_KEY)\s*[:=]\s*["']0x[0-9a-fA-F]{64}["']/
  },
  {
    id: "BNB-15",
    severity: "HIGH",
    title: "Deprecated selfdestruct() usage (EIP-6780 post-Haber semantics on BSC)",
    remediation: "Remove selfdestruct and use explicit pausable / withdrawal state machines.",
    pattern: /\bselfdestruct\s*\(/
  },
  {
    id: "BNB-16",
    severity: "MEDIUM",
    title: "abi.encodePacked() with multiple arguments (dynamic hash-collision risk in proofs)",
    remediation: "Use abi.encode() instead of abi.encodePacked() for cross-chain and Greenfield Merkle hashes.",
    pattern: /\babi\.encodePacked\s*\([^,)]+,[^)]+\)/
  }
]);

const SEVERITY_WEIGHT = Object.freeze({
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 8,
  LOW: 3
});

function scoreFromFindings(findings) {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_WEIGHT[f.severity] || 10;
  }
  return Math.max(0, 100 - penalty);
}

// String-aware comment stripper preserving line numbers (0 false positives on comments)
export function stripCommentsPreserveLines(source) {
  const s = String(source || "");
  let out = "";
  let i = 0;
  const n = s.length;
  while (i < n) {
    const ch = s[i];
    const next = i + 1 < n ? s[i + 1] : "";
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      out += ch;
      i++;
      while (i < n) {
        const c = s[i];
        out += c;
        if (c === "\\" && i + 1 < n) {
          out += s[i + 1];
          i += 2;
          continue;
        }
        i++;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && s[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n) {
        if (s[i] === "*" && i + 1 < n && s[i + 1] === "/") {
          i += 2;
          break;
        }
        if (s[i] === "\n") out += "\n";
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

export function verifyEip7702AgentAuth(payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error("EIP7702_PAYLOAD_REQUIRED");
  }
  const chainId = Number(payload.chainId);
  const nonce = payload.nonce === undefined ? -1 : Number(payload.nonce);
  const delegatee = String(payload.delegatee || "");
  const findings = [];

  if (!Number.isInteger(chainId) || chainId < 0) {
    throw new Error("INVALID_CHAIN_ID");
  }
  if (chainId === 0) {
    findings.push({
      ruleId: "AUTH-01",
      severity: "CRITICAL",
      message: "EIP-7702 authorization uses wildcard chain_id=0, allowing cross-chain replay across BSC, opBNB, and arbitrary EVM networks."
    });
  } else if (!TARGET_EVM_BNB_CHAINS.has(chainId)) {
    findings.push({
      ruleId: "AUTH-07",
      severity: "MEDIUM",
      message: `Target chainId ${chainId} is outside BNB Chain EVM networks (56 BSC, 204 opBNB, 97/5611 testnets).`
    });
  }

  const addrCheck = verifyEip55Address(delegatee);
  const codeHashPinned = typeof payload.expectedCodeHash === "string" && /^0x[0-9a-fA-F]{64}$/.test(payload.expectedCodeHash);
  if (!addrCheck.validFormat || addrCheck.isZero || addrCheck.mixedCaseInvalid || !codeHashPinned) {
    findings.push({
      ruleId: "AUTH-02",
      severity: "CRITICAL",
      message: !addrCheck.validFormat
        ? "Delegatee address is not a valid 20-byte EVM hex address."
        : addrCheck.isZero
          ? "Delegatee address is the zero address."
          : addrCheck.mixedCaseInvalid
            ? `Delegatee address failed EIP-55 checksum (expected ${addrCheck.expected}).`
            : "Delegatee contract lacks a 32-byte expectedCodeHash pin against proxy/implementation drift."
    });
  }

  let authCrypto = null;
  if (addrCheck.validFormat && Number.isInteger(nonce) && nonce >= 0) {
    authCrypto = computeEip7702AuthHash(chainId, delegatee, nonce);
  }

  const perTxWei = payload.spendingCapWei !== undefined ? BigInt(payload.spendingCapWei) : -1n;
  const dailyCapWei = payload.dailyCapWei !== undefined ? BigInt(payload.dailyCapWei) : -1n;
  if (perTxWei <= 0n || dailyCapWei <= 0n || perTxWei > dailyCapWei || dailyCapWei > MAX_SAFE_AGENT_DAILY_WEI) {
    findings.push({
      ruleId: "AUTH-03",
      severity: "HIGH",
      message: "Autonomous agent lacks bounded positive per-tx and daily BNB spending caps (<= 100 BNB default policy ceiling)."
    });
  }

  const nowTs = Number(payload.nowTimestamp || 1798761600);
  const validUntil = Number(payload.validUntil || 0);
  if (!Number.isFinite(validUntil) || validUntil <= nowTs || (validUntil - nowTs) > MAX_SAFE_SESSION_WINDOW_SEC) {
    findings.push({
      ruleId: "AUTH-04",
      severity: "HIGH",
      message: "Session-key validUntil is missing, already expired, or exceeds the 30-day maximum delegation window."
    });
  }

  const selectors = Array.isArray(payload.allowedSelectors) ? payload.allowedSelectors.map((x) => String(x).toLowerCase()) : [];
  const hasWildcard = selectors.length === 0 || selectors.includes("*") || selectors.includes("0x*");
  const dangerousFound = selectors.filter((sel) => Boolean(DANGEROUS_SELECTORS[sel]));
  if (hasWildcard || dangerousFound.length > 0 || payload.allowDelegatecall === true) {
    findings.push({
      ruleId: "AUTH-05",
      severity: "HIGH",
      message: hasWildcard
        ? "Allowed function selector allowlist is empty or wildcard (*)."
        : payload.allowDelegatecall === true
          ? "Agent delegation explicitly permits unrestricted delegatecall."
          : `Dangerous privileged selector(s) in agent allowlist: ${dangerousFound.map((s) => `${s} (${DANGEROUS_SELECTORS[s]})`).join(", ")}.`
    });
  }

  const sCheck = payload.signatureS !== undefined ? isLowS(payload.signatureS) : { valid: false, lowS: false };
  if (!Number.isInteger(nonce) || nonce < 0 || !sCheck.valid || !sCheck.lowS) {
    findings.push({
      ruleId: "AUTH-06",
      severity: "HIGH",
      message: !Number.isInteger(nonce) || nonce < 0
        ? "EIP-7702 authorization nonce must be a non-negative integer."
        : "Signature scalar s is missing, out of range, or violates EIP-2 low-s canonical bound (s <= secp256k1n/2)."
    });
  }

  const score = scoreFromFindings(findings);
  return {
    ok: findings.length === 0,
    score,
    network: BNB_CHAIN_IDS[chainId] || `Unknown EVM (${chainId})`,
    eip55: addrCheck,
    eip7702: authCrypto,
    eip2LowS: sCheck,
    findingsCount: findings.length,
    findings
  };
}

export function verifyEip712BnbDomain(payload) {
  if (!payload || typeof payload !== "object" || !payload.domain) {
    throw new Error("EIP712_DOMAIN_REQUIRED");
  }
  const domain = payload.domain;
  const message = payload.message || {};
  const findings = [];

  if (domain.chainId === undefined || domain.chainId === null || Number(domain.chainId) === 0) {
    findings.push({
      ruleId: "EIP712-01",
      severity: "CRITICAL",
      message: "EIP-712 domain omits chainId (or sets 0), enabling cross-chain signature replay across BSC and opBNB."
    });
  } else if (!TARGET_EVM_BNB_CHAINS.has(Number(domain.chainId))) {
    findings.push({
      ruleId: "EIP712-03",
      severity: "HIGH",
      message: `EIP-712 domain chainId ${domain.chainId} does not match BSC (56), opBNB (204), or BNB testnets (97/5611).`
    });
  }

  const vcCheck = domain.verifyingContract ? verifyEip55Address(domain.verifyingContract) : { validFormat: false, isZero: true, checksummed: false, mixedCaseInvalid: false };
  if (!vcCheck.validFormat || vcCheck.isZero) {
    findings.push({
      ruleId: "EIP712-02",
      severity: "CRITICAL",
      message: "EIP-712 domain verifyingContract is missing, malformed, or the zero address."
    });
  } else if (vcCheck.mixedCaseInvalid) {
    findings.push({
      ruleId: "EIP712-06",
      severity: "MEDIUM",
      message: `verifyingContract failed EIP-55 checksum (expected ${vcCheck.expected}).`
    });
  }

  const nowTs = Number(payload.nowTimestamp || 1798761600);
  const deadline = message.deadline !== undefined ? Number(message.deadline) : 0;
  if (!Number.isFinite(deadline) || deadline <= nowTs || (deadline - nowTs) > MAX_SAFE_SESSION_WINDOW_SEC) {
    findings.push({
      ruleId: "EIP712-04",
      severity: "HIGH",
      message: "EIP-712 typed-data message deadline is missing, expired, or exceeds 30-day safety window."
    });
  }

  if (message.nonce === undefined || message.nonce === null || Number(message.nonce) < 0 || !Number.isInteger(Number(message.nonce))) {
    findings.push({
      ruleId: "EIP712-05",
      severity: "HIGH",
      message: "EIP-712 typed-data message omits a non-negative monotonic nonce."
    });
  }

  let domainInfo = null;
  let digest = null;
  let structHash = null;
  if (vcCheck.validFormat || domain.verifyingContract === undefined) {
    const cleanDomain = { ...domain };
    if (!vcCheck.validFormat) delete cleanDomain.verifyingContract;
    domainInfo = computeEip712DomainSeparator(cleanDomain);
    structHash = payload.structHash && /^0x[0-9a-fA-F]{64}$/.test(payload.structHash)
      ? payload.structHash
      : keccak256Hex(JSON.stringify(message));
    digest = computeEip712Digest(domainInfo.domainSeparator, structHash);
  }

  return {
    ok: findings.length === 0,
    score: scoreFromFindings(findings),
    network: BNB_CHAIN_IDS[Number(domain.chainId)] || `Unknown (${domain.chainId})`,
    domainInfo,
    structHash,
    eip712Digest: digest,
    findingsCount: findings.length,
    findings
  };
}

export function auditGreenfieldPolicy(policy) {
  if (!policy || typeof policy !== "object") {
    throw new Error("GREENFIELD_POLICY_REQUIRED");
  }
  const findings = [];
  const sensitivity = String(policy.dataClassification || "public").toLowerCase();
  const visibility = String(policy.visibility || "").toUpperCase();

  if ((sensitivity === "private" || sensitivity === "confidential" || sensitivity === "agent-weights" || sensitivity === "pii") &&
      visibility === "VISIBILITY_TYPE_PUBLIC_READ") {
    findings.push({
      ruleId: "GF-01",
      severity: "CRITICAL",
      message: `Sensitive Greenfield bucket (${sensitivity}) is exposed with VISIBILITY_TYPE_PUBLIC_READ.`
    });
  }

  const statements = Array.isArray(policy.statements) ? policy.statements : [];
  for (const st of statements) {
    const resList = Array.isArray(st.resources) ? st.resources.map(String) : [];
    const actList = Array.isArray(st.actions) ? st.actions.map((a) => String(a).toUpperCase()) : [];
    const effect = String(st.effect || "EFFECT_ALLOW").toUpperCase();
    const hasWildcardRes = resList.some((r) => r === "*" || r.includes("::*/*") || r.endsWith(":*"));
    const hasDestructive = actList.some((a) => a === "ACTION_DELETE_OBJECT" || a === "ACTION_DELETE_BUCKET" || a === "ACTION_UPDATE_BUCKET_INFO" || a === "ACTION_TYPE_ALL");
    if (effect === "EFFECT_ALLOW" && (hasWildcardRes || (hasDestructive && st.principalType === "PRINCIPAL_TYPE_PUBLIC"))) {
      findings.push({
        ruleId: "GF-02",
        severity: "CRITICAL",
        message: "Greenfield policy grants wildcard GRN or unauthenticated destructive bucket/object actions."
      });
      break;
    }
  }

  const nowTs = Number(policy.nowTimestamp || 1798761600);
  const expTs = Number(policy.expirationTimestamp || 0);
  if (!Number.isFinite(expTs) || expTs <= nowTs || (expTs - nowTs) > 365 * 86400) {
    findings.push({
      ruleId: "GF-03",
      severity: "HIGH",
      message: "Greenfield policy expirationTimestamp is missing, expired, or exceeds 365-day delegation bound."
    });
  }

  const secondarySps = Number(policy.secondarySpCount ?? 0);
  if (!Number.isInteger(secondarySps) || secondarySps < 6) {
    findings.push({
      ruleId: "GF-04",
      severity: "HIGH",
      message: `Greenfield secondarySpCount (${secondarySps}) is below standard 4+2 Reed-Solomon durability minimum (6 secondary SPs).`
    });
  }

  const mirrorChainId = Number(policy.mirrorChainId ?? 0);
  const relayFeeWei = policy.relayFeeBudgetWei !== undefined ? BigInt(policy.relayFeeBudgetWei) : 0n;
  if (policy.crossChainMirrorEnabled === true && (!TARGET_EVM_BNB_CHAINS.has(mirrorChainId) || relayFeeWei <= 0n)) {
    findings.push({
      ruleId: "GF-05",
      severity: "HIGH",
      message: `Cross-chain Greenfield mirror requires a valid BNB target chainId (56/97/204/5611) and positive relayFeeBudgetWei.`
    });
  }

  const pieceHashes = Array.isArray(policy.pieceHashes) ? policy.pieceHashes : [];
  const validHashes = pieceHashes.length > 0 && pieceHashes.every((h) => typeof h === "string" && /^[0-9a-fA-F]{64}$/.test(h));
  if (!validHashes) {
    findings.push({
      ruleId: "GF-06",
      severity: "MEDIUM",
      message: "Greenfield object manifest lacks valid 32-byte SHA-256 PieceHash integrity pins."
    });
  }

  const objectNames = Array.isArray(policy.objectNames) ? policy.objectNames.map(String) : [];
  const sensitivePathRe = /(?:^|\/)(?:\.env|id_rsa|private[_-]?key|mnemonic|seed[_-]?phrase|wallet\.json|credentials\.json|secrets?\.)/i;
  if (policy.clientSideEncrypted !== true && objectNames.some((o) => sensitivePathRe.test(o))) {
    findings.push({
      ruleId: "GF-07",
      severity: "HIGH",
      message: "Unencrypted credential/private-key object name detected in Greenfield bucket manifest."
    });
  }

  const merkleRoot = computeDomainSeparatedMerkleRoot(
    validHashes ? pieceHashes : [String(policy.bucketName || "greenfield-empty")]
  );

  return {
    ok: findings.length === 0,
    score: scoreFromFindings(findings),
    bucketName: String(policy.bucketName || ""),
    merklePieceRoot: merkleRoot,
    findingsCount: findings.length,
    findings
  };
}

export function auditBnbContract(source, filename = "Contract.sol") {
  const raw = String(source || "");
  const stripped = stripCommentsPreserveLines(raw);
  const lines = stripped.split("\n");
  const findings = [];

  for (const rule of STATIC_RULES) {
    // Context-aware guards to eliminate false positives on hardened contracts
    if (rule.id === "BNB-05") {
      const hasValueCall = rule.pattern.test(stripped);
      const hasNonReentrant = /\bnonReentrant\b/.test(stripped);
      if (hasValueCall && !hasNonReentrant) {
        const lineIdx = lines.findIndex((l) => rule.pattern.test(l));
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          remediation: rule.remediation,
          line: lineIdx >= 0 ? lineIdx + 1 : 1,
          file: filename
        });
      }
      continue;
    }
    if (rule.id === "BNB-10") {
      const usesMessenger = rule.pattern.test(stripped);
      const checksSender = /\.\s*xDomainMessageSender\s*\(\s*\)/.test(stripped);
      if (usesMessenger && !checksSender) {
        const lineIdx = lines.findIndex((l) => rule.pattern.test(l));
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          remediation: rule.remediation,
          line: lineIdx >= 0 ? lineIdx + 1 : 1,
          file: filename
        });
      }
      continue;
    }
    if (rule.id === "BNB-12") {
      const usesEcrecover = rule.pattern.test(stripped);
      const guardsZero = /!=\s*address\s*\(\s*0\s*\)/.test(stripped);
      if (usesEcrecover && !guardsZero) {
        const lineIdx = lines.findIndex((l) => rule.pattern.test(l));
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          remediation: rule.remediation,
          line: lineIdx >= 0 ? lineIdx + 1 : 1,
          file: filename
        });
      }
      continue;
    }
    if (rule.id === "BNB-03") {
      let hitLine = -1;
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i];
        if (/\bsafeTransfer(?:From)?\s*\(/.test(l)) continue;
        if (/\b(?:require|if|bool\s+\w+\s*=|return)\b/.test(l)) continue;
        if (rule.pattern.test(l)) {
          hitLine = i + 1;
          break;
        }
      }
      if (hitLine > 0) {
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          remediation: rule.remediation,
          line: hitLine,
          file: filename
        });
      }
      continue;
    }
    const lineIdx = lines.findIndex((l) => rule.pattern.test(l));
    if (lineIdx >= 0) {
      findings.push({
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        remediation: rule.remediation,
        line: lineIdx + 1,
        file: filename
      });
    }
  }

  return {
    ok: findings.length === 0,
    score: scoreFromFindings(findings),
    file: filename,
    rulesChecked: STATIC_RULES.length,
    findingsCount: findings.length,
    findings
  };
}

export function buildSarifReport(auditResult, filename = "Contract.sol") {
  const sarifLevel = (sev) => (sev === "CRITICAL" || sev === "HIGH" ? "error" : "warning");
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "BNBGuard-MCP",
            version: BNBGUARD_VERSION,
            informationUri: "https://bnbguard-mcp.pages.dev",
            rules: STATIC_RULES.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
              help: { text: r.remediation },
              defaultConfiguration: { level: sarifLevel(r.severity) }
            }))
          }
        },
        results: (auditResult.findings || []).map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.title} -- ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || filename },
                region: { startLine: f.line || 1 }
              }
            }
          ]
        }))
      }
    ]
  };
}

export function listBnbGuardRules() {
  return {
    version: BNBGUARD_VERSION,
    totalRules: AUTH_RULES.length + EIP712_RULES.length + GREENFIELD_RULES.length + STATIC_RULES.length,
    eip7702AuthRules: AUTH_RULES,
    eip712DomainRules: EIP712_RULES,
    greenfieldAclRules: GREENFIELD_RULES,
    staticContractRules: STATIC_RULES.map(({ id, severity, title, remediation }) => ({ id, severity, title, remediation })),
    knownSelectorsSample: {
      transfer: abiSelector("transfer(address,uint256)"),
      approve: abiSelector("approve(address,uint256)"),
      transferFrom: abiSelector("transferFrom(address,address,uint256)")
    }
  };
}
