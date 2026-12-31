#!/usr/bin/env node
// BNBGuard-MCP v1.0.0 CLI & Stdio MCP Server (MIT)
import fs from "node:fs";
import readline from "node:readline";
import {
  BNBGUARD_VERSION,
  auditBnbContract,
  auditGreenfieldPolicy,
  buildSarifReport,
  listBnbGuardRules,
  verifyEip712BnbDomain,
  verifyEip7702AgentAuth
} from "../lib/bnbguard_engine.mjs";
import {
  BNBGUARD_TEST_VECTORS,
  COMMENT_TRAP_BNB_CONTRACT,
  HARDENED_BNB_CONTRACT,
  HARDENED_EIP712_BSC,
  HARDENED_EIP7702_AUTH,
  HARDENED_GREENFIELD_POLICY,
  VULNERABLE_BNB_CONTRACT,
  VULNERABLE_EIP712_REPLAY,
  VULNERABLE_EIP7702_AUTH,
  VULNERABLE_GREENFIELD_POLICY
} from "../lib/bnbguard_vectors.mjs";

const FORBIDDEN_FLAGS = new Set([
  "--token", "--api-key", "--secret", "--pat", "--private-key", "--mnemonic", "--vast-key"
]);

function checkSafeArgs(argv) {
  for (const a of argv) {
    const key = String(a).split("=")[0].toLowerCase();
    if (FORBIDDEN_FLAGS.has(key)) {
      console.error(JSON.stringify({ ok: false, error: `FORBIDDEN_SECRET_CLI_FLAG:${key}` }));
      process.exitCode = 2;
      return false;
    }
  }
  return true;
}

function runSelfTest() {
  const authOk = verifyEip7702AgentAuth(HARDENED_EIP7702_AUTH);
  const authBad = verifyEip7702AgentAuth(VULNERABLE_EIP7702_AUTH);
  const e712Ok = verifyEip712BnbDomain(HARDENED_EIP712_BSC);
  const e712Bad = verifyEip712BnbDomain(VULNERABLE_EIP712_REPLAY);
  const gfOk = auditGreenfieldPolicy(HARDENED_GREENFIELD_POLICY);
  const gfBad = auditGreenfieldPolicy(VULNERABLE_GREENFIELD_POLICY);
  const solVuln = auditBnbContract(VULNERABLE_BNB_CONTRACT, "VulnerableBscAgentVault.sol");
  const solHard = auditBnbContract(HARDENED_BNB_CONTRACT, "HardenedBscAgentVault.sol");
  const solTrap = auditBnbContract(COMMENT_TRAP_BNB_CONTRACT, "CleanBnbHelper.sol");

  const ok =
    authOk.ok && authOk.score === 100 &&
    !authBad.ok && authBad.findingsCount >= 6 &&
    e712Ok.ok && e712Ok.score === 100 &&
    !e712Bad.ok && e712Bad.findingsCount >= 4 &&
    gfOk.ok && gfOk.score === 100 &&
    !gfBad.ok && gfBad.findingsCount === 7 &&
    solVuln.findingsCount === 16 && solVuln.score === 0 &&
    solHard.findingsCount === 0 && solHard.score === 100 &&
    solTrap.findingsCount === 0 && solTrap.score === 100;

  return {
    ok,
    version: BNBGUARD_VERSION,
    eip7702: { hardenedScore: authOk.score, vulnerableFindings: authBad.findingsCount },
    eip712: { hardenedScore: e712Ok.score, vulnerableFindings: e712Bad.findingsCount },
    greenfield: { hardenedScore: gfOk.score, vulnerableFindings: gfBad.findingsCount },
    solidityStatic: { vulnerable: solVuln.findingsCount, hardened: solHard.findingsCount, commentTrap: solTrap.findingsCount },
    vectorsCount: BNBGUARD_TEST_VECTORS.length
  };
}

function handleMcpRequest(req) {
  const id = req.id ?? null;
  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "bnbguard-mcp", version: BNBGUARD_VERSION }
      }
    };
  }
  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          { name: "verify_eip7702_agent_auth", description: "Verify EIP-7702 (0x05) BSC/opBNB agent authorization RLP hash, spending caps, session window & EIP-2 low-s." },
          { name: "verify_eip712_bnb_domain", description: "Verify EIP-712 typed-data domain separator and BSC (56) / opBNB (204) cross-chain replay safety." },
          { name: "audit_greenfield_policy", description: "Audit BNB Greenfield bucket/object ACL policies, 4+2 RS SP redundancy, mirror config & PieceHash pins." },
          { name: "audit_bnb_contract", description: "Audit BSC/opBNB Solidity contracts against 16 BNB-specific rules (BNB-01..16) with optional SARIF 2.1.0." },
          { name: "list_bnbguard_rules", description: "List all 36 BNBGuard-MCP rules and 18 deterministic offline cryptographic test vectors." }
        ]
      }
    };
  }
  if (req.method === "tools/call") {
    const name = req.params?.name;
    const args = req.params?.arguments || {};
    let result;
    if (name === "verify_eip7702_agent_auth") {
      result = verifyEip7702AgentAuth(args.payload || HARDENED_EIP7702_AUTH);
    } else if (name === "verify_eip712_bnb_domain") {
      result = verifyEip712BnbDomain(args.payload || HARDENED_EIP712_BSC);
    } else if (name === "audit_greenfield_policy") {
      result = auditGreenfieldPolicy(args.policy || HARDENED_GREENFIELD_POLICY);
    } else if (name === "audit_bnb_contract") {
      const res = auditBnbContract(args.source ?? HARDENED_BNB_CONTRACT, args.filename || "Contract.sol");
      result = args.format === "sarif" ? buildSarifReport(res, args.filename || "Contract.sol") : res;
    } else if (name === "list_bnbguard_rules") {
      result = { ...listBnbGuardRules(), vectors: BNBGUARD_TEST_VECTORS };
    } else {
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
    }
    return {
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text: JSON.stringify(result) }] }
    };
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported method: ${req.method}` } };
}

function main() {
  const argv = process.argv.slice(2);
  if (!checkSafeArgs(argv)) return;

  if (argv.length === 0) {
    console.error(JSON.stringify({
      ok: false,
      error: "MISSING_SUBCOMMAND",
      usage: "bnbguard-mcp [--version | --self-test | eip7702 | eip712 | greenfield | audit-contract <file> [--sarif] | vectors | mcp]"
    }));
    process.exitCode = 3;
    return;
  }

  const cmd = argv[0];
  if (cmd === "--version" || cmd === "-v") {
    console.log(JSON.stringify({
      name: "bnbguard-mcp",
      version: BNBGUARD_VERSION,
      license: "MIT",
      description: "BNBGuard-MCP v1.0.0 -- Offline BNB Chain (BSC, opBNB & BNB Greenfield) Security Verifier"
    }));
    return;
  }

  if (cmd === "--self-test") {
    const out = runSelfTest();
    console.log(JSON.stringify(out, null, 2));
    if (!out.ok) process.exitCode = 1;
    return;
  }

  if (cmd === "eip7702") {
    const payload = argv[1] && argv[1] !== "--vulnerable"
      ? JSON.parse(fs.readFileSync(argv[1], "utf8"))
      : (argv[1] === "--vulnerable" ? VULNERABLE_EIP7702_AUTH : HARDENED_EIP7702_AUTH);
    console.log(JSON.stringify(verifyEip7702AgentAuth(payload), null, 2));
    return;
  }

  if (cmd === "eip712") {
    const payload = argv[1] && argv[1] !== "--vulnerable"
      ? JSON.parse(fs.readFileSync(argv[1], "utf8"))
      : (argv[1] === "--vulnerable" ? VULNERABLE_EIP712_REPLAY : HARDENED_EIP712_BSC);
    console.log(JSON.stringify(verifyEip712BnbDomain(payload), null, 2));
    return;
  }

  if (cmd === "greenfield") {
    const policy = argv[1] && argv[1] !== "--vulnerable"
      ? JSON.parse(fs.readFileSync(argv[1], "utf8"))
      : (argv[1] === "--vulnerable" ? VULNERABLE_GREENFIELD_POLICY : HARDENED_GREENFIELD_POLICY);
    console.log(JSON.stringify(auditGreenfieldPolicy(policy), null, 2));
    return;
  }

  if (cmd === "audit-contract") {
    const wantSarif = argv.includes("--sarif");
    const target = argv.find((a, i) => i > 0 && !a.startsWith("--"));
    const src = target ? fs.readFileSync(target, "utf8") : HARDENED_BNB_CONTRACT;
    const fname = target || "HardenedBscAgentVault.sol";
    const res = auditBnbContract(src, fname);
    console.log(JSON.stringify(wantSarif ? buildSarifReport(res, fname) : res, null, 2));
    return;
  }

  if (cmd === "vectors") {
    console.log(JSON.stringify({ version: BNBGUARD_VERSION, count: BNBGUARD_TEST_VECTORS.length, vectors: BNBGUARD_TEST_VECTORS }, null, 2));
    return;
  }

  if (cmd === "mcp") {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        const req = JSON.parse(trimmed);
        process.stdout.write(JSON.stringify(handleMcpRequest(req)) + "\n");
      } catch {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
      }
    });
    return;
  }

  console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${cmd}` }));
  process.exitCode = 2;
}

main();
