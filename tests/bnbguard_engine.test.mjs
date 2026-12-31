import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  SECP256K1_HALF_N,
  abiSelector,
  bytesToHex,
  computeDomainSeparatedMerkleRoot,
  computeEip712DomainSeparator,
  computeEip7702AuthHash,
  isLowS,
  keccak256Hex,
  rlpEncode,
  sha256Hex,
  toChecksumAddress,
  verifyEip55Address
} from "../lib/bnbguard_crypto.mjs";
import {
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
import { onRequest as healthHandler } from "../functions/health.js";
import { onRequest as mcpHandler } from "../functions/mcp.js";

test("Pure-JS Keccak-256, SHA-256, RLP, EIP-55, ABI Selectors & EIP-2 Low-s match canonical vectors", () => {
  assert.equal(keccak256Hex(""), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(keccak256Hex("abc"), "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert.equal(abiSelector("transfer(address,uint256)"), "0xa9059cbb");
  assert.equal(abiSelector("approve(address,uint256)"), "0x095ea7b3");
  assert.equal(abiSelector("transferFrom(address,address,uint256)"), "0x23b872dd");

  // Cross-verify Pure-JS SHA-256 vs Node crypto across block boundaries (0..1000 B)
  for (const len of [0, 1, 55, 56, 63, 64, 65, 128, 200, 1000]) {
    const msg = new Uint8Array(len);
    for (let i = 0; i < len; i++) msg[i] = (i * 37 + 11) & 0xff;
    const expected = crypto.createHash("sha256").update(msg).digest("hex");
    assert.equal(sha256Hex(msg), expected, `SHA-256 mismatch at len=${len}`);
  }

  // Domain-separated Merkle root (0x00 leaf vs 0x01 node)
  const r1 = computeDomainSeparatedMerkleRoot(["a", "b"]);
  const r2 = computeDomainSeparatedMerkleRoot(["b", "a"]);
  assert.notEqual(r1, r2);
  assert.match(r1, /^[0-9a-f]{64}$/);

  // EIP-55
  assert.equal(toChecksumAddress("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
  assert.equal(verifyEip55Address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").checksummed, true);
  assert.equal(verifyEip55Address("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed").mixedCaseInvalid, true);

  // RLP canonical tests (Yellow Paper)
  assert.equal(bytesToHex(rlpEncode("dog")), "83646f67");
  assert.equal(bytesToHex(rlpEncode(["cat", "dog"])), "c88363617483646f67");
  assert.equal(bytesToHex(rlpEncode(0)), "80");
  assert.equal(bytesToHex(rlpEncode(1024)), "820400");

  // EIP-2 low-s boundary
  assert.equal(isLowS("0x" + SECP256K1_HALF_N.toString(16)).lowS, true);
  assert.equal(isLowS("0x" + (SECP256K1_HALF_N + 1n).toString(16)).lowS, false);
});

test("EIP-7702 (0x05) Agent Delegation Verifier catches AUTH-01..07 & computes deterministic RLP Keccak hash", () => {
  const ok = verifyEip7702AgentAuth(HARDENED_EIP7702_AUTH);
  assert.equal(ok.ok, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.network, "BSC Mainnet");
  assert.equal(ok.eip7702.magic, "0x05");
  assert.match(ok.eip7702.authHash, /^0x[0-9a-f]{64}$/);
  assert.equal(ok.eip7702.authHash, computeEip7702AuthHash(56, HARDENED_EIP7702_AUTH.delegatee, 7).authHash);

  const bad = verifyEip7702AgentAuth(VULNERABLE_EIP7702_AUTH);
  assert.equal(bad.ok, false);
  const badIds = new Set(bad.findings.map((f) => f.ruleId));
  for (const id of ["AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "AUTH-05", "AUTH-06"]) {
    assert.ok(badIds.has(id), `Expected ${id}`);
  }

  // Single-field AUTH-07 probe (non-BNB chainId=1)
  const ethOnly = verifyEip7702AgentAuth({ ...HARDENED_EIP7702_AUTH, chainId: 1 });
  assert.deepEqual(ethOnly.findings.map((f) => f.ruleId), ["AUTH-07"]);
});

test("EIP-712 BNB Domain Verifier isolates BSC (56) vs opBNB (204) & catches replay flaws", () => {
  const ok = verifyEip712BnbDomain(HARDENED_EIP712_BSC);
  assert.equal(ok.ok, true);
  assert.equal(ok.score, 100);
  assert.match(ok.eip712Digest, /^0x[0-9a-f]{64}$/);

  const opBnb = verifyEip712BnbDomain({
    ...HARDENED_EIP712_BSC,
    domain: { ...HARDENED_EIP712_BSC.domain, chainId: 204 }
  });
  assert.equal(opBnb.ok, true);
  assert.equal(opBnb.network, "opBNB Mainnet");
  assert.notEqual(ok.domainInfo.domainSeparator, opBnb.domainInfo.domainSeparator);
  assert.notEqual(ok.eip712Digest, opBnb.eip712Digest);

  const sepDirect = computeEip712DomainSeparator(HARDENED_EIP712_BSC.domain);
  assert.equal(sepDirect.domainSeparator, ok.domainInfo.domainSeparator);

  const bad = verifyEip712BnbDomain(VULNERABLE_EIP712_REPLAY);
  assert.equal(bad.ok, false);
  const badIds = new Set(bad.findings.map((f) => f.ruleId));
  for (const id of ["EIP712-01", "EIP712-02", "EIP712-04", "EIP712-05"]) {
    assert.ok(badIds.has(id), `Expected ${id}`);
  }
});

test("BNB Greenfield ACL Verifier catches all 7 GF-01..GF-07 hazards & passes hardened policy", () => {
  const ok = auditGreenfieldPolicy(HARDENED_GREENFIELD_POLICY);
  assert.equal(ok.ok, true);
  assert.equal(ok.score, 100);
  assert.match(ok.merklePieceRoot, /^[0-9a-f]{64}$/);

  const bad = auditGreenfieldPolicy(VULNERABLE_GREENFIELD_POLICY);
  assert.equal(bad.ok, false);
  assert.equal(bad.findingsCount, 7);
  const ids = new Set(bad.findings.map((f) => f.ruleId));
  for (let i = 1; i <= 7; i++) {
    assert.ok(ids.has(`GF-0${i}`), `Expected GF-0${i}`);
  }
});

test("16-Rule BSC/opBNB Solidity Static Auditor catches 16/16 vulnerable, 0/16 hardened & 0/16 comment-trap", () => {
  const vuln = auditBnbContract(VULNERABLE_BNB_CONTRACT, "VulnerableBscAgentVault.sol");
  assert.equal(vuln.findingsCount, 16);
  assert.equal(vuln.score, 0);
  const foundIds = new Set(vuln.findings.map((f) => f.ruleId));
  for (let i = 1; i <= 16; i++) {
    const id = `BNB-${String(i).padStart(2, "0")}`;
    assert.ok(foundIds.has(id), `Missing static rule ${id}`);
  }

  const hard = auditBnbContract(HARDENED_BNB_CONTRACT, "HardenedBscAgentVault.sol");
  assert.equal(hard.findingsCount, 0);
  assert.equal(hard.score, 100);

  const trap = auditBnbContract(COMMENT_TRAP_BNB_CONTRACT, "CleanBnbHelper.sol");
  assert.equal(trap.findingsCount, 0);
  assert.equal(trap.score, 100);

  // SARIF 2.1.0 structure check
  const sarif = buildSarifReport(vuln, "VulnerableBscAgentVault.sol");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
  assert.equal(sarif.runs[0].results.length, 16);
});

test("Rule registry exposes 36 rules and 18 deterministic offline vectors", () => {
  const rules = listBnbGuardRules();
  assert.equal(rules.totalRules, 36);
  assert.equal(BNBGUARD_TEST_VECTORS.length, 18);
});

test("Cloudflare Pages Workers isolation: functions/health.js & functions/mcp.js run cleanly with globalThis.Buffer = undefined", async () => {
  const origBuffer = globalThis.Buffer;
  const origResponse = globalThis.Response;

  class PureWorkersResponse {
    constructor(body, init = {}) {
      this._body = body === null || body === undefined ? "" : String(body);
      this.status = init.status ?? 200;
      this.headers = new Map(Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
    }
    async text() { return this._body; }
    async json() { return JSON.parse(this._body); }
  }

  try {
    globalThis.Buffer = undefined;
    globalThis.Response = PureWorkersResponse;

    const hGet = await healthHandler({ request: { method: "GET" } });
    assert.equal(hGet.status, 200);
    const hData = await hGet.json();
    assert.equal(hData.ok, true);
    assert.equal(hData.tools, 5);
    assert.equal(hData.rulesTotal, 36);
    assert.equal(hData.outboundNetworkCalls, 0);

    const hPost = await healthHandler({ request: { method: "POST" } });
    assert.equal(hPost.status, 405);

    const mOpt = await mcpHandler({ request: { method: "OPTIONS" } });
    assert.equal(mOpt.status, 204);

    const mGet = await mcpHandler({ request: { method: "GET" } });
    assert.equal(mGet.status, 405);

    const mBadJson = await mcpHandler({ request: { method: "POST", text: async () => "{bad" } });
    assert.equal(mBadJson.status, 400);

    const mBig = await mcpHandler({ request: { method: "POST", text: async () => "x".repeat(70000) } });
    assert.equal(mBig.status, 413);

    const callRpc = async (payload) => {
      const r = await mcpHandler({ request: { method: "POST", text: async () => JSON.stringify(payload) } });
      return { status: r.status, body: await r.json() };
    };

    const init = await callRpc({ jsonrpc: "2.0", id: 1, method: "initialize" });
    assert.equal(init.status, 200);
    assert.equal(init.body.result.serverInfo.name, "bnbguard-mcp");

    const list = await callRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.equal(list.status, 200);
    assert.equal(list.body.result.tools.length, 5);

    const toolsToTest = [
      ["verify_eip7702_agent_auth", {}],
      ["verify_eip712_bnb_domain", {}],
      ["audit_greenfield_policy", {}],
      ["audit_bnb_contract", { source: VULNERABLE_BNB_CONTRACT, format: "sarif" }],
      ["list_bnbguard_rules", {}]
    ];
    for (let i = 0; i < toolsToTest.length; i++) {
      const [name, args] = toolsToTest[i];
      const resp = await callRpc({ jsonrpc: "2.0", id: 10 + i, method: "tools/call", params: { name, arguments: args } });
      assert.equal(resp.status, 200, `Tool ${name} failed under Buffer=undefined`);
      assert.ok(resp.body.result.structuredContent, `Missing structuredContent for ${name}`);
    }
  } finally {
    globalThis.Buffer = origBuffer;
    globalThis.Response = origResponse;
  }
});
