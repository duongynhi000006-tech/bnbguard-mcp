// Cloudflare Pages Function: POST /mcp (Stateless JSON-RPC 2.0 MCP, Pure Web-Standard JS)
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
  HARDENED_BNB_CONTRACT,
  HARDENED_EIP712_BSC,
  HARDENED_EIP7702_AUTH,
  HARDENED_GREENFIELD_POLICY
} from "../lib/bnbguard_vectors.mjs";

const MAX_BODY_BYTES = 65536;

const BASE_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "content-type"
};

const TOOL_SPECS = [
  {
    name: "verify_eip7702_agent_auth",
    description: "Verify EIP-7702 (0x05) BSC/opBNB autonomous-agent delegation RLP Keccak-256 hash, spending caps, session window & EIP-2 low-s.",
    inputSchema: { type: "object", properties: { payload: { type: "object" } } }
  },
  {
    name: "verify_eip712_bnb_domain",
    description: "Compute EIP-712 domain separator and 0x1901 digest with BSC (56) / opBNB (204) cross-chain replay isolation checks.",
    inputSchema: { type: "object", properties: { payload: { type: "object" } } }
  },
  {
    name: "audit_greenfield_policy",
    description: "Audit BNB Greenfield bucket/object ACL policies, 4+2 Reed-Solomon SP redundancy, cross-chain mirror & SHA-256 PieceHash integrity.",
    inputSchema: { type: "object", properties: { policy: { type: "object" } } }
  },
  {
    name: "audit_bnb_contract",
    description: "Audit BSC/opBNB Solidity contracts against 16 BNB-specific rules (BNB-01..16, incl. Maxwell 0.75s block-time drift) with optional SARIF 2.1.0.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string" },
        filename: { type: "string" },
        format: { type: "string", enum: ["json", "sarif"] }
      }
    }
  },
  {
    name: "list_bnbguard_rules",
    description: "Return all 36 BNBGuard-MCP security rules and 18 deterministic offline cryptographic test vectors.",
    inputSchema: { type: "object", properties: {} }
  }
];

function jsonRes(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...BASE_HEADERS, ...extraHeaders }
  });
}

export async function onRequest(context) {
  const req = context.request;
  const method = req.method || "GET";

  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: BASE_HEADERS });
  }
  if (method !== "POST") {
    return jsonRes({ ok: false, error: "METHOD_NOT_ALLOWED" }, 405, { allow: "POST, OPTIONS" });
  }

  const rawText = await req.text();
  const byteLen = new TextEncoder().encode(rawText).length;
  if (byteLen > MAX_BODY_BYTES) {
    return jsonRes({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "PAYLOAD_TOO_LARGE" } }, 413);
  }

  let body;
  try {
    body = JSON.parse(rawText);
  } catch {
    return jsonRes({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "INVALID_JSON" } }, 400);
  }

  if (!body || typeof body !== "object" || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return jsonRes({ jsonrpc: "2.0", id: body?.id ?? null, error: { code: -32600, message: "INVALID_JSONRPC_REQUEST" } }, 400);
  }

  const id = body.id ?? null;
  if (body.method === "initialize") {
    return jsonRes({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "bnbguard-mcp", version: BNBGUARD_VERSION }
      }
    });
  }

  if (body.method === "tools/list") {
    return jsonRes({
      jsonrpc: "2.0",
      id,
      result: { tools: TOOL_SPECS }
    });
  }

  if (body.method === "tools/call") {
    const toolName = body.params?.name;
    const args = body.params?.arguments || {};
    try {
      let data;
      if (toolName === "verify_eip7702_agent_auth") {
        data = verifyEip7702AgentAuth(args.payload || HARDENED_EIP7702_AUTH);
      } else if (toolName === "verify_eip712_bnb_domain") {
        data = verifyEip712BnbDomain(args.payload || HARDENED_EIP712_BSC);
      } else if (toolName === "audit_greenfield_policy") {
        data = auditGreenfieldPolicy(args.policy || HARDENED_GREENFIELD_POLICY);
      } else if (toolName === "audit_bnb_contract") {
        const res = auditBnbContract(args.source ?? HARDENED_BNB_CONTRACT, args.filename || "Contract.sol");
        data = args.format === "sarif" ? buildSarifReport(res, args.filename || "Contract.sol") : res;
      } else if (toolName === "list_bnbguard_rules") {
        data = { ...listBnbGuardRules(), vectors: BNBGUARD_TEST_VECTORS };
      } else {
        return jsonRes({ jsonrpc: "2.0", id, error: { code: -32601, message: `UNKNOWN_TOOL:${toolName}` } }, 404);
      }
      return jsonRes({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data) }],
          structuredContent: data
        }
      });
    } catch (err) {
      return jsonRes({
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: String(err?.message || "INVALID_PARAMS") }
      }, 400);
    }
  }

  return jsonRes({ jsonrpc: "2.0", id, error: { code: -32601, message: `UNKNOWN_METHOD:${body.method}` } }, 404);
}
