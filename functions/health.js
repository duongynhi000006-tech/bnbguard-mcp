// Cloudflare Pages Function: GET /health (Pure Web-Standard JS, zero Node runtime globals)
import { BNBGUARD_VERSION, listBnbGuardRules } from "../lib/bnbguard_engine.mjs";
import { BNBGUARD_TEST_VECTORS } from "../lib/bnbguard_vectors.mjs";

const SECURITY_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer"
};

export async function onRequest(context) {
  const method = context?.request?.method || "GET";
  if (method !== "GET") {
    return new Response(JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED" }), {
      status: 405,
      headers: { ...SECURITY_HEADERS, allow: "GET" }
    });
  }
  const rules = listBnbGuardRules();
  return new Response(JSON.stringify({
    ok: true,
    service: "bnbguard-mcp",
    version: BNBGUARD_VERSION,
    program: "BNB Chain Grants Program",
    chains: ["BSC Mainnet (56)", "opBNB Mainnet (204)", "BNB Greenfield (1017)"],
    tools: 5,
    rulesTotal: rules.totalRules,
    staticRules: rules.staticContractRules.length,
    vectors: BNBGUARD_TEST_VECTORS.length,
    outboundNetworkCalls: 0,
    runtime: "cloudflare-pages-workers-pure"
  }), {
    status: 200,
    headers: SECURITY_HEADERS
  });
}
