// Deterministic Pure-ASCII PDF 1.4 Generator for BNBGuard-MCP v1.0.0 (1-Page Letter 612x792)
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const PDF_OUT = path.join(STAGE_ROOT, "public", "BNBGuard_BNBChain_30k_1Page_Proposal.pdf");

function pdfEscape(str) {
  return String(str)
    .replace(/[^\x20-\x7e]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function wrapText(text, maxChars) {
  const words = String(text).split(/\s+/);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if (!cur) cur = w;
    else if (cur.length + 1 + w.length <= maxChars) cur += " " + w;
    else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

export function buildProposalPdfBytes() {
  const ops = [];
  const push = (s) => ops.push(s);

  const text = (x, y, size, font, str, r = 0.10, g = 0.12, b = 0.16) => {
    push(`BT /${font} ${size} Tf ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg 1 0 0 1 ${x.toFixed(1)} ${y.toFixed(1)} Tm (${pdfEscape(str)}) Tj ET`);
  };
  const rect = (x, y, w, h, r, g, b) => {
    push(`${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg ${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)} re f`);
  };
  const hline = (x1, y, x2, lw = 0.7, r = 0.82, g = 0.85, b = 0.89) => {
    push(`${lw} w ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} RG ${x1.toFixed(1)} ${y.toFixed(1)} m ${x2.toFixed(1)} ${y.toFixed(1)} l S`);
  };

  // Header Banner (Dark Charcoal #0B0E11 + BNB Gold #F0B90B top & bottom rule)
  rect(0, 712, 612, 80, 0.043, 0.055, 0.067);
  rect(0, 787, 612, 5, 0.941, 0.725, 0.043);
  rect(0, 710, 612, 2.5, 0.941, 0.725, 0.043);

  text(36, 761, 18, "F2", "BNBGuard-MCP v1.0.0 -- BNB Chain Grants Proposal", 1.0, 1.0, 1.0);
  text(36, 742, 9.5, "F1", "Offline BSC, opBNB & BNB Greenfield Security Verifier | EIP-7702 Agent Delegation | EIP-712 | SARIF 2.1.0", 0.941, 0.725, 0.043);
  text(36, 725, 8.2, "F1", "Applicant: Nguyen Quang Huy (Vietnam, Solo OSS) | Segment: Security | Ask: $30,000 USD / 4m ($15,000 2m Phase-1 Opt) | MIT", 0.82, 0.85, 0.89);

  // KPI Strip (4 crisp cards)
  const cards = [
    ["GRANT ASK", "$30,000 / 4m", "$15k 2m Phase-1 Opt"],
    ["RULES & VECTORS", "36 Rules / 18 Vec", "0 Runtime Deps (MIT)"],
    ["3-CHAIN SCOPE", "BSC + opBNB + GF", "56 / 204 / Greenfield"],
    ["EDGE & CI", "CLI + MCP + SARIF", "0 Telemetry / Offline"]
  ];
  const cw = 128;
  for (let i = 0; i < 4; i++) {
    const cx = 36 + i * (cw + 9.3);
    rect(cx, 650, cw, 48, 0.965, 0.970, 0.978);
    rect(cx, 695.5, cw, 2.5, 0.941, 0.725, 0.043);
    text(cx + 8, 683, 7.2, "F2", cards[i][0], 0.40, 0.45, 0.52);
    text(cx + 8, 668, 11.2, "F2", cards[i][1], 0.07, 0.09, 0.12);
    text(cx + 8, 656, 7.4, "F1", cards[i][2], 0.32, 0.37, 0.44);
  }

  let y = 632;

  const section = (title) => {
    text(36, y, 10.5, "F2", title, 0.07, 0.09, 0.12);
    hline(36, y - 4, 576, 1.0, 0.941, 0.725, 0.043);
    y -= 17;
  };

  const para = (str, size = 8.4, lead = 11.8, maxChars = 116) => {
    for (const line of wrapText(str, maxChars)) {
      text(36, y, size, "F1", line, 0.14, 0.17, 0.21);
      y -= lead;
    }
    y -= 4;
  };

  const bullet = (head, body) => {
    const full = `- ${head}: ${body}`;
    const lines = wrapText(full, 112);
    for (let i = 0; i < lines.length; i++) {
      text(40, y, 8.2, i === 0 ? "F1" : "F1", i === 0 ? lines[i] : "  " + lines[i], 0.14, 0.17, 0.21);
      y -= 10.9;
    }
    y -= 2;
  };

  section("1. Problem Statement & BNB Chain Strategic Alignment");
  para(
    "BNB Chain developers across BSC (chainId 56), opBNB (chainId 204), and BNB Greenfield face protocol-specific security hazards that generic Ethereum linters miss: legacy 3-second BSC block assumptions (28,800 blocks/day) shrink timelocks 4x under 0.75s Maxwell / 1.5s Lorentz blocks; EIP-7702 autonomous on-chain agents risk wildcard chain_id=0 cross-chain replay and unbounded approvals; opBNB cross-domain receivers drop xDomainMessageSender checks; and Greenfield AI-agent buckets suffer public-read or <6-SP 4+2 Reed-Solomon durability leaks. BNBGuard-MCP closes all four gaps offline inside CI pipelines and AI coding assistants."
  );

  section("2. Shipped v1.0.0 Working Architecture (Zero Dependencies, Live Demo & Open-Source Code)");
  bullet(
    "Pure Web-Standard Crypto (lib/bnbguard_crypto.mjs)",
    "24-round FIPS 202 Keccak-256, Yellow Paper RLP, FIPS 180-4 SHA-256 & 0x00/0x01 Merkle roots, EIP-55 checksums, 4-byte ABI selectors, EIP-712 digests, and EIP-2 low-s canonical bounds (zero Node runtime globals)."
  );
  bullet(
    "EIP-7702 Agent Delegation & EIP-712 Verifier (AUTH-01..07, EIP712-01..06)",
    "Hashes 0x05 || RLP([chainId, delegatee, nonce]), enforces BNB chainId binding (56/204/97/5611), delegatee code-hash pinning, BNB spending caps, <=30d session windows, selector allowlists, and BSC-vs-opBNB replay isolation."
  );
  bullet(
    "BNB Greenfield ACL & Redundancy Auditor (GF-01..07)",
    "Detects VISIBILITY_TYPE_PUBLIC_READ on private AI-agent weights/PII, wildcard GRN destructive actions, missing expirations, <6 secondary SP 4+2 RS durability, invalid mirror chainId/relay fee, and SHA-256 PieceHash integrity pins."
  );
  bullet(
    "16-Rule BSC/opBNB Solidity Static Auditor (BNB-01..16) + SARIF 2.1.0 + Stateless MCP",
    "Comment-stripped (0 false positives) detector for Maxwell 0.75s drift, BEP-322 MEV zero-slippage, spot getReserves(), opBNB L2CrossDomainMessenger, UUPS upgrade hooks, and 5 stateless Cloudflare Pages MCP tools."
  );

  y -= 2;
  section("3. Milestone Roadmap & Transparent Budget ($30,000 USD / 4 Months | $15,000 Phase-1 Pilot)");

  // Table header
  rect(36, y - 4, 540, 17, 0.08, 0.10, 0.13);
  text(42, y + 1.5, 8.0, "F2", "Milestone", 1, 1, 1);
  text(105, y + 1.5, 8.0, "F2", "Window", 1, 1, 1);
  text(170, y + 1.5, 8.0, "F2", "Verifiable Open-Source Deliverables (MIT)", 1, 1, 1);
  text(522, y + 1.5, 8.0, "F2", "Budget", 0.941, 0.725, 0.043);
  y -= 17;

  const rows = [
    ["M1 (Pilot)", "Months 1-2", "Multi-file Solidity AST engine, Foundry/Hardhat plugins, EIP-7702 RPC adapter, 60 vectors", "$15,000"],
    ["M2", "Month 3", "BNB Greenfield CLI/SDK bucket-ACL guard, PieceHash check, GitHub Action SARIF 2.1.0", "$8,000"],
    ["M3", "Month 4", "Audit 25 public BSC/opBNB/Greenfield repos, upstream PRs, external review, v1.2 MIT", "$7,000"],
    ["TOTAL", "4 Months", "Eng $24,000 (400h @ $60/h) | Security Review $3,500 | Testnet CI/Docs $2,500 ($0 travel)", "$30,000"]
  ];
  for (let i = 0; i < rows.length; i++) {
    const isTotal = i === rows.length - 1;
    rect(36, y - 4, 540, 16, isTotal ? 0.955 : (i % 2 === 0 ? 0.985 : 0.965), isTotal ? 0.935 : (i % 2 === 0 ? 0.987 : 0.970), isTotal ? 0.870 : (i % 2 === 0 ? 0.990 : 0.978));
    const f = isTotal ? "F2" : "F1";
    text(42, y + 1, 7.8, f, rows[i][0], 0.07, 0.09, 0.12);
    text(105, y + 1, 7.8, f, rows[i][1], 0.18, 0.21, 0.26);
    text(170, y + 1, 7.5, f, rows[i][2], 0.12, 0.15, 0.19);
    text(522, y + 1, 8.0, "F2", rows[i][3], 0.07, 0.09, 0.12);
    y -= 16;
  }

  y -= 10;
  section("4. Verification Links, Honest Scope Disclosure & Contact");
  bullet("Source Code (MIT)", "https://github.com/duongynhi000006-tech/bnbguard-mcp  (zero runtime deps; offline reproducible tests)");
  bullet("Live Edge Demo & MCP", "https://bnbguard-mcp.pages.dev  |  GET /health  |  POST /mcp  |  /.well-known/mcp/server-card.json");
  bullet("Provenance Disclosure", "All 18 vectors shipped in v1.0.0 are deterministic offline cryptographic unit fixtures (not live mainnet txs).");
  bullet("Applicant & Contact", "Nguyen Quang Huy (Solo Independent Developer, Hanoi, Vietnam)  |  duongynhi000005@gmail.com  |  $0 token");

  // Footer bar
  hline(36, 46, 576, 0.8, 0.82, 0.85, 0.89);
  text(36, 33, 7.4, "F1", "BNBGuard-MCP v1.0.0 | BNB Chain Grants Program Proposal | 100% Open Source (MIT) | Page 1 of 1", 0.42, 0.47, 0.54);

  const streamBody = ops.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    `6 0 obj\n<< /Length ${Buffer.byteLength(streamBody, "ascii")} >>\nstream\n${streamBody}endstream\nendobj\n`
  ];

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, "ascii"));
    pdf += obj;
  }
  const xrefOffset = Buffer.byteLength(pdf, "ascii");
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i <= objects.length; i++) {
    pdf += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  const buf = Buffer.from(pdf, "ascii");
  return { bytes: buf, finalY: y };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { bytes, finalY } = buildProposalPdfBytes();
  fs.mkdirSync(path.dirname(PDF_OUT), { recursive: true });
  fs.writeFileSync(PDF_OUT, bytes);
  let nonAscii = 0;
  for (const b of bytes) if (b > 0x7f) nonAscii++;
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  console.log(JSON.stringify({ ok: true, out: PDF_OUT, bytes: bytes.length, finalY: Number(finalY.toFixed(1)), nonAsciiBytes: nonAscii, sha256 }));
}
