// Stage 1 Integrity, Workers Purity, _headers, Pure-ASCII & Portal Payload Verifier
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

function walk(dir, base = dir) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walk(full, base));
    else if (ent.isFile()) out.push(path.relative(base, full).replace(/\\/g, "/"));
  }
  return out.sort();
}

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

export function validateHeadersSyntax(content) {
  const errors = [];
  const lines = String(content).split("\n");
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed.includes("*/") || /^\/\*/.test(trimmed) && trimmed !== "/*") {
      errors.push(`LINE_${i + 1}_BLOCK_COMMENT_FORBIDDEN`);
    }
    if (trimmed.startsWith("#")) continue;
    if (!raw.startsWith(" ") && !raw.startsWith("\t")) {
      if (!trimmed.startsWith("/")) errors.push(`LINE_${i + 1}_INVALID_ROUTE:${trimmed}`);
    } else if (!trimmed.includes(":")) {
      errors.push(`LINE_${i + 1}_INVALID_HEADER:${trimmed}`);
    }
  }
  return { ok: errors.length === 0, errors };
}

export function checkWorkersPurity(root = STAGE_ROOT) {
  const failures = [];
  for (const sub of ["lib", "functions"]) {
    const dir = path.join(root, sub);
    if (!fs.existsSync(dir)) continue;
    for (const rel of walk(dir, root)) {
      const text = fs.readFileSync(path.join(root, rel), "utf8");
      if (/\bnode:/.test(text)) failures.push(`NODE_BUILTIN_REF:${rel}`);
      if (/\bBuffer\b/.test(text)) failures.push(`BUFFER_GLOBAL_REF:${rel}`);
    }
  }
  return { ok: failures.length === 0, failures };
}

export function verifyStage(root = STAGE_ROOT) {
  const failures = [];
  const allFiles = walk(root);
  const sumsPath = path.join(root, "SHA256SUMS.txt");
  if (!fs.existsSync(sumsPath)) {
    return { ok: false, failures: ["MISSING_SHA256SUMS"] };
  }

  let totalBytes = 0;
  let nonAsciiFiles = 0;
  let crlfFiles = 0;
  for (const rel of allFiles) {
    const full = path.join(root, rel);
    const buf = fs.readFileSync(full);
    totalBytes += buf.length;
    if (buf.includes(Buffer.from("\r\n"))) crlfFiles++;
    for (const b of buf) {
      if (b > 0x7f) {
        nonAsciiFiles++;
        failures.push(`NON_ASCII_FILE:${rel}`);
        break;
      }
    }
  }
  if (crlfFiles > 0) failures.push(`CRLF_FILES:${crlfFiles}`);

  const sumsLines = fs.readFileSync(sumsPath, "utf8").trim().split("\n").filter(Boolean);
  const tracked = allFiles.filter((f) => f !== "SHA256SUMS.txt");
  if (sumsLines.length !== tracked.length) {
    failures.push(`SUMS_COUNT_MISMATCH:${sumsLines.length}!=${tracked.length}`);
  }
  for (const line of sumsLines) {
    const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (!m) {
      failures.push(`MALFORMED_SUM_LINE:${line}`);
      continue;
    }
    const [, expected, rel] = m;
    const full = path.join(root, rel);
    if (!fs.existsSync(full)) {
      failures.push(`MISSING_TRACKED_FILE:${rel}`);
      continue;
    }
    const actual = sha256File(full);
    if (actual !== expected) failures.push(`SHA256_MISMATCH:${rel}`);
  }

  const wp = checkWorkersPurity(root);
  if (!wp.ok) failures.push(...wp.failures);

  const hdr = validateHeadersSyntax(fs.readFileSync(path.join(root, "public", "_headers"), "utf8"));
  if (!hdr.ok) failures.push(...hdr.errors);

  const indexHtml = fs.readFileSync(path.join(root, "public", "index.html"), "utf8");
  if (/<script\b/i.test(indexHtml) || /\bon[a-z]+\s*=/i.test(indexHtml)) {
    failures.push("INDEX_HTML_SCRIPT_OR_HANDLER_FORBIDDEN");
  }

  const pdfPath = path.join(root, "public", "BNBGuard_BNBChain_30k_1Page_Proposal.pdf");
  const pdfBuf = fs.readFileSync(pdfPath);
  let pdfNonAscii = 0;
  for (const b of pdfBuf) if (b > 0x7f) pdfNonAscii++;
  if (pdfNonAscii !== 0) failures.push(`PDF_NON_ASCII:${pdfNonAscii}`);
  if (!pdfBuf.subarray(0, 5).equals(Buffer.from("%PDF-"))) failures.push("PDF_INVALID_MAGIC");

  const payload = JSON.parse(fs.readFileSync(path.join(root, "docs", "bnbchain_grants_portal_payload.json"), "utf8"));
  const bSum = Object.values(payload.budget_breakdown_usd).reduce((a, b) => a + Number(b), 0);
  if (bSum !== payload.ask_usd || payload.ask_usd !== 30000) failures.push(`BUDGET_MISMATCH:${bSum}`);
  if (payload.fields.company_team_name.length > 255) failures.push("COMPANY_NAME_GT_255");
  if (!payload.live_dropdown_options_verified.segment_of_your_project.includes(payload.fields.segment_of_your_project)) {
    failures.push("INVALID_SEGMENT_DROPDOWN");
  }
  if (!payload.live_dropdown_options_verified.which_dept_referred_your_project.includes(payload.fields.which_dept_referred_your_project)) {
    failures.push("INVALID_DEPT_DROPDOWN");
  }
  const textAreas = [
    "brief_company_description", "grant_project_summary", "grant_project_milestones",
    "ecosystem_benefit", "grant_project_innovation", "grant_project_competitive_landscape",
    "background_of_your_team", "team_members_linkedins", "fundraising_history"
  ];
  for (const k of textAreas) {
    if (String(payload.fields[k] || "").length > 2000) failures.push(`TEXTAREA_GT_2000:${k}`);
  }

  return {
    ok: failures.length === 0,
    stage: path.basename(root),
    fileCount: allFiles.length,
    verifiedNonSumFiles: tracked.length,
    totalBytes,
    sha256SumsSha: sha256File(sumsPath),
    pdfBytes: pdfBuf.length,
    pdfNonAsciiBytes: pdfNonAscii,
    budgetSumUsd: bSum,
    nonAsciiFiles,
    crlfFiles,
    workersPure: wp.ok,
    headersValid: hdr.ok,
    failures
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const res = verifyStage();
  console.log(JSON.stringify(res, null, 2));
  if (!res.ok) process.exitCode = 1;
}
