import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { buildProposalPdfBytes } from "../scripts/build_proposal_pdf.mjs";
import { checkWorkersPurity, validateHeadersSyntax } from "../scripts/verify_bnbguard_integrity.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const CLI = path.join(STAGE_ROOT, "bin", "bnbguard-mcp.mjs");

function runCli(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

test("CLI subcommands (--version, --self-test, eip7702, eip712, greenfield, audit-contract, vectors) and fail-closed guards work", () => {
  const v = runCli(["--version"]);
  assert.equal(v.status, 0);
  assert.equal(JSON.parse(v.stdout).version, "1.0.0");

  const st = runCli(["--self-test"]);
  assert.equal(st.status, 0);
  const stJson = JSON.parse(st.stdout);
  assert.equal(stJson.ok, true);
  assert.equal(stJson.solidityStatic.vulnerable, 16);
  assert.equal(stJson.solidityStatic.commentTrap, 0);

  for (const sub of [["eip7702"], ["eip712"], ["greenfield"], ["audit-contract", "--sarif"], ["vectors"]]) {
    const r = runCli(sub);
    assert.equal(r.status, 0, `Subcommand ${sub.join(" ")} failed`);
    assert.doesNotThrow(() => JSON.parse(r.stdout));
  }

  // Negative fail-closed probes
  assert.equal(runCli([]).status, 3);
  assert.equal(runCli(["--unknown-flag"]).status, 2);
  assert.equal(runCli(["--token=secret123"]).status, 2);
});

test("Cloudflare Pages _headers syntax validator rejects C-style block comments and accepts stage _headers", () => {
  const bad = validateHeadersSyntax("/* block comment */\n/*\n  X-Frame-Options: DENY\n");
  assert.equal(bad.ok, false);
  const stageHeaders = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  const good = validateHeadersSyntax(stageHeaders);
  assert.equal(good.ok, true);
});

test("Workers purity validator confirms 0 node: imports and 0 Buffer references in lib/ and functions/", () => {
  const res = checkWorkersPurity(STAGE_ROOT);
  assert.equal(res.ok, true, JSON.stringify(res.failures));
});

test("Exported specs/bnbguard_test_vectors_v1.json matches 18-vector schema with honest fixture provenance", () => {
  const doc = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "specs", "bnbguard_test_vectors_v1.json"), "utf8"));
  assert.equal(doc.count, 18);
  assert.equal(doc.vectors.length, 18);
  assert.equal(doc.provenance.synthetic_calibration_fixture, true);
  assert.equal(doc.provenance.not_live_bsc_mainnet_tx, true);
});

test("BNB Chain Grants Monday.com portal payload satisfies all 19 fields, exact dropdowns & <2000-char caps", () => {
  const p = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "docs", "bnbchain_grants_portal_payload.json"), "utf8"));
  assert.equal(p.ask_usd, 30000);
  assert.equal(p.phase1_option_usd, 15000);
  const sum = Object.values(p.budget_breakdown_usd).reduce((a, b) => a + b, 0);
  assert.equal(sum, 30000);
  assert.ok(p.fields.company_team_name.length > 0 && p.fields.company_team_name.length <= 255);
  assert.ok(p.live_dropdown_options_verified.segment_of_your_project.includes(p.fields.segment_of_your_project));
  assert.ok(p.live_dropdown_options_verified.which_dept_referred_your_project.includes(p.fields.which_dept_referred_your_project));
  assert.equal(p.fields.have_you_launched_a_token, "N");
  assert.equal(p.fields.privacy_consent_checked, true);

  for (const key of [
    "brief_company_description", "grant_project_summary", "grant_project_milestones",
    "ecosystem_benefit", "grant_project_innovation", "grant_project_competitive_landscape",
    "background_of_your_team", "team_members_linkedins", "fundraising_history"
  ]) {
    const val = String(p.fields[key] || "");
    assert.ok(val.length > 20 && val.length <= 2000, `Field ${key} length out of bounds: ${val.length}`);
  }
});

test("1-Page Proposal PDF is Pure-ASCII, single page, and bit-exact reproducible", () => {
  const disk = fs.readFileSync(path.join(STAGE_ROOT, "public", "BNBGuard_BNBChain_30k_1Page_Proposal.pdf"));
  let nonAscii = 0;
  for (const b of disk) if (b > 0x7f) nonAscii++;
  assert.equal(nonAscii, 0);
  assert.equal(disk.subarray(0, 5).toString("ascii"), "%PDF-");
  assert.equal((disk.toString("ascii").match(/\/Type \/Page\b/g) || []).length, 1);
  assert.equal(/\/JavaScript/i.test(disk.toString("ascii")), false);

  const regen = buildProposalPdfBytes().bytes;
  assert.equal(
    crypto.createHash("sha256").update(regen).digest("hex"),
    crypto.createHash("sha256").update(disk).digest("hex")
  );
});

test("public/index.html contains zero script tags and zero inline DOM event handlers", () => {
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  assert.equal(/<script\b/i.test(html), false);
  assert.equal(/\bon[a-z]+\s*=/i.test(html), false);
});
