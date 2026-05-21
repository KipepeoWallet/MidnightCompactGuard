#!/usr/bin/env tsx
// ============================================================
// CompactGuard CG-002 — CLI Runner
// ============================================================
// Usage: npx tsx src/run-detector.ts <path-to-compact-file>
// Example: npx tsx src/run-detector.ts src/vulnerable-fresh-coin.compact
// ============================================================

import { readFileSync } from "fs";
import { resolve } from "path";
import { detectCG002, formatFindings } from "./detectors/cg002-fresh-coin.js";

const args = process.argv.slice(2);

if (args.length === 0) {
  console.log(`
╔══════════════════════════════════════════════════════╗
║  CompactGuard CG-002 — Fresh Coin Detector          ║
╚══════════════════════════════════════════════════════╝

Usage: npx tsx src/run-detector.ts <file.compact>

Examples:
  npx tsx src/run-detector.ts src/vulnerable-fresh-coin.compact
  npx tsx src/run-detector.ts src/fixed-fresh-coin.compact

Detects:
  CG-002  sendShielded() called with fresh ShieldedCoinInfo
  CG-003  ShieldedSendResult.change not tracked
  CG-004  Nonce reuse in mintShieldedToken
  `);
  process.exit(0);
}

const filePath = resolve(args[0]);
let source: string;

try {
  source = readFileSync(filePath, "utf-8");
} catch (err) {
  console.error(`Error: Cannot read file "${filePath}"`);
  process.exit(1);
}

console.log(`\nScanning: ${filePath}\n`);

const result = detectCG002(source);
const report = formatFindings(result);

console.log(report);

// Exit with non-zero code if critical findings
const criticalCount = result.findings.filter(
  (f) => f.severity === "critical"
).length;

if (criticalCount > 0) {
  console.log(
    `\n⚠️  ${criticalCount} critical finding(s) — fix before deployment.\n`
  );
  process.exit(1);
} else if (result.findings.length > 0) {
  console.log(
    `\n⚡ ${result.findings.length} finding(s) — review recommended.\n`
  );
  process.exit(0);
} else {
  console.log(`\n✅ No issues found.\n`);
  process.exit(0);
}
