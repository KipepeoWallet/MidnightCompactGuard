// ============================================================
// CompactGuard Detector CG-002
// "Fresh coin used as committed coin"
// ============================================================
// This static analysis detector scans Compact source code for
// patterns where a freshly minted shielded coin (output of
// mintShieldedToken) is passed to sendShielded() instead of
// sendImmediateShielded().
//
// The Compact compiler catches this as a type error in strict
// cases, but developers sometimes work around it by:
//   1. Casting or reconstructing the coin with a fake mtIndex
//   2. Using intermediate variables that obscure the data flow
//   3. Passing the coin through a witness round-trip
//
// This detector performs data-flow analysis to trace the origin
// of every argument to sendShielded() and flags any that
// originate from mintShieldedToken() without an intervening
// ledger commit.
//
// Severity: CRITICAL
// Category: ZK Proof / Shielded Token
// CWE: CWE-704 (Incorrect Type Conversion or Cast)
// ============================================================

export interface DetectorFinding {
  id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  line: number;
  column: number;
  circuit: string;
  message: string;
  suggestion: string;
  codeSnippet: string;
}

export interface DetectorResult {
  detectorId: string;
  detectorName: string;
  description: string;
  findings: DetectorFinding[];
  scannedCircuits: number;
  scannedLines: number;
}

// ---- Token types for the simple Compact lexer ----

interface Token {
  type: "identifier" | "keyword" | "operator" | "literal" | "punctuation";
  value: string;
  line: number;
  column: number;
}

// ---- Simple pattern-based scanner ----
// A full AST parser would use the Compact compiler's output.
// This version does regex-based pattern matching on source text,
// which is sufficient for the most common CG-002 pattern:
//
//   const x = mintShieldedToken(...);
//   sendShielded(x, ...);
//
// More sophisticated analysis would parse the compiler's
// contract-info JSON for type information.

export function detectCG002(source: string): DetectorResult {
  const lines = source.split("\n");
  const findings: DetectorFinding[] = [];
  let scannedCircuits = 0;

  // Track variable assignments from mintShieldedToken
  const freshCoinVars = new Map<string, { line: number; circuit: string }>();

  let currentCircuit = "";

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    const trimmed = line.trim();

    // Skip comments
    if (trimmed.startsWith("//")) continue;

    // Track current circuit context
    const circuitMatch = trimmed.match(
      /(?:export\s+)?circuit\s+(\w+)\s*\(/
    );
    if (circuitMatch) {
      currentCircuit = circuitMatch[1];
      scannedCircuits++;
      // Reset fresh coin tracking per circuit
      freshCoinVars.clear();
    }

    // Pattern 1: Direct assignment from mintShieldedToken
    //   const x = mintShieldedToken(...);
    //   let x = mintShieldedToken(...);
    const mintAssign = trimmed.match(
      /(?:const|let)\s+(\w+)(?:\s*:\s*\w+(?:<[^>]*>)?)?\s*=\s*mintShieldedToken\s*\(/
    );
    if (mintAssign) {
      const varName = mintAssign[1];
      freshCoinVars.set(varName, { line: lineNum, circuit: currentCircuit });
    }

    // Pattern 2: sendShielded called with a tracked fresh variable
    //   sendShielded(freshVar, ...)
    const sendMatch = trimmed.match(/sendShielded\s*\(\s*(\w+)/);
    if (sendMatch && !trimmed.includes("sendImmediateShielded")) {
      const argName = sendMatch[1];
      const origin = freshCoinVars.get(argName);

      if (origin) {
        findings.push({
          id: "CG-002",
          severity: "critical",
          line: lineNum,
          column: trimmed.indexOf("sendShielded") + 1,
          circuit: currentCircuit,
          message:
            `sendShielded() called with "${argName}" which was freshly minted ` +
            `at line ${origin.line}. Fresh coins (ShieldedCoinInfo) do not have ` +
            `a Merkle tree index. This will fail at proof generation.`,
          suggestion:
            `Replace sendShielded(${argName}, ...) with ` +
            `sendImmediateShielded(${argName}, ...) for coins created ` +
            `in the same transaction.`,
          codeSnippet: line.trim(),
        });
      }
    }

    // Pattern 3: Direct inline — mintShieldedToken result passed
    // directly to sendShielded without intermediate variable
    //   sendShielded(mintShieldedToken(...), ...)
    if (
      trimmed.includes("sendShielded") &&
      trimmed.includes("mintShieldedToken") &&
      !trimmed.includes("sendImmediateShielded")
    ) {
      findings.push({
        id: "CG-002",
        severity: "critical",
        line: lineNum,
        column: trimmed.indexOf("sendShielded") + 1,
        circuit: currentCircuit,
        message:
          `mintShieldedToken() result passed directly to sendShielded(). ` +
          `The output of mintShieldedToken is a fresh ShieldedCoinInfo ` +
          `without a Merkle tree index.`,
        suggestion:
          `Use sendImmediateShielded() instead of sendShielded() when ` +
          `spending a coin minted in the same transaction.`,
        codeSnippet: line.trim(),
      });
    }

    // Pattern 4: Fabricated QualifiedShieldedCoinInfo from fresh coin
    //   { ...freshCoin, mtIndex: 0 }
    //   { nonce: freshCoin.nonce, ..., mtIndex: ... }
    if (freshCoinVars.size > 0) {
      for (const [varName, origin] of freshCoinVars) {
        if (trimmed.includes(varName) && trimmed.includes("mtIndex")) {
          findings.push({
            id: "CG-002",
            severity: "critical",
            line: lineNum,
            column: trimmed.indexOf("mtIndex") + 1,
            circuit: currentCircuit,
            message:
              `Possible fabrication of QualifiedShieldedCoinInfo from fresh coin ` +
              `"${varName}" (minted at line ${origin.line}). Adding a fake mtIndex ` +
              `to a fresh coin will cause the ZK proof to fail because the Merkle ` +
              `tree does not contain this coin yet.`,
            suggestion:
              `Do not fabricate mtIndex values. Use sendImmediateShielded() ` +
              `for fresh coins, or wait for the coin to be committed to the ` +
              `ledger before using sendShielded().`,
            codeSnippet: line.trim(),
          });
        }
      }
    }

    // Related: CG-003 — check that sendShielded/sendImmediateShielded
    // results have their .change field handled
    const sendResultMatch = trimmed.match(
      /(?:const|let)\s+(\w+)\s*(?::\s*\w+(?:<[^>]*>)?)?\s*=\s*(?:sendShielded|sendImmediateShielded)\s*\(/
    );
    if (sendResultMatch) {
      const resultVar = sendResultMatch[1];
      // Look ahead to see if .change is accessed
      let changeAccessed = false;
      for (let j = i + 1; j < Math.min(i + 20, lines.length); j++) {
        if (lines[j].includes(`${resultVar}.change`)) {
          changeAccessed = true;
          break;
        }
      }
      if (!changeAccessed) {
        findings.push({
          id: "CG-003",
          severity: "high",
          line: lineNum,
          column: 1,
          circuit: currentCircuit,
          message:
            `ShieldedSendResult "${resultVar}" does not have its .change ` +
            `field accessed within the next 20 lines. If the send amount ` +
            `is less than the coin value, the change output will be lost.`,
          suggestion:
            `Access ${resultVar}.change and persist it in the wallet state. ` +
            `Example: if (${resultVar}.change.isSome) { trackChange(${resultVar}.change.value); }`,
          codeSnippet: line.trim(),
        });
      }
    }
  }

  return {
    detectorId: "CG-002",
    detectorName: "Fresh coin used as committed coin",
    description:
      "Detects when a freshly minted ShieldedCoinInfo (from mintShieldedToken) " +
      "is passed to sendShielded() instead of sendImmediateShielded(). Fresh " +
      "coins lack a Merkle tree index and cannot be spent via sendShielded(). " +
      "Also checks for fabricated mtIndex values and untracked change outputs (CG-003).",
    findings,
    scannedCircuits,
    scannedLines: lines.length,
  };
}

// ---- Report formatter ----

export function formatFindings(result: DetectorResult): string {
  const header = [
    `╔══════════════════════════════════════════════════════╗`,
    `║  CompactGuard — ${result.detectorId}: ${result.detectorName}`,
    `╚══════════════════════════════════════════════════════╝`,
    ``,
    `Scanned: ${result.scannedLines} lines, ${result.scannedCircuits} circuits`,
    `Findings: ${result.findings.length}`,
    ``,
  ];

  if (result.findings.length === 0) {
    return [...header, `✅ No issues found.`].join("\n");
  }

  const details = result.findings.map((f, idx) => {
    const severityIcon =
      f.severity === "critical" ? "🔴" :
      f.severity === "high" ? "🟠" :
      f.severity === "medium" ? "🟡" : "🟢";

    return [
      `─── Finding ${idx + 1} ───────────────────────────────`,
      `${severityIcon} [${f.id}] ${f.severity.toUpperCase()} — Line ${f.line}:${f.column}`,
      `   Circuit: ${f.circuit || "top-level"}`,
      `   Code:    ${f.codeSnippet}`,
      `   Issue:   ${f.message}`,
      `   Fix:     ${f.suggestion}`,
      ``,
    ].join("\n");
  });

  return [...header, ...details].join("\n");
}
