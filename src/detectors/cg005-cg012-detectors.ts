// ============================================================
// CompactGuard Detectors CG-005 and CG-012
// ============================================================
// CG-005: ownPublicKey() used for authorization
//   Severity: CRITICAL
//   The official Midnight docs warn explicitly:
//   "Never use ownPublicKey() for verification of the caller"
//   It is a witness function — any user can fake the return.
//
// CG-012: Missing nullifier for double-spend prevention
//   Severity: CRITICAL
//   Spend/consume circuits without a Set membership check
//   allow replaying the same proof to drain funds.
// ============================================================

import type { DetectorFinding, DetectorResult } from "./cg002-fresh-coin.js";

// ---- CG-005: ownPublicKey auth bypass ----

export function detectCG005(source: string): DetectorResult {
  const lines = source.split("\n");
  const findings: DetectorFinding[] = [];
  let scannedCircuits = 0;
  let currentCircuit = "";
  const ownPkVars = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    const trimmed = line.trim();

    if (trimmed.startsWith("//")) continue;

    const circuitMatch = trimmed.match(/(?:export\s+)?circuit\s+(\w+)\s*\(/);
    if (circuitMatch) {
      currentCircuit = circuitMatch[1];
      scannedCircuits++;
    }

    // Pattern 1: ownPublicKey() in an assert (direct auth check)
    if (trimmed.includes("ownPublicKey") && trimmed.includes("assert")) {
      findings.push({
        id: "CG-005",
        severity: "critical",
        line: lineNum,
        column: trimmed.indexOf("ownPublicKey") + 1,
        circuit: currentCircuit,
        message:
          `ownPublicKey() used in an assert statement for authorization. ` +
          `ownPublicKey() is a witness function — it runs off-chain and ` +
          `is NOT cryptographically verified. A malicious user can return ` +
          `any public key from their witness implementation.`,
        suggestion:
          `Use hash-based authentication with a secret key instead: ` +
          `const _sk = secretKey(); const pk = persistentHash([domain, _sk]); ` +
          `assert(disclose(pk) == authority, "Unauthorized"); ` +
          `Or use OpenZeppelin's Ownable/ZOwnablePK module.`,
        codeSnippet: trimmed,
      });
    }

    // Pattern 2: ownPublicKey() compared with == for auth (same line)
    if (
      trimmed.includes("ownPublicKey") &&
      (trimmed.includes("==") || trimmed.includes("!=")) &&
      (trimmed.includes("owner") ||
        trimmed.includes("admin") ||
        trimmed.includes("authority") ||
        trimmed.includes("auth"))
    ) {
      // Avoid duplicate if already caught by Pattern 1
      const alreadyCaught = findings.some(
        (f) => f.line === lineNum && f.id === "CG-005"
      );
      if (!alreadyCaught) {
        findings.push({
          id: "CG-005",
          severity: "critical",
          line: lineNum,
          column: trimmed.indexOf("ownPublicKey") + 1,
          circuit: currentCircuit,
          message:
            `ownPublicKey() compared against an authority/owner field. ` +
            `This pattern is insecure because ownPublicKey() is a witness ` +
            `function that can be spoofed by a malicious frontend.`,
          suggestion:
            `Replace with hash-based auth: require the caller to provide ` +
            `a secret key via a witness, hash it with a domain separator, ` +
            `and compare the hash to the stored authority.`,
          codeSnippet: trimmed,
        });
      }
    }

    // Pattern 3: ownPublicKey() assigned to variable, then used later for auth
    const ownPkAssign = trimmed.match(
      /(?:const|let)\s+(\w+)\s*=\s*ownPublicKey\s*\(\s*\)/
    );
    if (ownPkAssign) {
      ownPkVars.add(ownPkAssign[1]);
    }

    // Check if a tracked ownPublicKey variable is used in a comparison
    if (ownPkVars.size > 0) {
      for (const varName of ownPkVars) {
        if (
          trimmed.includes(varName) &&
          (trimmed.includes("==") || trimmed.includes("assert")) &&
          !trimmed.includes("ownPublicKey")
        ) {
          const alreadyCaught = findings.some(
            (f) => f.line === lineNum && f.id === "CG-005"
          );
          if (!alreadyCaught) {
            findings.push({
              id: "CG-005",
              severity: "critical",
              line: lineNum,
              column: trimmed.indexOf(varName) + 1,
              circuit: currentCircuit,
              message:
                `Variable "${varName}" (assigned from ownPublicKey()) used ` +
                `in a comparison or assert. ownPublicKey() is a witness ` +
                `function that can be spoofed by a malicious frontend.`,
              suggestion:
                `Replace with hash-based auth: require the caller to provide ` +
                `a secret key via a witness, hash it with a domain separator, ` +
                `and compare the hash to the stored authority.`,
              codeSnippet: trimmed,
            });
          }
        }
      }
    }
  }

  return {
    detectorId: "CG-005",
    detectorName: "ownPublicKey() used for authorization",
    description:
      "Detects when ownPublicKey() is used in authorization checks. " +
      "ownPublicKey() is a witness function that is not cryptographically " +
      "verified — any user can spoof it in their frontend implementation.",
    findings,
    scannedCircuits,
    scannedLines: lines.length,
  };
}

// ---- CG-012: Missing nullifier ----

export function detectCG012(source: string): DetectorResult {
  const lines = source.split("\n");
  const findings: DetectorFinding[] = [];
  let scannedCircuits = 0;
  let currentCircuit = "";

  // Track circuits that look like spend/claim/consume operations
  const spendCircuits: { name: string; line: number }[] = [];
  let hasNullifierSet = false;
  let hasNullifierCheck = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    const trimmed = line.trim();

    if (trimmed.startsWith("//")) continue;

    // Check for nullifier Set declaration in ledger
    if (
      trimmed.includes("ledger") &&
      trimmed.includes("Set<") &&
      (trimmed.toLowerCase().includes("nullif") ||
        trimmed.toLowerCase().includes("spent") ||
        trimmed.toLowerCase().includes("used"))
    ) {
      hasNullifierSet = true;
    }

    // Track any Set<Bytes<32>> as potential nullifier storage
    if (trimmed.includes("ledger") && trimmed.includes("Set<Bytes<32>>")) {
      hasNullifierSet = true;
    }

    const circuitMatch = trimmed.match(
      /(?:export\s+)?circuit\s+(\w+)\s*\(/
    );
    if (circuitMatch) {
      // Check previous circuit for nullifier issues
      if (currentCircuit && spendCircuits.length > 0) {
        checkNullifier(currentCircuit, spendCircuits, hasNullifierCheck, findings);
      }

      currentCircuit = circuitMatch[1];
      scannedCircuits++;
      hasNullifierCheck = false;
      spendCircuits.length = 0;
    }

    // Detect spend/claim/consume/redeem/withdraw patterns
    const spendNames = ["spend", "claim", "consume", "redeem", "withdraw", "use"];
    for (const name of spendNames) {
      if (currentCircuit.toLowerCase().includes(name)) {
        if (!spendCircuits.some((s) => s.name === currentCircuit)) {
          spendCircuits.push({ name: currentCircuit, line: lineNum });
        }
      }
    }

    // Check for nullifier/membership checks
    if (
      trimmed.includes(".member(") ||
      trimmed.includes(".insert(") ||
      trimmed.toLowerCase().includes("nullif")
    ) {
      hasNullifierCheck = true;
    }
  }

  // Check last circuit
  if (currentCircuit && spendCircuits.length > 0) {
    checkNullifier(currentCircuit, spendCircuits, hasNullifierCheck, findings);
  }

  // Global check: spend-like circuits exist but no nullifier Set in ledger
  if (!hasNullifierSet && spendCircuits.length > 0) {
    findings.push({
      id: "CG-012",
      severity: "critical",
      line: 1,
      column: 1,
      circuit: "",
      message:
        `Contract has spend/claim/consume circuits but no Set-based ` +
        `nullifier tracking in the ledger. Without nullifiers, the same ` +
        `resource can be consumed multiple times by replaying the proof.`,
      suggestion:
        `Add a ledger field: export ledger usedNullifiers: Set<Bytes<32>>; ` +
        `In each spend circuit, derive a nullifier with persistentHash ` +
        `using domain separation, check !usedNullifiers.member(nul), ` +
        `then insert it.`,
      codeSnippet: "(contract-level)",
    });
  }

  return {
    detectorId: "CG-012",
    detectorName: "Missing nullifier for double-spend prevention",
    description:
      "Detects spend/claim/consume circuits that lack nullifier-based " +
      "double-spend prevention. Without nullifiers, a user can replay " +
      "the same proof to consume a resource multiple times.",
    findings,
    scannedCircuits,
    scannedLines: lines.length,
  };
}

function checkNullifier(
  circuit: string,
  spendCircuits: { name: string; line: number }[],
  hasNullifierCheck: boolean,
  findings: DetectorFinding[]
): void {
  if (!hasNullifierCheck) {
    for (const sc of spendCircuits) {
      findings.push({
        id: "CG-012",
        severity: "critical",
        line: sc.line,
        column: 1,
        circuit: sc.name,
        message:
          `Circuit "${sc.name}" appears to consume a resource but has no ` +
          `nullifier check (no .member() or .insert() call). This allows ` +
          `double-spend via proof replay.`,
        suggestion:
          `Add nullifier derivation and check: ` +
          `const nul = persistentHash([pad(32, "domain"), key]); ` +
          `assert(!usedNullifiers.member(disclose(nul)), "Already spent"); ` +
          `usedNullifiers.insert(disclose(nul));`,
        codeSnippet: `circuit ${sc.name}(...)`,
      });
    }
  }
}
