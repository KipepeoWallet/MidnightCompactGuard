// ============================================================
// CompactGuard CG-005 + CG-012 — Test Suite
// ============================================================

import { describe, it, expect } from "vitest";
import { detectCG005, detectCG012 } from "../src/detectors/cg005-cg012-detectors";

// ============================================================
// CG-005: ownPublicKey() used for authorization
// ============================================================

describe("CG-005: ownPublicKey auth bypass", () => {
  it("detects ownPublicKey in assert statement", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export circuit adminAction(): [] {
  assert ownPublicKey() == adminKey, "Not admin";
  balance = 0;
}`;
    const result = detectCG005(source);
    const finding = result.findings.find((f) => f.id === "CG-005");
    expect(finding).toBeDefined();
    expect(finding!.severity).toBe("critical");
    expect(finding!.message).toContain("witness function");
  });

  it("detects ownPublicKey compared to owner field", () => {
    const source = `
export circuit restricted(): [] {
  const caller = ownPublicKey();
  if (caller == owner) { doAction(); }
}`;
    const result = detectCG005(source);
    expect(result.findings.length).toBeGreaterThanOrEqual(1);
    expect(result.findings[0].message).toContain("ownPublicKey");
  });

  it("detects ownPublicKey compared to authority", () => {
    const source = `
export circuit check(): [] {
  const pk = ownPublicKey();
  assert pk == authority, "Unauthorized";
}`;
    const result = detectCG005(source);
    const findings = result.findings.filter((f) => f.id === "CG-005");
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  it("no findings when using hash-based auth", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

witness secretKey(): Bytes<32>;

circuit publicKey(_sk: Bytes<32>): Bytes<32> {
  return persistentHash<Vector<2, Bytes<32>>>([
    pad(32, "midnight:auth:pk"), _sk
  ]);
}

export circuit adminAction(): [] {
  const _sk = secretKey();
  const pk = publicKey(_sk);
  assert disclose(pk) == authority, "Authorization failed";
  balance = 0;
}`;
    const result = detectCG005(source);
    const findings = result.findings.filter((f) => f.id === "CG-005");
    expect(findings).toHaveLength(0);
  });

  it("no findings when ownPublicKey used after auth (non-auth context)", () => {
    const source = `
export circuit getSender(): ZswapCoinPublicKey {
  // Using ownPublicKey for non-auth purpose (e.g., as recipient)
  const sender = ownPublicKey();
  return sender;
}`;
    const result = detectCG005(source);
    // No assert or auth comparison — should not flag
    const findings = result.findings.filter((f) => f.id === "CG-005");
    expect(findings).toHaveLength(0);
  });
});

// ============================================================
// CG-012: Missing nullifier for double-spend
// ============================================================

describe("CG-012: missing nullifier", () => {
  it("detects spend circuit without nullifier check", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export ledger balance: Uint<128>;

export circuit spend(secretKey: Bytes<32>, amount: Uint<64>): [] {
  const pk = publicKey(secretKey);
  assert isEligible(pk), "Not eligible";
  balance = balance - amount;
}`;
    const result = detectCG012(source);
    const findings = result.findings.filter((f) => f.id === "CG-012");
    expect(findings.length).toBeGreaterThanOrEqual(1);
    expect(findings[0].severity).toBe("critical");
    expect(findings[0].message).toContain("nullifier");
  });

  it("detects claim circuit without nullifier", () => {
    const source = `
export circuit claimReward(key: Bytes<32>): [] {
  const eligible = checkEligibility(key);
  assert eligible, "Not eligible";
  rewardBalance = rewardBalance + 100;
}`;
    const result = detectCG012(source);
    const findings = result.findings.filter((f) => f.id === "CG-012");
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  it("detects withdraw circuit without nullifier", () => {
    const source = `
export circuit withdraw(amount: Uint<64>): [] {
  assert amount > 0, "Invalid amount";
  balance = balance - amount;
}`;
    const result = detectCG012(source);
    const findings = result.findings.filter((f) => f.id === "CG-012");
    expect(findings.length).toBeGreaterThanOrEqual(1);
  });

  it("no findings when nullifier Set is used correctly", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export ledger usedNullifiers: Set<Bytes<32>>;
export ledger balance: Uint<128>;

export circuit spend(secretKey: Bytes<32>, amount: Uint<64>): [] {
  const nul = persistentHash<Vector<2, Bytes<32>>>([
    pad(32, "nullifier-domain"), secretKey
  ]);
  assert !usedNullifiers.member(disclose(nul)), "Already spent";
  usedNullifiers.insert(disclose(nul));
  balance = balance - amount;
}`;
    const result = detectCG012(source);
    const circuitFindings = result.findings.filter(
      (f) => f.id === "CG-012" && f.circuit === "spend"
    );
    expect(circuitFindings).toHaveLength(0);
  });

  it("no findings for non-spend circuits without nullifiers", () => {
    const source = `
export circuit getBalance(): Uint<128> {
  return balance;
}

export circuit setConfig(value: Uint<64>): [] {
  config = disclose(value);
}`;
    const result = detectCG012(source);
    const findings = result.findings.filter((f) => f.id === "CG-012");
    expect(findings).toHaveLength(0);
  });

  it("flags contract-level when spend exists but no Set in ledger", () => {
    const source = `
export ledger balance: Uint<128>;

export circuit spend(key: Bytes<32>): [] {
  balance = balance - 100;
}`;
    const result = detectCG012(source);
    const globalFinding = result.findings.find(
      (f) => f.id === "CG-012" && f.circuit === ""
    );
    expect(globalFinding).toBeDefined();
    expect(globalFinding!.message).toContain("no Set-based nullifier");
  });
});
