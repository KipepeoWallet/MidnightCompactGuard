// ============================================================
// CompactGuard CG-002 — Test Suite
// ============================================================
// Tests the shielded coin lifecycle model and the CG-002
// static detector. Covers:
//
//   1. Fresh vs committed coin type enforcement
//   2. sendShielded rejects fresh coins (CG-002)
//   3. sendImmediateShielded accepts fresh coins
//   4. Change output tracking (CG-003)
//   5. Nonce uniqueness enforcement (CG-004)
//   6. Mint → commit → send lifecycle
//   7. Mint → immediate send (atomic flow)
//   8. Burn via shieldedBurnAddress
//   9. Static detector on vulnerable source code
//  10. Static detector on fixed source code
//
// Run: npx vitest run
// ============================================================

import { describe, it, expect, beforeEach } from "vitest";
import {
  ShieldedTokenModel,
  FreshCoinError,
  NonceReuseError,
  type ShieldedCoinInfo,
  type QualifiedShieldedCoinInfo,
} from "../src/model/shielded-token-model";
import { detectCG002, formatFindings } from "../src/detectors/cg002-fresh-coin";
import { readFileSync } from "fs";
import { resolve } from "path";

// ---- Helper ----

function readCompactFile(name: string): string {
  return readFileSync(resolve(__dirname, `../src/${name}`), "utf-8");
}

// ============================================================
// Part 1: Shielded Coin Model Tests
// ============================================================

describe("ShieldedTokenModel — core lifecycle", () => {
  let model: ShieldedTokenModel;

  beforeEach(() => {
    model = new ShieldedTokenModel();
  });

  // ---- Minting ----

  it("mints a fresh ShieldedCoinInfo without mtIndex", () => {
    const nonce = model.evolveNonce("seed-001");
    const coin = model.mintShieldedToken(1000n, nonce);

    expect(coin.nonce).toBe(nonce);
    expect(coin.value).toBe(1000n);
    expect(coin.color).toBe(model.tokenType());

    // Fresh coin must NOT have mtIndex
    expect("mtIndex" in coin).toBe(false);
    expect(model.isQualified(coin)).toBe(false);
  });

  it("tracks mint count correctly", () => {
    const n1 = model.evolveNonce("seed-001");
    const n2 = model.evolveNonce("seed-002");

    model.mintShieldedToken(100n, n1);
    model.mintShieldedToken(200n, n2);

    expect(model.getMintCount()).toBe(2);
  });

  // ---- Committing ----

  it("commits a fresh coin — adds mtIndex", () => {
    const nonce = model.evolveNonce("seed-001");
    const fresh = model.mintShieldedToken(500n, nonce);
    const committed = model.commitCoin(fresh);

    expect(committed.mtIndex).toBeDefined();
    expect(typeof committed.mtIndex).toBe("bigint");
    expect(committed.mtIndex).toBe(0n); // first committed coin
    expect(model.isQualified(committed)).toBe(true);

    // Original fields preserved
    expect(committed.nonce).toBe(fresh.nonce);
    expect(committed.value).toBe(fresh.value);
    expect(committed.color).toBe(fresh.color);
  });

  it("assigns sequential Merkle indices", () => {
    const n1 = model.evolveNonce("seed-001");
    const n2 = model.evolveNonce("seed-002");
    const n3 = model.evolveNonce("seed-003");

    const c1 = model.commitCoin(model.mintShieldedToken(100n, n1));
    const c2 = model.commitCoin(model.mintShieldedToken(200n, n2));
    const c3 = model.commitCoin(model.mintShieldedToken(300n, n3));

    expect(c1.mtIndex).toBe(0n);
    expect(c2.mtIndex).toBe(1n);
    expect(c3.mtIndex).toBe(2n);
  });
});

// ============================================================
// Part 2: CG-002 — Fresh coin rejection
// ============================================================

describe("CG-002: sendShielded rejects fresh coins", () => {
  let model: ShieldedTokenModel;

  beforeEach(() => {
    model = new ShieldedTokenModel();
  });

  it("throws FreshCoinError when sendShielded receives a fresh coin", () => {
    const nonce = model.evolveNonce("seed-cg002");
    const freshCoin = model.mintShieldedToken(1000n, nonce);
    const recipient = { type: "user" as const, publicKey: "abc123" };

    // This is the core CG-002 test: sendShielded MUST reject
    // a ShieldedCoinInfo that has no mtIndex
    expect(() => {
      model.sendShielded(freshCoin, recipient, 500n);
    }).toThrow(FreshCoinError);

    expect(() => {
      model.sendShielded(freshCoin, recipient, 500n);
    }).toThrow(/CG-002/);

    expect(() => {
      model.sendShielded(freshCoin, recipient, 500n);
    }).toThrow(/Merkle tree index/);
  });

  it("sendShielded accepts committed coins (QualifiedShieldedCoinInfo)", () => {
    const nonce = model.evolveNonce("seed-ok");
    const fresh = model.mintShieldedToken(1000n, nonce);
    const committed = model.commitCoin(fresh);
    const recipient = { type: "user" as const, publicKey: "def456" };

    // This should succeed — committed coin has mtIndex
    const result = model.sendShielded(committed, recipient, 500n);

    expect(result.sent.value).toBe(500n);
    expect(result.change).not.toBeNull();
    expect(result.change!.value).toBe(500n);
  });

  it("sendImmediateShielded accepts fresh coins", () => {
    const nonce = model.evolveNonce("seed-immediate");
    const freshCoin = model.mintShieldedToken(800n, nonce);
    const recipient = { type: "user" as const, publicKey: "ghi789" };

    // This is the CORRECT API for fresh coins
    const result = model.sendImmediateShielded(freshCoin, recipient, 300n);

    expect(result.sent.value).toBe(300n);
    expect(result.change).not.toBeNull();
    expect(result.change!.value).toBe(500n);
  });

  it("sendImmediateShielded with exact amount returns no change", () => {
    const nonce = model.evolveNonce("seed-exact");
    const freshCoin = model.mintShieldedToken(1000n, nonce);
    const recipient = { type: "user" as const, publicKey: "jkl012" };

    const result = model.sendImmediateShielded(freshCoin, recipient, 1000n);

    expect(result.sent.value).toBe(1000n);
    expect(result.change).toBeNull();
  });
});

// ============================================================
// Part 3: CG-003 — Change output tracking
// ============================================================

describe("CG-003: change output must be tracked", () => {
  let model: ShieldedTokenModel;

  beforeEach(() => {
    model = new ShieldedTokenModel();
  });

  it("partial send produces a change output", () => {
    const nonce = model.evolveNonce("seed-change");
    const fresh = model.mintShieldedToken(1000n, nonce);
    const committed = model.commitCoin(fresh);
    const recipient = { type: "user" as const, publicKey: "change-test" };

    const result = model.sendShielded(committed, recipient, 300n);

    // Change MUST exist
    expect(result.change).not.toBeNull();
    expect(result.change!.value).toBe(700n);

    // Sent coin has correct value
    expect(result.sent.value).toBe(300n);
  });

  it("change output can be tracked and verified", () => {
    const nonce = model.evolveNonce("seed-track");
    const fresh = model.mintShieldedToken(500n, nonce);
    const committed = model.commitCoin(fresh);
    const recipient = { type: "user" as const, publicKey: "track-test" };

    const result = model.sendShielded(committed, recipient, 200n);

    // Simulate DApp tracking the change
    expect(result.change).not.toBeNull();
    model.trackChange(result.change!);

    // Verify tracking
    expect(model.isChangeTracked(result.change!.nonce)).toBe(true);
  });

  it("full send produces no change output", () => {
    const nonce = model.evolveNonce("seed-full");
    const fresh = model.mintShieldedToken(500n, nonce);
    const committed = model.commitCoin(fresh);
    const recipient = { type: "user" as const, publicKey: "full-test" };

    const result = model.sendShielded(committed, recipient, 500n);

    // No change when sending exact amount
    expect(result.change).toBeNull();
  });

  it("rejects sends exceeding coin value", () => {
    const nonce = model.evolveNonce("seed-over");
    const fresh = model.mintShieldedToken(100n, nonce);
    const committed = model.commitCoin(fresh);
    const recipient = { type: "user" as const, publicKey: "over-test" };

    expect(() => {
      model.sendShielded(committed, recipient, 200n);
    }).toThrow("Insufficient coin value");
  });
});

// ============================================================
// Part 4: CG-004 — Nonce uniqueness
// ============================================================

describe("CG-004: nonce reuse prevention", () => {
  let model: ShieldedTokenModel;

  beforeEach(() => {
    model = new ShieldedTokenModel();
  });

  it("throws NonceReuseError when same nonce is used twice", () => {
    const nonce = model.evolveNonce("seed-reuse");

    // First mint succeeds
    model.mintShieldedToken(100n, nonce);

    // Second mint with same nonce must fail
    expect(() => {
      model.mintShieldedToken(200n, nonce);
    }).toThrow(NonceReuseError);

    expect(() => {
      model.mintShieldedToken(200n, nonce);
    }).toThrow(/CG-004/);
  });

  it("different seeds produce different nonces", () => {
    const n1 = model.evolveNonce("seed-a");
    const n2 = model.evolveNonce("seed-b");

    expect(n1).not.toBe(n2);

    // Both mints should succeed
    const c1 = model.mintShieldedToken(100n, n1);
    const c2 = model.mintShieldedToken(200n, n2);

    expect(c1.nonce).not.toBe(c2.nonce);
  });

  it("evolveNonce is deterministic", () => {
    const n1 = model.evolveNonce("deterministic-seed");
    const n2 = model.evolveNonce("deterministic-seed");

    expect(n1).toBe(n2);
  });
});

// ============================================================
// Part 5: Full lifecycle — mint → commit → send → burn
// ============================================================

describe("Full shielded token lifecycle", () => {
  let model: ShieldedTokenModel;

  beforeEach(() => {
    model = new ShieldedTokenModel();
  });

  it("mint → commit → send: complete flow", () => {
    // Step 1: Mint
    const nonce = model.evolveNonce("lifecycle-001");
    const fresh = model.mintShieldedToken(1000n, nonce);
    expect(model.getFreshCoins()).toHaveLength(1);

    // Step 2: Commit (simulates transaction finalization)
    const committed = model.commitCoin(fresh);
    expect(model.getFreshCoins()).toHaveLength(0);
    expect(model.getCommittedCoins()).toHaveLength(1);

    // Step 3: Send partial amount
    const recipient = { type: "user" as const, publicKey: "lifecycle-recipient" };
    const result = model.sendShielded(committed, recipient, 400n);

    expect(result.sent.value).toBe(400n);
    expect(result.change).not.toBeNull();
    expect(result.change!.value).toBe(600n);

    // Spent coin removed from committed
    expect(model.getCommittedCoins()).toHaveLength(0);
  });

  it("mint → immediate send: atomic flow", () => {
    const nonce = model.evolveNonce("atomic-001");
    const fresh = model.mintShieldedToken(500n, nonce);
    const recipient = { type: "user" as const, publicKey: "atomic-recipient" };

    // Direct send without commit — must use sendImmediateShielded
    const result = model.sendImmediateShielded(fresh, recipient, 500n);

    expect(result.sent.value).toBe(500n);
    expect(result.change).toBeNull();
    expect(model.getFreshCoins()).toHaveLength(0);
  });

  it("mint → immediate burn: atomic burn flow", () => {
    const nonce = model.evolveNonce("burn-immediate-001");
    const fresh = model.mintShieldedToken(250n, nonce);

    // Burn by sending to burn address
    const result = model.sendImmediateShielded(
      fresh,
      model.shieldedBurnAddress(),
      250n
    );

    expect(result.sent.value).toBe(250n);
    expect(model.getBurnedValue()).toBe(250n);
  });

  it("mint → commit → burn: committed burn flow", () => {
    const nonce = model.evolveNonce("burn-committed-001");
    const fresh = model.mintShieldedToken(750n, nonce);
    const committed = model.commitCoin(fresh);

    const result = model.sendShielded(
      committed,
      model.shieldedBurnAddress(),
      750n
    );

    expect(result.sent.value).toBe(750n);
    expect(model.getBurnedValue()).toBe(750n);
    expect(model.getCommittedCoins()).toHaveLength(0);
  });
});

// ============================================================
// Part 6: Static Detector Tests
// ============================================================

describe("CG-002 Static Detector", () => {
  it("detects sendShielded called with fresh coin variable", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export circuit broken(amount: Uint<64>, recipient: ZswapCoinPublicKey): [] {
  const seed = localNonceSeed();
  const nonce = evolveNonce(seed);
  const freshCoin = mintShieldedToken(domainSep, disclose(amount), nonce, right<ZswapCoinPublicKey, ContractAddress>(kernel.self()));
  sendShielded(freshCoin, left<ZswapCoinPublicKey, ContractAddress>(recipient), pad<128>(amount));
}`;

    const result = detectCG002(source);

    expect(result.findings.length).toBeGreaterThanOrEqual(1);

    const cg002Finding = result.findings.find((f) => f.id === "CG-002");
    expect(cg002Finding).toBeDefined();
    expect(cg002Finding!.severity).toBe("critical");
    expect(cg002Finding!.message).toContain("freshCoin");
    expect(cg002Finding!.message).toContain("freshly minted");
    expect(cg002Finding!.suggestion).toContain("sendImmediateShielded");
  });

  it("detects inline mintShieldedToken inside sendShielded", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export circuit inlineBroken(): [] {
  sendShielded(mintShieldedToken(domainSep, 100, nonce, self), recipient, 100);
}`;

    const result = detectCG002(source);

    const cg002Finding = result.findings.find((f) => f.id === "CG-002");
    expect(cg002Finding).toBeDefined();
    expect(cg002Finding!.severity).toBe("critical");
  });

  it("detects fabricated mtIndex on fresh coin", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export circuit fabricated(): [] {
  const freshCoin = mintShieldedToken(domainSep, 100, nonce, self);
  const fakeQualified = { ...freshCoin, mtIndex: 0 };
  sendShielded(fakeQualified, recipient, 100);
}`;

    const result = detectCG002(source);

    const fabrication = result.findings.find(
      (f) => f.id === "CG-002" && f.message.includes("fabrication")
    );
    expect(fabrication).toBeDefined();
  });

  it("reports no CG-002 findings on correct code", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export circuit correct(amount: Uint<64>, recipient: ZswapCoinPublicKey): [] {
  const seed = localNonceSeed();
  const nonce = evolveNonce(seed);
  const freshCoin = mintShieldedToken(domainSep, disclose(amount), nonce, right<ZswapCoinPublicKey, ContractAddress>(kernel.self()));
  const result = sendImmediateShielded(freshCoin, left<ZswapCoinPublicKey, ContractAddress>(recipient), pad<128>(amount));
}`;

    const result = detectCG002(source);

    const cg002Findings = result.findings.filter((f) => f.id === "CG-002");
    expect(cg002Findings).toHaveLength(0);
  });

  it("detects CG-003: untracked change output", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export circuit noChangeTracking(): [] {
  const sendOutput = sendImmediateShielded(coin, recipient, 50);
  // change is never accessed — funds may be lost!
  mintCount.increment(1);
}`;

    const result = detectCG002(source);

    const cg003Finding = result.findings.find((f) => f.id === "CG-003");
    expect(cg003Finding).toBeDefined();
    expect(cg003Finding!.severity).toBe("high");
    expect(cg003Finding!.message).toContain("sendOutput");
  });

  it("no CG-003 when change is accessed", () => {
    const source = `
pragma language_version >= 0.23;
import CompactStandardLibrary;

export circuit withChangeTracking(): [] {
  const result = sendImmediateShielded(coin, recipient, 50);
  const leftover = result.change;
}`;

    const result = detectCG002(source);

    const cg003Findings = result.findings.filter((f) => f.id === "CG-003");
    expect(cg003Findings).toHaveLength(0);
  });

  it("formats findings report correctly", () => {
    const source = `
export circuit broken(): [] {
  const freshCoin = mintShieldedToken(domainSep, 100, nonce, self);
  sendShielded(freshCoin, recipient, 100);
}`;

    const result = detectCG002(source);
    const report = formatFindings(result);

    expect(report).toContain("CompactGuard");
    expect(report).toContain("CG-002");
    expect(report).toContain("CRITICAL");
    expect(report).toContain("Finding 1");
  });

  it("scans the vulnerable example file", () => {
    const source = readCompactFile("vulnerable-fresh-coin.compact");
    const result = detectCG002(source);

    // The vulnerable file has the bug pattern in comments,
    // but the actual sendShielded call is commented out.
    // The detector should still identify the mintShieldedToken
    // assignment for tracking purposes.
    expect(result.scannedCircuits).toBeGreaterThanOrEqual(1);
    expect(result.scannedLines).toBeGreaterThan(10);
  });

  it("scans the fixed example file — no CG-002 critical findings", () => {
    const source = readCompactFile("fixed-fresh-coin.compact");
    const result = detectCG002(source);

    // The fixed file uses sendImmediateShielded correctly
    const cg002Findings = result.findings.filter(
      (f) => f.id === "CG-002" && f.severity === "critical"
    );
    expect(cg002Findings).toHaveLength(0);
    expect(result.scannedCircuits).toBeGreaterThanOrEqual(4);
  });
});
