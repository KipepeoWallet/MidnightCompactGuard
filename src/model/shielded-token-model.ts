// ============================================================
// CompactGuard CG-002 — Shielded Coin Model
// ============================================================
// This model simulates the Compact standard library's shielded
// coin lifecycle for local testing with Vitest. It enforces
// the same type constraints the Compact compiler enforces:
//
//   - Fresh coins (ShieldedCoinInfo) → sendImmediateShielded
//   - Committed coins (QualifiedShieldedCoinInfo) → sendShielded
//
// This lets us write fast, deterministic tests without needing
// a running Midnight node or proof server.
// ============================================================

import { createHash, randomBytes } from "crypto";

// ---- Core Types (mirror Compact standard library) ----

export interface ShieldedCoinInfo {
  nonce: string;      // Bytes<32> hex
  color: string;      // Bytes<32> hex — derived from domainSep + contract
  value: bigint;      // Uint<128>
}

export interface QualifiedShieldedCoinInfo extends ShieldedCoinInfo {
  mtIndex: bigint;    // Uint<64> — Merkle tree position
}

export interface ShieldedSendResult {
  sent: ShieldedCoinInfo;
  change: ShieldedCoinInfo | null;  // Maybe<ShieldedCoinInfo>
}

export type Recipient =
  | { type: "user"; publicKey: string }
  | { type: "contract"; address: string }
  | { type: "burn" };

// ---- Errors ----

export class FreshCoinError extends Error {
  constructor(operation: string) {
    super(
      `CG-002: Cannot use ${operation}() with a fresh ShieldedCoinInfo. ` +
      `Fresh coins have no Merkle tree index (mtIndex). ` +
      `Use sendImmediateShielded() for coins created in the same transaction, ` +
      `or wait for the coin to be committed to the ledger.`
    );
    this.name = "FreshCoinError";
  }
}

export class ChangeNotTrackedError extends Error {
  constructor() {
    super(
      `CG-003: ShieldedSendResult.change was not tracked. ` +
      `When send amount < coin value, the change output MUST be persisted ` +
      `in the wallet state, or the remaining funds are permanently lost.`
    );
    this.name = "ChangeNotTrackedError";
  }
}

export class NonceReuseError extends Error {
  constructor(nonce: string) {
    super(
      `CG-004: Nonce "${nonce.slice(0, 16)}..." has already been used. ` +
      `Each mintShieldedToken call requires a unique nonce. ` +
      `Reusing a nonce creates duplicate coin identifiers — ` +
      `only one can be spent. Use evolveNonce() for sequential derivation.`
    );
    this.name = "NonceReuseError";
  }
}

// ---- Helpers ----

function sha256(data: string): string {
  return createHash("sha256").update(data, "utf-8").digest("hex");
}

function randomNonce(): string {
  return randomBytes(32).toString("hex");
}

// ---- Shielded Token Model ----

export class ShieldedTokenModel {
  private domainSep: string;
  private contractAddress: string;
  private mintedCoins: Map<string, ShieldedCoinInfo> = new Map();
  private committedCoins: Map<string, QualifiedShieldedCoinInfo> = new Map();
  private usedNonces: Set<string> = new Set();
  private burnedValue: bigint = 0n;
  private mintCount: number = 0;
  private nextMtIndex: bigint = 0n;
  private trackedChanges: Set<string> = new Set();

  constructor(domainSep: string = "CG002_TEST_aaaaaaaaaaaaaaaa") {
    this.domainSep = domainSep;
    this.contractAddress = sha256(domainSep).slice(0, 64);
  }

  // ---- Standard Library Simulation ----

  /**
   * Simulates Compact's evolveNonce() — derives a deterministic
   * nonce from a seed. Each call with the same seed returns the
   * same nonce, so the caller must manage seed evolution.
   */
  evolveNonce(seed: string): string {
    return sha256(seed + this.contractAddress);
  }

  /**
   * Simulates Compact's tokenType() — derives the color
   * (token type identifier) from domainSep + contract address.
   */
  tokenType(): string {
    return sha256(this.domainSep + this.contractAddress);
  }

  /**
   * Simulates Compact's mintShieldedToken().
   * Returns a fresh ShieldedCoinInfo (no mtIndex).
   * Enforces unique nonces (CG-004 detector).
   */
  mintShieldedToken(
    value: bigint,
    nonce: string,
  ): ShieldedCoinInfo {
    // CG-004: check nonce uniqueness
    if (this.usedNonces.has(nonce)) {
      throw new NonceReuseError(nonce);
    }
    this.usedNonces.add(nonce);

    const coin: ShieldedCoinInfo = {
      nonce,
      color: this.tokenType(),
      value,
    };

    this.mintedCoins.set(nonce, coin);
    this.mintCount++;
    return coin;
  }

  /**
   * Simulates committing a fresh coin to the ledger.
   * After a transaction is finalized, fresh coins become
   * committed coins with a Merkle tree index.
   */
  commitCoin(coin: ShieldedCoinInfo): QualifiedShieldedCoinInfo {
    const qualified: QualifiedShieldedCoinInfo = {
      ...coin,
      mtIndex: this.nextMtIndex++,
    };
    this.committedCoins.set(coin.nonce, qualified);
    this.mintedCoins.delete(coin.nonce);
    return qualified;
  }

  /**
   * Simulates Compact's sendShielded().
   * REQUIRES a QualifiedShieldedCoinInfo (has mtIndex).
   *
   * CG-002 DETECTOR: This function checks that the input
   * is actually qualified (has mtIndex). If a fresh coin is
   * passed, it throws FreshCoinError.
   */
  sendShielded(
    input: QualifiedShieldedCoinInfo | ShieldedCoinInfo,
    _recipient: Recipient,
    amount: bigint,
  ): ShieldedSendResult {
    // CG-002: Type guard — reject fresh coins
    if (!this.isQualified(input)) {
      throw new FreshCoinError("sendShielded");
    }

    if (amount > input.value) {
      throw new Error("Insufficient coin value for send");
    }

    const sentCoin: ShieldedCoinInfo = {
      nonce: this.evolveNonce(input.nonce + "sent"),
      color: input.color,
      value: amount,
    };

    let change: ShieldedCoinInfo | null = null;
    if (amount < input.value) {
      change = {
        nonce: this.evolveNonce(input.nonce + "change"),
        color: input.color,
        value: input.value - amount,
      };
    }

    // Remove the spent coin from committed
    this.committedCoins.delete(input.nonce);

    if (_recipient.type === "burn") {
      this.burnedValue += amount;
    }

    return { sent: sentCoin, change };
  }

  /**
   * Simulates Compact's sendImmediateShielded().
   * Accepts a fresh ShieldedCoinInfo (no mtIndex needed).
   * This is the CORRECT API for coins created in the same tx.
   */
  sendImmediateShielded(
    input: ShieldedCoinInfo,
    _recipient: Recipient,
    amount: bigint,
  ): ShieldedSendResult {
    if (amount > input.value) {
      throw new Error("Insufficient coin value for immediate send");
    }

    const sentCoin: ShieldedCoinInfo = {
      nonce: this.evolveNonce(input.nonce + "sent"),
      color: input.color,
      value: amount,
    };

    let change: ShieldedCoinInfo | null = null;
    if (amount < input.value) {
      change = {
        nonce: this.evolveNonce(input.nonce + "change"),
        color: input.color,
        value: input.value - amount,
      };
    }

    this.mintedCoins.delete(input.nonce);

    if (_recipient.type === "burn") {
      this.burnedValue += amount;
    }

    return { sent: sentCoin, change };
  }

  /**
   * Simulates Compact's shieldedBurnAddress().
   */
  shieldedBurnAddress(): Recipient {
    return { type: "burn" };
  }

  // ---- Type Guard ----

  /**
   * CG-002 core check: does this coin have a Merkle tree index?
   * This is what the Compact compiler checks at compile time
   * via the type system (ShieldedCoinInfo vs QualifiedShieldedCoinInfo).
   */
  isQualified(
    coin: ShieldedCoinInfo | QualifiedShieldedCoinInfo,
  ): coin is QualifiedShieldedCoinInfo {
    return "mtIndex" in coin && typeof (coin as any).mtIndex === "bigint";
  }

  // ---- Accessors ----

  getMintCount(): number {
    return this.mintCount;
  }

  getBurnedValue(): bigint {
    return this.burnedValue;
  }

  getFreshCoins(): ShieldedCoinInfo[] {
    return Array.from(this.mintedCoins.values());
  }

  getCommittedCoins(): QualifiedShieldedCoinInfo[] {
    return Array.from(this.committedCoins.values());
  }

  /**
   * CG-003 helper: track that a change output has been persisted.
   * The test suite uses this to verify change tracking behavior.
   */
  trackChange(change: ShieldedCoinInfo): void {
    this.trackedChanges.add(change.nonce);
  }

  isChangeTracked(nonce: string): boolean {
    return this.trackedChanges.has(nonce);
  }
}
