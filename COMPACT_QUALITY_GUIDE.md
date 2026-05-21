# CompactGuard Quality Guide

> Security and quality standards for Midnight Compact smart contracts.
> Applying Midnight community standards, not inventing them.

**Version:** 1.0.0 · **Language:** Compact ≥ 0.23 · **Network:** Midnight mainnet (genesis March 17, 2026)
**Maintained by:** CompactGuard — compactguard.io · A KipepeoWallet project (AikenGuard sister product)

---

## Table of contents

- [How to use this guide](#how-to-use-this-guide)
- [Security rules (CG-001 to CG-012)](#security-rules)
  - [CG-001 — Witness privacy leak via disclose()](#cg-001--witness-privacy-leak-via-disclose)
  - [CG-002 — Fresh coin used as committed coin](#cg-002--fresh-coin-used-as-committed-coin)
  - [CG-003 — Change output not tracked](#cg-003--change-output-not-tracked)
  - [CG-004 — Nonce reuse in shielded minting](#cg-004--nonce-reuse-in-shielded-minting)
  - [CG-005 — ownPublicKey() used for authorization](#cg-005--ownpublickey-used-for-authorization)
  - [CG-006 — Missing assert before state mutation](#cg-006--missing-assert-before-state-mutation)
  - [CG-007 — Unsealed ledger field should be sealed](#cg-007--unsealed-ledger-field-should-be-sealed)
  - [CG-008 — Error message leaks private data](#cg-008--error-message-leaks-private-data)
  - [CG-009 — Randomness reuse across commitments](#cg-009--randomness-reuse-across-commitments)
  - [CG-010 — Missing domain separation in hashing](#cg-010--missing-domain-separation-in-hashing)
  - [CG-011 — transientHash used for persistent state](#cg-011--transienthash-used-for-persistent-state)
  - [CG-012 — Missing nullifier for double-spend prevention](#cg-012--missing-nullifier-for-double-spend-prevention)
- [Quality rules (CG-013 to CG-016)](#quality-rules)
  - [CG-013 — Documented circuits with ///](#cg-013--documented-circuits-with-)
  - [CG-014 — Descriptive variable names](#cg-014--descriptive-variable-names)
  - [CG-015 — Decomposed circuits](#cg-015--decomposed-circuits)
  - [CG-016 — Complete enum pattern matching](#cg-016--complete-enum-pattern-matching)
- [CompactGuard quality score](#compactguard-quality-score)
- [Checklist before deployment](#checklist-before-deployment)
- [Sources and references](#sources-and-references)

---

## How to use this guide

This guide defines **16 rules** for writing secure and maintainable Compact smart contracts on the Midnight network. Every rule is based on official Midnight documentation, the Compact standard library API, OpenZeppelin Compact patterns, and real-world vulnerability patterns observed in zero-knowledge blockchain development.

**Who should read this:**

- Compact developers building DApps on Midnight
- Security auditors reviewing Compact contracts
- Teams preparing for a human audit (use CompactGuard as a pre-audit tool)

**Rule numbering:**

- **CG-001 to CG-012** — Security rules. Violations can cause loss of funds, privacy breaches, or broken zero-knowledge proofs.
- **CG-013 to CG-016** — Quality rules. Violations reduce code readability and increase audit cost but do not directly cause security issues.

**Severity levels:**

| Level | Meaning |
|-------|---------|
| 🔴 Critical | Loss of funds or complete privacy breach |
| 🟠 High | ZK proof failure or partial privacy leak |
| 🟡 Medium | Logic error or suboptimal privacy |
| 🟢 Low | Quality or maintainability concern |

---

## Security rules

---

### CG-001 — Witness privacy leak via disclose()

**Severity:** 🔴 Critical
**Category:** Privacy / ZK
**Detector:** Static analysis — tracks disclose() call sites and witness data flow

**Why:** The `disclose()` wrapper tells the Compact compiler that private witness data is intentionally being made public. The compiler's "witness protection program" tracks data flow from witness functions through all operations. Placing `disclose()` too early or on the wrong value exposes private data that should remain hidden.

The Compact compiler catches *missing* `disclose()` calls. What it does **not** catch is *unnecessary* or *overly broad* disclosure — cases where a developer wraps more data than needed in `disclose()`, accidentally exposing private values alongside the intended public output.

**Bad — disclose() placed too early, leaks intermediate private value:**
```compact
export circuit store(flag: Boolean): [] {
  const secret = disclose(getSecret());   // ❌ Disclosed too early
  const derived = computeValue(secret);   // derived is now "public"
  result = disclose(flag) ? derived : 0;  // compiler won't warn
}
```

**Good — disclose() placed at the point of use:**
```compact
export circuit store(flag: Boolean): [] {
  const secret = getSecret();              // private
  const derived = computeValue(secret);    // still private
  result = disclose(flag) ? disclose(derived) : 0;  // explicit, minimal
}
```

**What CompactGuard checks:**
- `disclose()` called directly on a witness return value (too early)
- `disclose()` wrapping a struct or vector instead of individual fields
- Witness data flowing to ledger assignment through more than one `disclose()` on the same path

**Reference:** [Explicit disclosure in Compact](https://docs.midnight.network/compact/reference/explicit-disclosure)

---

### CG-002 — Fresh coin used as committed coin

**Severity:** 🔴 Critical
**Category:** Shielded Tokens / ZK Proof
**Detector:** Data-flow analysis — traces mintShieldedToken output to sendShielded calls

**Why:** The Compact standard library distinguishes between two coin types:

| Type | Has Merkle index | API |
|------|-----------------|-----|
| `ShieldedCoinInfo` | No — fresh, same transaction | `sendImmediateShielded()` |
| `QualifiedShieldedCoinInfo` | Yes — committed to ledger | `sendShielded()` |

A freshly minted coin (`mintShieldedToken()` output) does **not** have a Merkle tree index (`mtIndex`). Passing it to `sendShielded()` will fail because the standard library needs the Merkle position to locate the coin in the ledger. The Compact compiler catches this as a type error, but developers sometimes attempt to bypass it by fabricating a fake `mtIndex`.

**Bad — sendShielded on a fresh coin:**
```compact
export circuit mintAndSend(amount: Uint<64>, recipient: ZswapCoinPublicKey): [] {
  const nonce = evolveNonce(localNonceSeed());
  const freshCoin = mintShieldedToken(domainSep, disclose(amount), nonce,
    right<ZswapCoinPublicKey, ContractAddress>(kernel.self()));

  // ❌ freshCoin has no mtIndex — this is a type error
  sendShielded(freshCoin, left<ZswapCoinPublicKey, ContractAddress>(recipient),
    pad<128>(amount));
}
```

**Good — sendImmediateShielded for fresh coins:**
```compact
export circuit mintAndSend(amount: Uint<64>, recipient: ZswapCoinPublicKey): [] {
  const nonce = evolveNonce(localNonceSeed());
  const freshCoin = mintShieldedToken(domainSep, disclose(amount), nonce,
    right<ZswapCoinPublicKey, ContractAddress>(kernel.self()));

  // ✅ sendImmediateShielded accepts ShieldedCoinInfo
  const result = sendImmediateShielded(freshCoin,
    left<ZswapCoinPublicKey, ContractAddress>(recipient),
    pad<128>(amount));
  // ✅ Always handle result.change (see CG-003)
}
```

**Decision table:**

| Operation | Input coin type | Correct API |
|-----------|----------------|-------------|
| Spend fresh (same tx) | `ShieldedCoinInfo` | `sendImmediateShielded()` |
| Spend committed (ledger) | `QualifiedShieldedCoinInfo` | `sendShielded()` |
| Burn fresh | `ShieldedCoinInfo` | `sendImmediateShielded()` + `shieldedBurnAddress()` |
| Burn committed | `QualifiedShieldedCoinInfo` | `sendShielded()` + `shieldedBurnAddress()` |

**Reference:** [Compact standard library — ShieldedCoinInfo](https://docs.midnight.network/compact/standard-library/exports)

---

### CG-003 — Change output not tracked

**Severity:** 🔴 Critical
**Category:** Shielded Tokens / Fund Loss
**Detector:** Look-ahead analysis — checks if ShieldedSendResult.change is accessed

**Why:** Both `sendShielded()` and `sendImmediateShielded()` return a `ShieldedSendResult` containing a `sent` coin and a `change` coin (`Maybe<ShieldedCoinInfo>`). When the send amount is less than the input coin value, the difference is returned as change. If the DApp does not persist this change output in wallet state, the remaining funds become **permanently inaccessible** — the Merkle position is lost and no future transaction can reference that value.

**Bad — change ignored:**
```compact
export circuit partialSend(input: QualifiedShieldedCoinInfo,
    recipient: ZswapCoinPublicKey): [] {
  sendShielded(input, left<ZswapCoinPublicKey, ContractAddress>(recipient), 50);
  // ❌ result not captured — if input.value > 50, change is lost forever
}
```

**Good — change explicitly handled:**
```compact
export circuit partialSend(input: QualifiedShieldedCoinInfo,
    recipient: ZswapCoinPublicKey): [] {
  const result = sendShielded(input,
    left<ZswapCoinPublicKey, ContractAddress>(recipient), 50);
  // ✅ DApp TypeScript must persist result.change in wallet state
  // ✅ The change coin can be committed and spent in a future transaction
}
```

**What CompactGuard checks:**
- `sendShielded` / `sendImmediateShielded` call result not assigned to a variable
- Result variable assigned but `.change` never accessed within the circuit or returned

---

### CG-004 — Nonce reuse in shielded minting

**Severity:** 🟠 High
**Category:** Shielded Tokens / Duplicate Coins
**Detector:** Static analysis — tracks nonce arguments to mintShieldedToken

**Why:** `mintShieldedToken()` requires a unique nonce (`Bytes<32>`) for each coin. If two coins are minted with the same nonce and same domain separator, they have identical coin identifiers. Only one can ever be spent — the other is permanently locked. The standard library provides `evolveNonce()` for deterministic sequential nonce derivation.

**Bad — static or reused nonce:**
```compact
export circuit mintTwo(): [] {
  const nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";  // ❌ static nonce
  mintShieldedToken(domainSep, 100, nonce, self);
  mintShieldedToken(domainSep, 200, nonce, self);   // ❌ same nonce
}
```

**Good — evolved nonces:**
```compact
export circuit mintTwo(): [] {
  const seed = localNonceSeed();
  const nonce1 = evolveNonce(seed);
  const nonce2 = evolveNonce(nonce1);   // ✅ each nonce is unique
  mintShieldedToken(domainSep, disclose(100), nonce1, self);
  mintShieldedToken(domainSep, disclose(200), nonce2, self);
}
```

---

### CG-005 — ownPublicKey() used for authorization

**Severity:** 🔴 Critical
**Category:** Access Control
**Detector:** Pattern match — ownPublicKey() used in assert or comparison for auth

**Why:** `ownPublicKey()` is a **witness function**. It runs off-chain and is not cryptographically verified. A malicious user can provide a custom witness implementation that returns any public key, bypassing the authorization check entirely. The official Midnight documentation warns explicitly: *"Never use ownPublicKey() for verification of the caller."*

**Bad — ownPublicKey for auth:**
```compact
export circuit adminAction(): [] {
  assert ownPublicKey() == adminKey, "Not admin";
  // ❌ Any user can fake ownPublicKey() in their witness implementation
}
```

**Good — hash-based authentication with secret key:**
```compact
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
  // ✅ Caller must know the secret key to produce the correct hash
}
```

**Good — OpenZeppelin ZOwnablePK with Air-Gapped Public Key:**
```compact
import "./compact-contracts/.../access/Ownable" prefix Ownable_;

constructor(initOwner: Either<ZswapCoinPublicKey, ContractAddress>) {
  Ownable_initialize(initOwner);
  // ✅ Use an AGPK never used on any chain for maximum privacy
}

export circuit adminAction(): [] {
  Ownable_assertIsOwner();
  // ✅ Uses commitment-based ownership verification
}
```

**Reference:** [Midnight smart contract security — ownPublicKey](https://docs.midnight.network/compact/smart-contract-security)

---

### CG-006 — Missing assert before state mutation

**Severity:** 🟠 High
**Category:** Input Validation
**Detector:** Static analysis — ledger write without preceding assert in same circuit

**Why:** In Compact, `assert` aborts the circuit execution and prevents the ZK proof from being generated. Modifying ledger state without first validating preconditions allows invalid state transitions. Unlike Solidity where a failing `require` reverts, in Compact the proof simply fails to generate — but the user still spent DUST attempting it.

**Bad — no validation:**
```compact
export circuit withdraw(amount: Uint<64>): [] {
  balance = balance - amount;
  // ❌ No check: what if amount > balance? What if state != Active?
}
```

**Good — validate everything:**
```compact
export circuit withdraw(amount: Uint<64>): [] {
  assert state == State.Active, "Contract not active";
  assert amount > 0, "Amount must be positive";
  assert amount <= balance, "Insufficient balance";

  const _sk = secretKey();
  assert isAuthorized(_sk), "Unauthorized";

  balance = balance - amount;
}
```

---

### CG-007 — Unsealed ledger field should be sealed

**Severity:** 🟡 Medium
**Category:** Immutability / Configuration
**Detector:** Heuristic — configuration-like fields without `sealed` keyword

**Why:** The `sealed` keyword makes a ledger field immutable after constructor initialization. Configuration values (admin keys, domain separators, token parameters) that should never change after deployment must be sealed. Without `sealed`, an exported circuit could accidentally or maliciously modify them.

**Bad — mutable config:**
```compact
export ledger domainSep: Bytes<32>;
export ledger maxSupply: Uint<128>;

constructor() {
  domainSep = "my-token-domain-sep-aaaaaa";
  maxSupply = 1000000;
}

export circuit setDomain(newDomain: Bytes<32>): [] {
  domainSep = disclose(newDomain);  // ❌ Anyone can change token identity
}
```

**Good — sealed config:**
```compact
sealed ledger domainSep: Bytes<32>;
sealed ledger maxSupply: Uint<128>;

constructor() {
  domainSep = "my-token-domain-sep-aaaaaa";
  maxSupply = 1000000;
  // ✅ After deployment, domainSep and maxSupply can never change
}
```

**Reference:** [Midnight smart contract security — sealed fields](https://docs.midnight.network/compact/smart-contract-security)

---

### CG-008 — Error message leaks private data

**Severity:** 🟡 Medium
**Category:** Privacy / Information Disclosure
**Detector:** Pattern match — assert messages containing witness-derived expressions

**Why:** Assert error messages are visible to the caller. Including private state values (balances, keys, internal counters) in error messages leaks information that should remain confidential. The official Midnight docs flag this explicitly.

**Bad — leaks balance:**
```compact
export circuit withdraw(amount: Uint<64>): [] {
  const bal = getBalance();
  assert bal >= amount, "Balance " ++ bal ++ " insufficient";
  // ❌ Error message reveals exact private balance
}
```

**Good — generic message:**
```compact
export circuit withdraw(amount: Uint<64>): [] {
  const bal = getBalance();
  assert bal >= amount, "Insufficient balance";
  // ✅ No private data in error message
}
```

---

### CG-009 — Randomness reuse across commitments

**Severity:** 🟠 High
**Category:** Cryptography / Privacy
**Detector:** Data-flow analysis — same rand variable in multiple persistentCommit calls

**Why:** Commitment schemes use a random salt to hide the committed value. If the same random value is used with different committed values, an observer can link the commitments, breaking privacy. The Midnight docs warn: *"Never reuse randomness across commitments."*

**Bad — same rand for two commitments:**
```compact
export circuit commitBoth(v1: Uint<64>, v2: Uint<64>, rand: Bytes<32>): [] {
  commitment1 = persistentCommit(v1, rand);  // ❌
  commitment2 = persistentCommit(v2, rand);  // ❌ same rand — linkable
}
```

**Good — unique randomness per commitment:**
```compact
witness uniqueRand1(): Bytes<32>;
witness uniqueRand2(): Bytes<32>;

export circuit commitBoth(v1: Uint<64>, v2: Uint<64>): [] {
  commitment1 = persistentCommit(v1, uniqueRand1());
  commitment2 = persistentCommit(v2, uniqueRand2());
  // ✅ Independent randomness — commitments are unlinkable
}
```

**Reference:** [Midnight smart contract security — commitment schemes](https://docs.midnight.network/compact/smart-contract-security)

---

### CG-010 — Missing domain separation in hashing

**Severity:** 🟠 High
**Category:** Cryptography / Hash Collision
**Detector:** Pattern match — persistentHash called without domain separator prefix

**Why:** Without domain separation, two different purposes (authentication key derivation vs. nullifier generation) that hash the same input value produce the same hash. This enables cross-purpose collision attacks where a valid auth hash is replayed as a nullifier, or vice versa.

**Bad — no domain separation:**
```compact
circuit authKey(sk: Bytes<32>): Bytes<32> {
  return persistentHash(sk);  // ❌ same as nullifier if input matches
}

circuit nullifier(sk: Bytes<32>): Bytes<32> {
  return persistentHash(sk);  // ❌ identical hash function
}
```

**Good — distinct domain prefixes:**
```compact
circuit authKey(_sk: Bytes<32>): Bytes<32> {
  return persistentHash<Vector<2, Bytes<32>>>([
    pad(32, "midnight:auth:pk"), _sk    // ✅ auth domain
  ]);
}

circuit nullifier(sk: Bytes<32>): Bytes<32> {
  return persistentHash<Vector<2, Bytes<32>>>([
    pad(32, "midnight:nullifier"), sk   // ✅ nullifier domain
  ]);
}
```

**Reference:** [Midnight smart contract security — domain separation](https://docs.midnight.network/compact/smart-contract-security)

---

### CG-011 — transientHash used for persistent state

**Severity:** 🟠 High
**Category:** Cryptography / Upgrade Safety
**Detector:** Pattern match — transientHash result assigned to ledger field

**Why:** `transientHash` is circuit-optimized but is **not guaranteed to persist between protocol upgrades**. If the hash function changes, all stored hashes become invalid — locked funds, broken authentication, unspendable nullifiers. Use `persistentHash` for any value stored in ledger state.

**Bad — transient hash stored in ledger:**
```compact
export ledger authority: Field;

export circuit setAuth(): [] {
  authority = disclose(transientHash(secretKey()));
  // ❌ After a protocol upgrade, this hash may not match future computations
}
```

**Good — persistent hash for state:**
```compact
export ledger authority: Bytes<32>;

export circuit setAuth(): [] {
  authority = disclose(persistentHash(secretKey()));
  // ✅ SHA-256, guaranteed consistent across upgrades
}
```

**When to use transient:** Only for temporary consistency checks within a single transaction that don't need to persist.

---

### CG-012 — Missing nullifier for double-spend prevention

**Severity:** 🔴 Critical
**Category:** Token / Double-Spend
**Detector:** Heuristic — spend/consume circuit without Set membership check

**Why:** In privacy-preserving systems, nullifiers prevent the same resource from being consumed twice. Without a nullifier check, a user can replay the same proof to spend the same coin multiple times. The Midnight standard library provides `Set` and `Map` types for tracking used nullifiers.

**Bad — no double-spend protection:**
```compact
export circuit claim(secretKey: Bytes<32>, amount: Uint<64>): [] {
  const pk = publicKey(secretKey);
  assert isEligible(pk), "Not eligible";
  balance = balance + amount;
  // ❌ Nothing prevents calling claim() again with the same key
}
```

**Good — nullifier-based protection:**
```compact
export ledger usedNullifiers: Set<Bytes<32>>;

export circuit claim(secretKey: Bytes<32>, amount: Uint<64>): [] {
  const nul = persistentHash<Vector<2, Bytes<32>>>([
    pad(32, "claim-nullifier"), secretKey
  ]);
  assert !usedNullifiers.member(disclose(nul)), "Already claimed";
  usedNullifiers.insert(disclose(nul));

  balance = balance + amount;
}
```

**Reference:** [Midnight smart contract security — nullifiers](https://docs.midnight.network/compact/smart-contract-security)

---

## Quality rules

---

### CG-013 — Documented circuits with ///

**Severity:** 🟢 Low
**Category:** Documentation
**Detector:** Pattern match — exported circuits without preceding doc comment

**Why:** Every exported circuit is a public entry point to the contract. Documentation comments (`///`) explain the purpose, parameters, preconditions, and side effects. Undocumented circuits increase audit time and cost.

**Bad:**
```compact
export circuit transfer(to: ZswapCoinPublicKey, value: Uint<128>): Boolean {
  // no documentation
}
```

**Good:**
```compact
/// Transfers shielded tokens to a recipient.
/// Requires the contract to be in Active state.
/// The caller must be the owner (verified via Ownable).
/// Returns true on success.
export circuit transfer(to: ZswapCoinPublicKey, value: Uint<128>): Boolean {
  Pausable_assertNotPaused();
  Ownable_assertIsOwner();
  return FungibleToken_transfer(to, value);
}
```

---

### CG-014 — Descriptive variable names

**Severity:** 🟢 Low
**Category:** Readability
**Detector:** Heuristic — single-character variable names in non-trivial circuits

**Why:** Readable code reduces audit time and therefore its cost. Short names like `a`, `x`, `v` hide intent and make data flow harder to trace — especially important in privacy-preserving contracts where understanding which values are private vs. public is critical.

**Bad:**
```compact
const a = localNonceSeed();
const b = evolveNonce(a);
const c = mintShieldedToken(d, disclose(e), b, f);
```

**Good:**
```compact
const nonceSeed = localNonceSeed();
const mintNonce = evolveNonce(nonceSeed);
const freshCoin = mintShieldedToken(domainSep, disclose(amount), mintNonce, contractSelf);
```

**Convention:** Prefix private variables with `_` (e.g., `_sk`, `_secret`) to visually distinguish them from public values. This is an established cryptography convention that the Midnight docs follow.

---

### CG-015 — Decomposed circuits

**Severity:** 🟢 Low
**Category:** Maintainability
**Detector:** Heuristic — exported circuit body exceeds 40 lines

**Why:** A circuit with 50+ lines of mixed auth, validation, token logic, and state updates is hard to audit. Decompose into focused helper circuits — each one does one thing and can be tested independently.

**Bad:**
```compact
export circuit complexOperation(amount: Uint<64>): [] {
  // 60 lines of mixed auth + validation + token + state logic
  // Impossible to audit properly
}
```

**Good:**
```compact
export circuit complexOperation(amount: Uint<64>): [] {
  checkAuthorization();
  validateInputs(amount);
  executeTransfer(amount);
  updateState();
}

circuit checkAuthorization(): [] { /* auth only */ }
circuit validateInputs(amount: Uint<64>): [] { /* validation only */ }
circuit executeTransfer(amount: Uint<64>): [] { /* token logic only */ }
circuit updateState(): [] { /* state update only */ }
```

---

### CG-016 — Complete enum pattern matching

**Severity:** 🟡 Medium
**Category:** Safety / Exhaustiveness
**Detector:** Static analysis — when/match without default case

**Why:** If an enum is extended with a new variant in a future upgrade, a pattern match without a default case may silently accept the new variant without proper handling. In Compact, the compiler enforces exhaustive matching for known variants, but a defensive default case makes intent explicit and protects against refactoring errors.

**Bad:**
```compact
export enum Action { Mint, Burn, Transfer }

export circuit execute(action: Action): [] {
  // What if a future version adds Action.Pause?
  if (action == Action.Mint) { /* ... */ }
  else if (action == Action.Burn) { /* ... */ }
  // ❌ Transfer silently falls through
}
```

**Good:**
```compact
export enum Action { Mint, Burn, Transfer }

export circuit execute(action: Action): [] {
  if (action == Action.Mint) { doMint(); }
  else if (action == Action.Burn) { doBurn(); }
  else if (action == Action.Transfer) { doTransfer(); }
  else { assert false, "Unknown action"; }
  // ✅ Explicitly rejects any unplanned variant
}
```

---

## CompactGuard quality score

| Rule | Score impact | Category | Severity |
|------|-------------|----------|----------|
| CG-001 | -15 points | Privacy | 🔴 Critical |
| CG-002 | -15 points | Shielded tokens | 🔴 Critical |
| CG-003 | -15 points | Fund loss | 🔴 Critical |
| CG-004 | -10 points | Shielded tokens | 🟠 High |
| CG-005 | -15 points | Access control | 🔴 Critical |
| CG-006 | -10 points | Validation | 🟠 High |
| CG-007 | -5 points | Immutability | 🟡 Medium |
| CG-008 | -5 points | Privacy | 🟡 Medium |
| CG-009 | -10 points | Cryptography | 🟠 High |
| CG-010 | -10 points | Cryptography | 🟠 High |
| CG-011 | -10 points | Upgrade safety | 🟠 High |
| CG-012 | -15 points | Double-spend | 🔴 Critical |
| CG-013 | -2 points | Documentation | 🟢 Low |
| CG-014 | -2 points | Readability | 🟢 Low |
| CG-015 | -3 points | Maintainability | 🟢 Low |
| CG-016 | -5 points | Safety | 🟡 Medium |

A contract with **100/100** has passed all 12 security rules AND all 4 quality rules.

**Scoring thresholds:**

| Score | Rating | Meaning |
|-------|--------|---------|
| 90–100 | 🟢 Excellent | Ready for mainnet deployment |
| 70–89 | 🟡 Acceptable | Review recommended before mainnet |
| 50–69 | 🟠 Needs work | Significant issues to address |
| 0–49 | 🔴 Critical | Do not deploy — critical vulnerabilities |

---

## Checklist before deployment

```
Privacy & disclosure (CG-001, CG-008):
☐ Every disclose() is placed at the point of use, not on raw witness returns
☐ No private state values in assert error messages
☐ Underscore convention for private variables (_sk, _secret)

Shielded token lifecycle (CG-002, CG-003, CG-004):
☐ Fresh coins → sendImmediateShielded(), not sendShielded()
☐ Committed coins → sendShielded() with QualifiedShieldedCoinInfo
☐ ShieldedSendResult.change always captured and persisted
☐ Every mintShieldedToken uses a unique nonce via evolveNonce()

Access control (CG-005, CG-006):
☐ ownPublicKey() NEVER used for authorization
☐ Hash-based auth with secret key + domain separator
☐ Every exported circuit has assert validations before state changes

Cryptography (CG-009, CG-010, CG-011, CG-012):
☐ Unique randomness per persistentCommit call
☐ Domain separation in all persistentHash calls
☐ persistentHash/persistentCommit for ledger state, never transientHash
☐ Nullifier check for any resource that can be consumed

Configuration (CG-007):
☐ Config fields (domainSep, admin key, max supply) are sealed

Code quality (CG-013 to CG-016):
☐ All exported circuits documented with ///
☐ Descriptive variable names (_sk not a, nonceSeed not n)
☐ Complex circuits decomposed into helpers
☐ All conditionals have explicit default/else case
```

---

## Comparison: AikenGuard vs CompactGuard vulnerabilities

For developers working across both Cardano and Midnight:

| Concept | AikenGuard (Aiken/Cardano) | CompactGuard (Compact/Midnight) |
|---------|---------------------------|-------------------------------|
| Model | eUTxO | Hybrid UTXO + Account + ZK |
| Key vulnerability | Double satisfaction | Witness privacy leak |
| Auth bypass | Missing signer check | ownPublicKey() trust |
| Fund loss | Datum hijacking | Change output not tracked |
| Replay attack | No datum continuity check | Missing nullifier |
| Type confusion | Untyped datum | Fresh vs committed coin |
| Config mutability | Missing multi-sig | Unsealed ledger field |
| Gas/fee model | Min ADA per UTxO | DUST (non-transferable) |
| Bridge concern | Plutus script lock | MIP-20 Merkle observation |

---

## Sources and references

These standards are based on:

- [Midnight Smart Contract Security](https://docs.midnight.network/compact/smart-contract-security) — Official security best practices (updated May 20, 2026)
- [Explicit Disclosure in Compact](https://docs.midnight.network/compact/reference/explicit-disclosure) — The "witness protection program"
- [Compact Standard Library API](https://docs.midnight.network/compact/standard-library/exports) — ShieldedCoinInfo, QualifiedShieldedCoinInfo, sendShielded, etc.
- [Compact Language Reference](https://docs.midnight.network/compact/reference/compact-reference) — Types, circuits, witnesses, modules
- [OpenZeppelin Compact Contracts](https://docs.openzeppelin.com/contracts-compact) — Ownable, ZOwnablePK, Pausable, FungibleToken
- [OpenZeppelin compact-contracts GitHub](https://github.com/OpenZeppelin/compact-contracts) — Source code and examples
- [Compact by Example](https://compact-by-example.org/) — Community-driven examples
- [MIP-20 — Protocol Bridge](https://github.com/midnightntwrk/midnight-improvement-proposals/issues/20) — Cardano→Midnight bridge specification
- [Midnight MCP Server](https://docs.midnight.network/blog/midnight-mcp-ai-assisted-development) — AI-assisted Compact development with compiler validation
- [AikenGuard Quality Guide](https://github.com/KipepeoWallet/AikenGuard/blob/main/QUALITY_GUIDE.md) — Sister project for Cardano/Aiken

---

*Guide maintained by CompactGuard — compactguard.io*
*A KipepeoWallet project · Sister of AikenGuard (aikenguard.io)*
*Applying Midnight community standards, not inventing them.*
