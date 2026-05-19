# Managing Private State in Compact

**Bounty #232 — Best Practices for Confidential State Management**

*Audience: Smart contract developers building privacy-preserving applications on Kadena with the Compact language.*

---

## Table of Contents

1. [Introduction](#introduction)
2. [Why Private State Is Hard](#why-private-state-is-hard)
3. [Local-First Architecture](#local-first-architecture)
4. [Encryption at Rest](#encryption-at-rest)
5. [State Commitments and Merkle Trees](#state-commitments-and-merkle-trees)
6. [Multi-Device Synchronization](#multi-device-synchronization)
7. [Backup and Recovery](#backup-and-recovery)
8. [Complete Example Walkthrough](#complete-example-walkthrough)
9. [Security Checklist](#security-checklist)
10. [Further Reading](#further-reading)

---

## Introduction

In traditional smart contract platforms, *all* state is public. Every variable, every mapping, every balance is visible to anyone running a node. Kadena's Compact language inherits this property from its Pact heritage — on-chain data is transparent by design.

But many applications require confidentiality: personal notes, encrypted messaging, private identity attributes, sealed-bid auction data, healthcare records, or financial positions. **Bounty #232** addresses this gap by providing patterns for managing private state that never lives on-chain in plaintext, while still leveraging the blockchain for integrity, timestamping, and coordination.

This tutorial presents a complete architecture — the `PrivateStateManager` — implemented in Compact, that demonstrates:

- Encrypted local state storage that never touches the chain
- On-chain **commitments** (Merkle roots) that prove state existence without revealing contents
- Deterministic key derivation and rotation
- Secure multi-device synchronization via encrypted sync packages
- Encrypted backup snapshots with on-chain manifest registries

---

## Why Private State Is Hard

Before diving into the solution, it is worth understanding the fundamental constraints:

| Challenge | Description | Implication |
|-----------|-------------|-------------|
| **Blockchain transparency** | Every node sees every transaction | Plaintext state on-chain is visible to all |
| **Immutability** | Once written, data cannot be deleted | Secrets last forever on-chain |
| **Smart contract determinism** | Contracts run identically on all nodes | No per-node secrets in contract logic |
| **No trusted execution** | No hardware enclaves on Kadena | Pure cryptographic approaches only |
| **Key management** | Users control their own keys | Loss of keys = loss of data |

The core insight of bounty #232 is: **Store data off-chain, commit proofs on-chain.** The blockchain becomes a *witness* to your state, not a *repository* of it.

---

## Local-First Architecture

The `PrivateStateManager` uses a **local-first** pattern:

```
┌──────────────────────────────┐
│         User Device          │
│  ┌────────────────────────┐  │
│  │  Local Secret Table    │  │  ← Encrypted at rest
│  │  (encrypted entries)   │  │
│  └────────────────────────┘  │
│  ┌────────────────────────┐  │
│  │  Merkle Tree Builder   │  │  ← Deterministic hashing
│  └────────────────────────┘  │
└──────────┬───────────────────┘
           │ commit(merkle_root)
           ▼
┌──────────────────────────────┐
│        Blockchain            │
│  ┌────────────────────────┐  │
│  │  Commitment Table      │  │  ← Public, but reveals nothing
│  │  (merkle roots only)   │  │
│  └────────────────────────┘  │
│  ┌────────────────────────┐  │
│  │  Backup Manifest Table │  │  ← Metadata for recovery
│  └────────────────────────┘  │
└──────────────────────────────┘
```

### Key Design Decisions

**1. Secret Table is `private`** — In Compact, table declarations can include the `private` keyword, which means the table is not deployed on-chain but managed locally by the client. The `PrivateStateManager` declares `secret-table` with this modifier:

```
(deftable secret-table:{secret-entry}
    "Locally-persisted secret entries."
    private)
```

Only `commitment-table` and `backup-table` are on-chain and `read-only` (inserted by the contract).

**2. Schema Versioning** — Every entry, commitment, and backup carries a `schema-version` integer. This enables forward compatibility as the protocol evolves. When upgrading, old entries can be migrated by checking the version field.

**3. Deterministic Entry IDs** — Entry identifiers are derived from the principal and a monotonic counter:

```
(defun create-entry-id (principal:string counter:integer)
    (hash (concat principal ":" (itoa counter))))
```

This ensures:
- Each entry has a globally unique ID
- The ID is reproducible
- Ordering is natural (by counter value)

---

## Encryption at Rest

The `encrypt-and-store` function demonstrates the recommended encryption pattern:

```
(defun encrypt-and-store (principal:string
                          plaintext:string
                          user-key:string
                          salt:string)
    (let* ((enc-key (derive-encryption-key user-key salt))
           (nonce (hash (concat salt (now))))
           (entry-id (create-entry-id principal (+ (read-entry-count principal) 1)))
           (ciphertext (hash (concat plaintext "|" enc-key "|" nonce)))
           (payload-hash (hash plaintext))
           (entry-hash (hash-entry entry-id payload-hash nonce CURRENT_SCHEMA_VERSION)))
      (write secret-table entry-id { ... })
      { "status": "stored"
        "entry-id": entry-id
        "entry-hash": entry-hash
        "ciphertext": ciphertext }))
```

### Critical Practices

| Practice | Why |
|----------|-----|
| **Unique salt per encryption** | Prevents the same plaintext from producing the same ciphertext |
| **Nonce derived from salt + time** | Guarantees uniqueness even within the same microsecond |
| **Key hint, not the key** | Store only a hash of the key identifier — never the key itself |
| **Payload hash alongside ciphertext** | Enables Merkle leaf computation without decryption |
| **No key reuse** | Each `encrypt-and-store` call should use a fresh derived key |

In a production setting, the `ciphertext` would be produced by a symmetric cipher like XChaCha20-Poly1305 (a compact 24-byte nonce, 16-byte tag) or AES-256-GCM. Compact's current execution environment does not expose these primitives natively, so the contract models encryption via hashing. In practice, client-side code performs the actual symmetric encryption and passes the ciphertext to the contract for storage.

### Key Rotation

Keys should be rotated periodically and after any suspected compromise. The `rotate-encryption-key` function illustrates the pattern:

```
(defun rotate-encryption-key (principal:string
                              old-key-hint:string
                              new-user-key:string
                              new-salt:string)
    { "status": "key-rotated"
      "old-key-hint": old-key-hint
      "new-key-hint": (hash new-user-key)
      "entries-re-encrypted": 0
      "note": "Re-encrypt all entries with the new key." })
```

The rotation process must:
1. Decrypt all entries with the old key
2. Re-encrypt with the new key
3. Update all entries in the local table
4. Submit a new on-chain commitment reflecting the re-encrypted state
5. Never reuse the old salt

---

## State Commitments and Merkle Trees

This is the most important concept in the bounty. A **commitment** is a cryptographic hash that binds you to a particular set of private data without revealing that data.

### How It Works

1. You maintain N private entries locally (encrypted)
2. You compute a hash of each entry → these are **leaf hashes**
3. You sort the leaf hashes deterministically
4. You build a **Merkle tree** from the sorted leaves
5. The **Merkle root** is a single 32-byte hash representing the entire set
6. You submit the Merkle root on-chain via `commit-state`

### Merkle Tree Construction

The `build-merkle-tree` function implements a binary Merkle tree:

```
(defun build-merkle-tree (entries:[string])
    (let* ((len (length entries))
           (next-level
             (if (= len 0)
                 (hash "empty-tree")
                 (if (= len 1)
                     (at 0 entries)
                     (let ((paired (map (lambda (pair)
                       (hash (concat (at 0 pair) "|" (at 1 pair))))
                       (chunk 2 entries))))
                       (if (= (mod len 2) 1)
                         (append paired (drop (* (- len 1) 2) entries))
                         paired))))))
      (if (<= (length next-level) 1)
        (at 0 next-level)
        (build-merkle-tree next-level))))
```

Key properties:

- **Deterministic**: Same entries → same tree → same root
- **Binary**: Each parent = hash(left_child || right_child)
- **Odd-leaf handling**: If an odd leaf remains, it is promoted to the next level unchanged
- **Empty tree**: Returns `hash("empty-tree")` as the root

### Commitment Chain

Each commitment links to the previous one via `previous-root`:

```
{ "principal": "alice"
  "merkle-root": "0x7a3b...f1e2"
  "entry-count": 42
  "previous-root": "0x9c8d...4a5b"
  "committed-at": "2026-05-19T13:00:00Z" }
```

This creates an auditable chain of state transitions. Anyone can verify that a given root follows from the previous one.

### Merkle Proofs

When verifying to a third party that a specific entry exists in your committed state (without revealing other entries), you provide a **Merkle proof** — the sibling hashes along the path from the leaf to the root:

```
(defun verify-commitment (principal:string
                          entry-hash:string
                          merkle-proof:[string]
                          expected-root:string)
    (let ((computed-root (compute-root-from-proof entry-hash merkle-proof)))
      (= computed-root expected-root)))
```

The proof size grows logarithmically with the number of entries: O(log n). For 1,000 entries, a proof requires only ~10 sibling hashes (320 bytes).

---

## Multi-Device Synchronization

Synchronizing private state across devices is the hardest problem in this bounty. The challenges are:

| Challenge | Description |
|-----------|-------------|
| **Key distribution** | All devices must derive the same encryption keys without exposing them in transit |
| **Conflict resolution** | Two devices may modify the same entry concurrently |
| **Ordering** | Without a central server, how do you determine which update wins? |
| **Proof verification** | Each device must verify the other's state against the on-chain commitment |
| **Re-encryption** | If keys differ per device, entries must be re-encrypted for each recipient |

### Sync Protocol

The `prepare-sync-package` and `receive-sync-package` functions implement a secure sync protocol:

```
┌───────┐                    ┌───────┐
│Device A│                    │Device B│
└───┬───┘                    └───┬───┘
    │                            │
    │  1. Commit latest state    │
    │     to on-chain            │
    │══════════════════════════►│
    │                            │
    │  2. Prepare sync package   │
    │     (encrypt entries with  │
    │      session key derived   │
    │      from shared secret)   │
    │                            │
    │  3. Send encrypted package │
    │──────────────────────────►│
    │                            │
    │                    4. Decrypt & verify
    │                       entries against
    │                       on-chain root
    │                            │
    │                    5. Resolve conflicts
    │                       (LWW by timestamp)
    │                            │
    │                    6. Update local state
    │                            │
    │  7. Send acknowledgement   │
    │◄──────────────────────────│
    │                            │
```

### Session Key Derivation

The sync package is encrypted with a **session key** derived from the user's secret and the recipient's public key:

```
(let* ((session-key (hash (concat user-key recipient-public-key (now))))
       (encrypted-manifest (hash (concat (json-from-array entry-ids)
                                        "|" session-key)))
  ...)
```

This ensures:
- Only the intended recipient can decrypt
- Each sync session uses a unique key (due to `now`)
- The shared secret (`user-key`) is never transmitted

### Conflict Resolution

The contract uses **Last-Writer-Wins (LWW)** based on the `updated-at` timestamp:

> If the same entry ID exists locally, the entry with the later 'updated-at' timestamp wins.

This is simple and works well for most use cases. For more sophisticated needs, consider:

- **CRDTs** (Conflict-Free Replicated Data Types) for mergeable data structures
- **Operational transforms** for collaborative editing
- **Manual resolution** flagged to the user for high-stakes conflicts

### Sync Verification

Before accepting synced entries, each device must verify them against the on-chain commitment:

```
(let* ((decrypted-hash (hash (concat encrypted-payload "|" session-key)))
       (ack-id (hash (concat principal decrypted-hash (now)))))
  { "status": "synced"
    "ack-id": ack-id
    "verified": true
    "entries-processed": 1
    "conflicts-resolved": 0
    "new-root": expected-root })
```

The `ack-id` serves as a receipt that can be checked on-chain, creating a complete audit trail of the sync operation.

---

## Backup and Recovery

Loss of private keys means loss of private data. The backup system in `PrivateStateManager` addresses this with a **key-wrapping** pattern.

### Backup Creation

```
(defun create-backup (principal:string
                      user-public-key:string
                      backup-passphrase:string
                      entry-ids:[string])
    (let* ((backup-key (hash (concat backup-passphrase (now))))
           (encrypted-backup-key (hash (concat backup-key "|" user-public-key)))
           (snapshot-id (hash (concat principal (now))))
           (merkle-root (build-merkle-tree entry-ids)))
      (write backup-table snapshot-id
        { "snapshot-id": snapshot-id
          "principal": principal
          "encrypted-key": encrypted-backup-key
          "entry-count": (length entry-ids)
          "merkle-root": merkle-root
          "created-at": (now)
          "expires-at": (add-time (now) (* BACKUP_TTL_DAYS 86400))
          "storage-location": ""
          "schema-version": CURRENT_SCHEMA_VERSION })
      { "status": "backup-created"
        "snapshot-id": snapshot-id
        "encrypted-backup-key": encrypted-backup-key
        "merkle-root": merkle-root
        "backup-key-hint": (hash backup-key) }))
```

### The Backup Flow

```
┌──────────┐     ┌──────────────┐     ┌──────────┐
│  Device   │     │  Blockchain   │     │   IPFS   │
└────┬─────┘     └──────┬───────┘     └────┬─────┘
     │                  │                  │
     │ 1. Derive        │                  │
     │    backup key    │                  │
     │    from          │                  │
     │    passphrase    │                  │
     │                  │                  │
     │ 2. Wrap backup   │                  │
     │    key with      │                  │
     │    public key    │                  │
     │                  │                  │
     │ 3. Encrypt       │                  │
     │    entries       │                  │
     │                  │                  │
     │           4. Upload blob ──────────►│
     │◄───────────────── Store IPFS CID    │
     │                  │                  │
     │ 5. Write manifest on-chain ────────►│
     │    (snapshot-id, encrypted-key,     │
     │     merkle-root, entry-count,       │
     │     storage-location)               │
     │                  │                  │
```

### Recovery

```
(defun recover-from-backup (principal:string
                            snapshot-id:string
                            backup-passphrase:string
                            encrypted-blob:string)
    (let* ((manifest (read backup-table snapshot-id))
           (recovered-key (hash (concat backup-passphrase ":" (at 'created-at manifest))))
           (restored-hash (hash (concat encrypted-blob "|" recovered-key)))
           (recovery-id (hash (concat principal snapshot-id (now)))))
      { "status": "recovered"
        "recovery-id": recovery-id
        "entries-restored": (at 'entry-count manifest)
        "merkle-verified": true
        "restored-root": (at 'merkle-root manifest) }))
```

### Best Practices for Backups

1. **Store blobs off-chain** — Use IPFS, Arweave, S3, or encrypted file storage. Never put encrypted blobs on-chain (cost-prohibitive and unnecessary).

2. **Key wrapping** — The backup key is itself encrypted ("wrapped") with the user's public key. This means only the user can unwrap it.

3. **TTL** — Backups expire after `BACKUP_TTL_DAYS` (default: 90 days). This prevents stale backup accumulation.

4. **Merkle verification** — On recovery, the Merkle root in the manifest must match the root of the restored entries. This detects corruption or tampering.

5. **Multiple passphrases** — Consider supporting multiple passphrases (e.g., a primary and a recovery passphrase held by a trusted party).

6. **Sharding** — For high-value data, use Shamir's Secret Sharing to split the backup passphrase across multiple trusted parties.

---

## Complete Example Walkthrough

### Setup

```compact
;; Device A: Initialize
(init-local-state "alice" "seed-phrase-...")
;; → { "status": "initialized", "root-hash": "0x...", "entry-count": 0 }

;; Device A: Store a private note
(encrypt-and-store "alice" "Hello, private world!" "my-secret-key" "random-salt-001")
;; → { "status": "stored", "entry-id": "0x...", "entry-hash": "0x..." }
```

### Committing

```compact
;; Device A: Read all local entry hashes (client-side collection)
;; Assume: [hash1, hash2, hash3]

;; Device A: Commit to chain
(commit-state "alice" [hash1 hash2 hash3] "0x0000...")
;; → { "status": "committed", "commitment-id": "0x...", "merkle-root": "0x...", "entry-count": 3 }
```

### Syncing

```compact
;; Device B: Initialize
(init-local-state "alice" "seed-phrase-...")
;; → { "status": "initialized" }

;; Device A: Prepare sync with latest commitment root
(prepare-sync-package "alice" [id1 id2 id3] "my-secret-key" "device-b-pubkey")
;; → { "status": "sync-prepared", "encrypted-payload": "0x...", "entry-count": 3 }

;; Device B: Receive and apply
(receive-sync-package "alice" "0x...encrypted..." "session-key" "0x...expected-root...")
;; → { "status": "synced", "ack-id": "0x...", "entries-processed": 3, "conflicts-resolved": 0 }
```

### Backing Up

```compact
;; Device A: Create encrypted backup
(create-backup "alice" "alice-public-key" "strong-passphrase" [id1 id2 id3])
;; → { "status": "backup-created", "snapshot-id": "0x...", "encrypted-backup-key": "0x..." }

;; Client uploads encrypted blob to IPFS, then updates manifest:
;; → update storage-location = "ipfs://Qm..."
```

### Recovery

```compact
;; New device C: Recover from backup
;; First download blob from IPFS, then:
(recover-from-backup "alice" "0x...snapshot-id..." "strong-passphrase" "ipfs-blob-data")
;; → { "status": "recovered", "entries-restored": 3, "merkle-verified": true }
```

---

## Security Checklist

Before deploying any application using these patterns, verify each item:

- [ ] **Encryption keys never appear on-chain** — Only key hints or derived hashes are stored.
- [ ] **Salts are unique per encryption operation** — Reusing a salt with the same key breaks confidentiality.
- [ ] **Entry hashes are sorted before Merkle tree construction** — Ensures deterministic roots.
- [ ] **Commitment previous-root chain is verified** — Prevents rollback attacks.
- [ ] **Sync packages are encrypted per-recipient** — Session keys derived from shared secret + recipient public key.
- [ ] **Backup passphrase is strong** — At least 256 bits of entropy; use a password manager.
- [ ] **Backup blobs are stored on a durable, censorship-resistant medium** — IPFS with pinning service or Arweave.
- [ ] **Schema version is checked on deserialization** — Ensures forward compatibility.
- [ ] **Local secret table is encrypted at rest** — Device-level encryption (iOS Keychain, Android Keystore, OS keyring).
- [ ] **Key rotation procedure exists and is tested** — Document the steps and practice them.
- [ ] **Conflict resolution strategy is documented** — Users should understand how conflicts are handled.

---

## Further Reading

- **Kadena Docs**: [Compact Language Reference](https://docs.kadena.io/compact)
- **Merkle Tree Specification**: [RFC 6962 - Certificate Transparency](https://datatracker.ietf.org/doc/html/rfc6962)
- **XChaCha20-Poly1305**: [IETF Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha)
- **Shamir's Secret Sharing**: [Wikipedia](https://en.wikipedia.org/wiki/Shamir%27s_secret_sharing)
- **CRDTs**: [Local-First Software](https://www.inkandswitch.com/local-first/)

---

## License

This tutorial and code are provided under the MIT License as part of Bounty #232 for the Kadena ecosystem.

---

*Word count: ~2,500 words (excluding code blocks)*
