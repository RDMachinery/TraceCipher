# TraceCipher — Design Specification

Version 2 (31 December 2026). Author: Mario Gianota. Satisfies REQUIREMENTS.md.

## 1. Design principles

1. **Keep the novelty in one place.** The only unproven component is the permutation (rotations 13, 7, 17, 11 and the round constant). Everything around it uses constructions with published security arguments: XChaCha-style nonce extension, encrypt-then-MAC with HMAC-SHA256, length-delimited associated data, PBKDF2. A reviewer can then concentrate on the permutation.
2. **Make the novelty measurable.** The analysis harness tests the cipher's own permutation code, not a copy, side by side with ChaCha's rotations.
3. **Show the idea, compute safely.** The branching trace shows the idea; the branch-free trace does the work; the demonstration proves they are the same function.

## 2. Architecture

```
password ──PBKDF2──┐
key file ──────────┴─► master key K (256 bits)
                            │
     nonce N (192 bits) ────┼──► HTrace(K, N[0..15]) ──► subkey K_sub
                            │                               │
                            │   N[16..23] ─────────────────►│
                            ▼                               ▼
                      block(K_sub, N', 0) → MAC key    block(K_sub, N', 1, 2, …) → random rows
                            │                               │
 associated data A ────►  HMAC-SHA256  ◄── ciphertext C ◄── trace(P, rows)
                            │
                            ▼
                        tag T              output: [header] ‖ N ‖ C ‖ T
```

The program has seven sections: (1) trace transform, (2) keystream generator, (3) encryption and decryption, (4) password-based keys, (5) demonstration, (6) analysis harness, (7) command line and helpers.

## 3. Design decisions

### D1 — 192-bit nonce by subkey derivation (F6)

*Options:* enlarge the nonce inside the state by shrinking the counter; or derive a subkey as XChaCha20 does.
*Chosen:* subkey derivation. The 4×4 state cannot hold 192 nonce bits without losing the key or counter, and the XChaCha construction has a published security reduction to the underlying block function. Cost: one extra permutation per message.

### D2 — 24 rounds (F7)

ChaCha's 20 rounds give a large margin because its best attacks (7 rounds) are known. For unanalysed rotations the margin is unknown, so four rounds are added. Cost: about 20% speed. The harness estimates the margin at about 17 rounds.

### D3 — Round constant kept (F8)

The constant 0x9E3779B9 · (r + 1), XORed into word 0 before double round r, makes every round different. This blocks slide attacks, which need repeated identical rounds, and breaks the rotational symmetry of the ARX operations. The value is ⌊2³²/φ⌋, a standard "nothing up my sleeve" number. The harness measures the rotational effect (test 4).

### D4 — Branch-free trace in the encryption path (F9)

The branching trace takes different paths depending on data ⊕ row, which could leak through timing. The branch-free form computes all eight columns at once as XOR. Both forms are kept so the picture and the safe implementation remain side by side, and the exhaustive check over 65,536 pairs proves them equal.

### D5 — Associated data with length fields (F10)

MAC input: N ‖ A ‖ C ‖ len(A) ‖ len(C), each length a 64-bit little-endian byte count, following the encoding of RFC 8439. Without the lengths, bytes could move between A and C without changing the MAC input. Associated data is not stored in the message, as is usual for AEAD schemes: the application knows it already.

### D6 — Password mode via PBKDF2 (F11)

*Options:* PBKDF2, scrypt, Argon2. *Chosen:* PBKDF2-HMAC-SHA256, the only one in the Java standard library (N1). 600,000 iterations (OWASP), 16-byte random salt. The salt and iteration count go in a header that is authenticated as the first part of the associated data, so it cannot be altered unnoticed, and it needs no second MAC. The iteration count read from a file is bounded (100,000 to 10,000,000) before use, which guards against downgrade and denial of service. The "TCP1" magic number identifies password files and gives a version for later changes.

### D7 — Analysis harness (F12)

*Scope:* first-order tests that find gross weaknesses quickly: diffusion, single-bit differential, single-bit linear correlation, rotational pairs. *Not attempted:* combined differential-linear attacks and probabilistic-neutral-bit key recovery, which are research projects in themselves.
*Attack model:* the attacker controls the counter and inner-nonce words (12–15). In the linear test the key words are fixed and unknown, as in a real attack; in the differential and diffusion tests whole states are random, which averages over keys.
*Comparison:* every test runs on ChaCha's rotations too, so results are read against a cipher whose real security is known.
*Statistics:* a bias counts as detected only above the level a random function reaches by chance about once in 1,000 runs, taking into account the 65,536 bit pairs searched.
*Repeatability:* fixed seed 2026.

## 4. Interfaces

### Command line

```
demo
analyse [samples]                       default 4,096
keygen  <keyfile>
encrypt <keyfile | -p> <input> <output> [associated-data]
decrypt <keyfile | -p> <input> <output> [associated-data]
```

### Java API

```
encrypt(key, plaintext) / encrypt(key, aad, plaintext)
decrypt(key, message)   / decrypt(key, aad, message)
encryptWithPassword(password, aad, plaintext)
decryptWithPassword(password, aad, message)
```

All failures are reported as `GeneralSecurityException` with a message that does not say which check failed (key, associated data or tampering).

## 5. Message formats

| Mode | Layout | Overhead |
|---|---|---|
| Key file | nonce (24) ‖ ciphertext ‖ tag (32) | 56 bytes |
| Password | "TCP1" (4) ‖ iterations (4, big-endian) ‖ salt (16) ‖ nonce (24) ‖ ciphertext ‖ tag (32) | 80 bytes |

## 6. Risks

| Risk | Mitigation |
|---|---|
| A weakness in the new rotations | 24 rounds; harness comparison with ChaCha; README states the cipher is unanalysed |
| Weak passwords | Out of scope beyond PBKDF2; documented |
| JIT or JVM timing effects | No constant-time claim |
| Users mistaking it for production cryptography | Warnings in README, source header and usage text |
