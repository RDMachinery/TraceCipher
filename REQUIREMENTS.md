# TraceCipher — Requirements

Version 2 (31 December 2026). Author: Mario Gianota.

## 1. Purpose

TraceCipher is an educational authenticated stream cipher. It shows how the author's two-row trace transform becomes the combining step of a modern stream cipher, and it lets readers examine, run and test every part of the design. It is not intended to protect real secrets.

## 2. Users

| User | Needs |
|---|---|
| Cryptographers who are not programmers | A README and specifications that describe the cipher precisely in mathematical terms |
| Programmers and students | A single readable Java file they can run, change and study |
| The author | To be able to defend every design decision when presenting the software |

## 3. Functional requirements

### Retained from version 1

- **F1** The combining step shall be the two-row trace, shown in the program to be identical to XOR.
- **F2** The keystream shall come from a 512-bit ARX permutation with feed-forward, using the constants `two rows, trace!` and the rotations 13, 7, 17, 11.
- **F3** Messages shall be authenticated with HMAC-SHA256 in encrypt-then-MAC order, using a one-time MAC key taken from keystream block 0.
- **F4** Decryption shall reject a message whose tag does not verify, compare tags in constant time and release no plaintext from a rejected message.
- **F5** The program shall provide `demo`, `keygen`, `encrypt` and `decrypt` commands.

### New in version 2

- **F6 — 192-bit nonce.** Each message shall use a fresh random 192-bit nonce, so that random nonces are safe for any practical number of messages under one key.
- **F7 — 24 rounds.** The permutation shall use 24 rounds (12 double rounds).
- **F8 — Round constant.** A distinct constant shall be injected before every double round.
- **F9 — Branch-free trace.** Encryption and decryption shall use a form of the trace whose running time does not depend on the data. The branching form shall be kept for the demonstration, and the demonstration shall prove the two forms equal on all 65,536 pairs of bytes.
- **F10 — Associated data.** The caller shall be able to supply associated data that is authenticated but not encrypted. Any change to it, including moving bytes across the boundary between it and the ciphertext, shall cause rejection.
- **F11 — Password-based keys.** The user shall be able to encrypt and decrypt with a password instead of a key file. The key shall be derived with PBKDF2-HMAC-SHA256 using a random salt. The salt and iteration count shall be stored with the message and authenticated.
- **F12 — Analysis harness.** An `analyse` command shall run reduced-round tests on the cipher's own permutation and print the results next to the same tests on ChaCha's rotations. It shall cover diffusion, single-bit differentials, single-bit linear correlations and rotational pairs, give a statistical detection threshold, be repeatable, and summarise the estimated security margin.

## 4. Non-functional requirements

- **N1** A single Java source file, run with `java TraceCipher.java`, needing Java 17 or later and nothing outside the standard library.
- **N2** The default analysis run shall take under a minute on an ordinary laptop.
- **N3** Passwords shall be read without echo where a terminal is available and shall never appear on the command line.
- **N4** Keys, subkeys and passwords shall be cleared from memory after use where Java allows it.
- **N5** The README, the program and the demonstration shall state plainly that the cipher is educational and unanalysed, and shall not claim constant-time execution.

## 5. Out of scope

- Proofs or serious cryptanalysis of the block function.
- Memory-hard password hashing (Argon2, scrypt), which would need an external library.
- Hiding message length, streaming encryption of files larger than memory, and key management beyond key files.
- Compatibility with files written by version 1.

## 6. Acceptance criteria

| Requirement | Test |
|---|---|
| F1, F9 | Demo shows 0 mismatches for trace vs XOR and trace vs branch-free |
| F3, F4, F10 | Demo rejects flipped bit, wrong key, altered associated data, missing associated data, moved boundary |
| F6 | Message length is plaintext + 56 bytes; nonce avalanche ≈ 50% |
| F11 | Demo password round trip succeeds; wrong password and altered salt are rejected; CLI `-p` round trip works |
| F12 | `analyse` prints four tests and a summary, gives the same results on every run, and finishes in about 6 s |
