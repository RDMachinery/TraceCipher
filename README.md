# TraceCipher

An educational authenticated stream cipher built around a simple visual transform: the **two-row trace**.

> **Not for real secrets.** The keystream generator is a new, unanalysed ARX design. It passes basic statistical checks and the simple reduced-round tests in its own analysis harness, but that says nothing about resistance to serious cryptanalysis. For real use, choose ChaCha20-Poly1305 or AES-GCM.

---

## 1. The two-row trace

The transform was devised independently by the author while experimenting with data compression.

Write a row of random bits, and beneath it the same row inverted. For each data bit, step to the next column and land on whichever row holds that bit. The path traced across the two rows is the output, reading the top row as 0 and the bottom row as 1.

```
Random row:   1 0 1 1 0 0 1 0
Inverted:     0 1 0 0 1 1 0 1
Data:         0 1 1 0 1 0 0 1

Path:         _ _ / - \ _ _ / - \ _ _      (- top row, _ bottom row)
Output:       1 1 0 1 1 0 1 1
```

The path is on the top row exactly when the data bit equals the random bit, so

```
output_i = data_i ⊕ row_i
```

The trace is therefore a visual realisation of XOR. Applied with a keystream as the random row, it is the combining step of an additive (binary) stream cipher, and it is its own inverse: tracing the ciphertext across the same rows returns the plaintext.

The program keeps two forms of the trace. The **branching form** follows the picture column by column and is used in the demonstration and the path drawing. The **branch-free form** computes all eight columns of a byte at once as `data ⊕ row`; its running time does not depend on the data, and it is the only form used to encrypt and decrypt. The demonstration checks that the two forms agree on all 65,536 pairs of bytes.

The security of the scheme rests entirely on how the random rows are produced. TraceCipher produces them with a keyed pseudorandom function described below.

## 2. Construction overview

| Component | Choice |
|---|---|
| Key | 256 bits, from a key file or from a password (PBKDF2-HMAC-SHA256) |
| Nonce | 192 bits, random per message (XChaCha-style: 128 bits derive a subkey, 64 bits go into the block) |
| Block counter | 64 bits |
| Keystream generator | 512-bit ARX permutation, **24 rounds**, per-round constant, feed-forward (ChaCha-style) |
| Subkey derivation | HTrace: the same permutation without feed-forward (as HChaCha) |
| Combining step | Two-row trace (equivalent to XOR), branch-free form |
| Authentication | HMAC-SHA256, encrypt-then-MAC, one-time MAC key from keystream block 0 |
| Associated data | Authenticated, not encrypted; both lengths in the MAC input |
| Message format (key file) | `nonce (24 bytes) ‖ ciphertext ‖ tag (32 bytes)` |
| Message format (password) | `"TCP1" ‖ iterations (4 bytes) ‖ salt (16 bytes) ‖ nonce ‖ ciphertext ‖ tag` |

## 3. Keystream generator

### 3.1 State

The state is sixteen 32-bit words, arranged as a 4×4 matrix. Bytes are read into words little-endian.

```
 c0  c1  c2  c3          constants
 k0  k1  k2  k3          key, words 0–3
 k4  k5  k6  k7          key, words 4–7
 t0  t1  n0  n1          counter (low, high), last 64 bits of the nonce
```

The key in rows 2–3 is the per-message subkey from §3.5, not the master key.

The constants are the ASCII string `two rows, trace!`:

```
c0 = 0x206f7774   c1 = 0x73776f72   c2 = 0x7274202c   c3 = 0x21656361
```

### 3.2 Mixing function

All arithmetic is on 32-bit words: ⊞ is addition mod 2³², ⊕ is XOR, and ⋘ is left rotation.

```
G(a, b, c, d):
    a ← a ⊞ b;   d ← (d ⊕ a) ⋘ 13
    c ← c ⊞ d;   b ← (b ⊕ c) ⋘ 7
    a ← a ⊞ b;   d ← (d ⊕ a) ⋘ 17
    c ← c ⊞ d;   b ← (b ⊕ c) ⋘ 11
```

The structure follows ChaCha's quarter-round; the rotation amounts differ (ChaCha uses 16, 12, 8, 7). The analysis harness (§6) compares the two sets of rotations directly.

### 3.3 Rounds

Twelve double rounds (24 rounds) are applied to a copy x of the initial state s. Words are numbered 0–15 in reading order. Before double round r (r = 0 … 11):

```
x0 ← x0 ⊕ (0x9E3779B9 · (r + 1) mod 2³²)

Column round:    G(0,4,8,12)   G(1,5,9,13)   G(2,6,10,14)  G(3,7,11,15)
Diagonal round:  G(0,5,10,15)  G(1,6,11,12)  G(2,7,8,13)   G(3,4,9,14)
```

**Why 24 rounds.** ChaCha's 20 rounds are a large margin because its weakest point is known: the best published attacks reach 7 rounds. TraceCipher's rotations have no such body of analysis behind them, so four extra rounds are added as insurance, at a cost of about 20% in speed.

**Why the round constant.** ChaCha's rounds are all identical. TraceCipher injects a different constant before every double round, which makes every round different. This defends against two kinds of attack that exploit sameness. Slide attacks look for two inputs whose computations are the same but shifted by some rounds. Rotational attacks use the fact that addition, rotation and XOR mostly preserve the relation "y is x with every word rotated". The constant 0x9E3779B9 is ⌊2³²/φ⌋, the golden ratio constant, a "nothing up my sleeve" number, and multiplying it by the round number gives a distinct value each time. Test 4 of the harness measures the rotational effect.

### 3.4 Output

```
block = x ⊞ s     (word-wise, serialised little-endian → 64 bytes)
```

The feed-forward addition prevents the block function from being inverted to recover the key.

### 3.5 Subkey derivation (192-bit nonce)

The block function has room for only 64 nonce bits. To use a 192-bit nonce, TraceCipher follows XChaCha20:

```
HTrace(K, N[0..15]):
    state = c0 c1 c2 c3 / k0 … k7 / n0 n1 n2 n3     (n = first 128 nonce bits)
    apply the 24 rounds of §3.3
    subkey = x0 x1 x2 x3 x12 x13 x14 x15            (no feed-forward)

K_sub = HTrace(K, N[0..15])
block(K_sub, N[16..23], counter)
```

Each message therefore uses its own subkey. The output words 0–3 and 12–15 are the positions that held the constants and the nonce. An attacker knows those inputs and could subtract them again, so a feed-forward would add nothing there and is left out; this matches HChaCha, whose security reduces to that of the block function.

## 4. Encryption

1. Choose a random 192-bit (24-byte) nonce N.
2. Subkey: K_sub = HTrace(K, N[0..15]); inner nonce N' = N[16..23].
3. MAC key: K_mac = first 32 bytes of block(K_sub, N', counter = 0).
4. Keystream: block(K_sub, N', 1) ‖ block(K_sub, N', 2) ‖ …, truncated to the message length.
5. Ciphertext: trace each plaintext byte across the keystream row (C = P ⊕ keystream).
6. Tag: T = HMAC-SHA256(K_mac, N ‖ A ‖ C ‖ len(A) ‖ len(C)), where A is the associated data and each length is a 64-bit little-endian byte count.
7. Output N ‖ C ‖ T.

Decryption recomputes T and compares it in constant time. If the tags differ, the message is rejected and nothing is decrypted. Otherwise the ciphertext is traced across the same keystream.

Reserving block 0 for the MAC key mirrors ChaCha20-Poly1305.

### 4.1 Associated data

Associated data is information that must travel in the clear but must not be altered: a header, a recipient, a date, a file name. It is authenticated with the ciphertext but not encrypted, and it is not stored in the message; the receiver supplies the same bytes when decrypting. If they differ in any bit, the message is rejected.

The two length fields stop an attacker moving bytes across the boundary between A and C. Without them, a message with associated data `…Dec 2026` and ciphertext C has exactly the same MAC input as one with associated data `…Dec 202` and ciphertext `6 ‖ C`. The demonstration builds this forgery and shows that it is rejected. The nonce has a fixed length, so it needs no length field.

### 4.2 Password-based keys

With `-p`, the key comes from a password instead of a key file:

```
salt = 16 random bytes
K    = PBKDF2-HMAC-SHA256(password, salt, 600,000 iterations, 32 bytes)
H    = "TCP1" ‖ iterations (32-bit big-endian) ‖ salt
output H ‖ Encrypt(K, A = H ‖ user associated data, P)
```

600,000 iterations is the current OWASP recommendation for PBKDF2-HMAC-SHA256. It takes a few tenths of a second, which costs a legitimate user very little but slows an attacker trying passwords by the same factor. The salt makes every derivation different, so one precomputed table cannot attack many files. The header H is authenticated as the first part of the associated data, so the salt and iteration count cannot be changed without detection. On decryption, iteration counts outside 100,000 to 10,000,000 are refused before any work is done, so a doctored file cannot set a trivially low count or force a very long computation.

PBKDF2 is the standard choice available in every Java installation. Argon2 or scrypt would be stronger against attackers with graphics cards or custom hardware, because they also need a lot of memory, but they would need an external library.

## 5. Security notes and limitations

**What is claimed:** nothing beyond the generic argument. *If* the block function behaves as a PRF, the construction is a standard nonce-based stream cipher with encrypt-then-MAC, and inherits the corresponding security.

**What is not established:**

- **The block function is unanalysed.** No serious differential, linear, rotational or other cryptanalysis has been done on the modified rotation amounts or round constant. The harness in §6 runs only first-order tests. The security margin is estimated, not known.
- **Nonce collisions.** Nonces are 192 random bits, so a collision becomes likely only after about 2⁹⁶ messages under one key, far beyond any practical volume. A collision would still reuse the keystream and expose P₁ ⊕ P₂, so the nonce must come from a good random source.
- **Side channels.** Encryption and decryption use the branch-free trace, ARX operations and HMAC, none of which branch on secret data, and tags are compared in constant time. Java gives no formal guarantee of constant-time execution, so no constant-time claim is made. The branching form of the trace is kept for illustration only.
- **Passwords.** A weak password is weak whatever the iteration count. PBKDF2 does not resist hardware attacks as well as memory-hard functions.
- **Key handling.** Key files are stored as hexadecimal text. Keys and passwords are cleared from memory after use where Java allows it, but the JVM may keep copies.
- **Message length** is not hidden.

### 5.1 Quantum resistance

As far as is known, TraceCipher is in the same position as ChaCha20 and AES-256, which are considered resistant to quantum computers. The caveat is the same as everywhere else in this README: the permutation itself is unanalysed.

**Shor's algorithm does not apply.** Shor's algorithm breaks public-key systems such as RSA and elliptic-curve cryptography, which rest on factoring and discrete logarithms. TraceCipher has no public-key components. The trace, the ARX permutation, HMAC-SHA256 and PBKDF2 are all symmetric.

**Grover's algorithm halves the effective key length.** Grover's algorithm searches an unstructured space of size N in about √N steps, so a 256-bit key gives about 128 bits of security against a quantum attacker. That is still far beyond reach. It is also an optimistic figure for the attacker. Grover's steps must run in sequence and parallelise poorly, and each step needs all 24 rounds as a quantum circuit. NIST treats 256-bit symmetric keys as adequate against quantum attack for this reason.

| Component | Classical security | Quantum security (Grover) |
|---|---|---|
| 256-bit key | 2²⁵⁶ | about 2¹²⁸ |
| 256-bit MAC key, tag forgery | 2²⁵⁶ | about 2¹²⁸ |
| 192-bit random nonce | Collision after about 2⁹⁶ messages | Unchanged: the sender chooses nonces, so the attacker cannot search for a collision |

**Password mode.** In principle Grover speeds up password guessing quadratically, but every guess needs 600,000 HMAC-SHA256 iterations evaluated as a quantum circuit, which is far beyond anything foreseeable. The practical limit is the strength of the password, against classical and quantum attackers alike.

**What is not covered:**

- **Superposition queries.** In the "Q2" model the attacker can query the cipher with quantum superpositions of inputs. In that model Simon's algorithm breaks some symmetric constructions, including certain MACs and modes of operation. No such attack is known on a nonce-based stream cipher with HMAC, but none has been ruled out for this design. The model is widely regarded as unrealistic for a cipher used in the normal way.
- **Quantum cryptanalysis of the permutation.** The new rotations and round constant have received no classical analysis, let alone quantum. A classical weakness remains the larger risk.
- **Key distribution.** If a TraceCipher key is sent over RSA or elliptic-curve key exchange (TLS, PGP and similar), that exchange is what a quantum computer would break. A key file handed over in person, or a password agreed offline, avoids this.

## 6. Analysis harness

```
java TraceCipher.java analyse            # 4,096 samples per measurement, about 6 seconds
java TraceCipher.java analyse 65536      # more samples, finer detection
```

The harness runs reduced-round versions of the cipher's own permutation code, side by side with the same permutation using ChaCha's rotations. Seeding is fixed, so the results can be repeated. A bias counts as detected only when it is larger than a truly random function would produce by chance in about 1 run in 1,000. Results with 4,096 samples:

| Test | What it measures | TraceCipher | ChaCha rotations |
|---|---|---|---|
| 1. Diffusion | Rounds until every output bit depends on every input bit | 3 | 3 |
| 2. Differential | Last round with a detectable single-bit differential from the counter or nonce | 3 (bias 0.129) | 3 (bias 0.214) |
| 3. Linear | Last round with a detectable single-bit correlation, key fixed and unknown | 1 | 1 |
| 4. Rotational | Output bits still in the rotated relation after 1 round (ideal 50%) | 69.7% | 76.4% without round constant |

From 2 rounds onwards, the rotational test is at 50% with or without the round constant.

**Reading the results.** Against these tests, TraceCipher's rotations are as good as ChaCha's, and at 3 rounds the differential bias is smaller. The best published attacks on ChaCha reach 7 rounds, 4 further than tests of this kind detect. Allowing TraceCipher the same extra reach gives an estimated margin of about 17 of its 24 rounds. This is an estimate, not a proof: the published attacks combine a differential over some rounds with a linear approximation and a search for key bits that barely matter ("probabilistic neutral bits"; Aumasson et al., 2008), and the harness does not attempt that.

## 7. Empirical checks

The program's built-in demonstration runs these checks. They detect gross design errors but are not evidence of cryptographic strength.

| Check | Result |
|---|---|
| Trace equals XOR for all 65,536 byte pairs | 0 mismatches |
| Branch-free trace equals branching trace for all 65,536 byte pairs | 0 mismatches |
| Encrypt/decrypt round trip (text, file, with associated data, with password) | Correct |
| Same plaintext, two encryptions | Different ciphertexts |
| One ciphertext bit flipped | Rejected |
| Wrong key | Rejected |
| Associated data altered, missing, or boundary moved | Rejected |
| Wrong password; salt altered | Rejected |
| Key avalanche: 1 key bit flipped, 512-bit block, 2,000 trials | 49.96% bits changed |
| Nonce avalanche: 1 of 192 nonce bits flipped, through subkey and block, 2,000 trials | 49.98% bits changed |
| Bit balance over 10,240,000 keystream bits | 50.02% ones |

## 8. Running it

TraceCipher is a single Java file and needs Java 17 or later.

```
java TraceCipher.java demo                                        # run the checks above
java TraceCipher.java analyse                                     # run the analysis harness
java TraceCipher.java keygen  secret.key                          # make a random 256-bit key
java TraceCipher.java encrypt secret.key in.txt out.bin           # encrypt with a key file
java TraceCipher.java decrypt secret.key out.bin back.txt
java TraceCipher.java encrypt secret.key in.txt out.bin "To: Ann" # with associated data
java TraceCipher.java decrypt secret.key out.bin back.txt "To: Ann"
java TraceCipher.java encrypt -p in.txt out.bin                   # with a password
java TraceCipher.java decrypt -p out.bin back.txt
```

With `-p`, the password is read from the terminal without echo, twice when encrypting. If there is no terminal, the first line of standard input is used.

This version is not compatible with files made by earlier versions, which used a 64-bit nonce and 20 rounds.

## Author

Mario Gianota. Harness by Claude and ChatGPT.
