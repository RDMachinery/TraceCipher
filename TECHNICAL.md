# TraceCipher — Technical Specification

Version 2 (31 December 2026). Author: Mario Gianota. Implements DESIGN.md; source file `TraceCipher.java`.

## 1. Conventions

- Words are 32-bit; ⊞ is addition mod 2³², ⊕ is XOR, ⋘ is left rotation.
- Bytes become words little-endian. `le64(n)` is n as 8 bytes, little-endian.
- Byte ranges are written N[a..b] inclusive.

## 2. Constants

| Name | Value |
|---|---|
| `KEY_BYTES` | 32 |
| `NONCE_BYTES` | 24 |
| `TAG_BYTES` | 32 |
| `BLOCK_BYTES` | 64 |
| `ROUNDS` | 24 |
| `ROTATIONS` | {13, 7, 17, 11} |
| `ROUND_CONSTANT` | 0x9E3779B9 |
| `CONSTANTS` | 0x206f7774, 0x73776f72, 0x7274202c, 0x21656361 ("two rows, trace!") |
| `PASSWORD_MAGIC` | "TCP1" (0x54 0x43 0x50 0x31) |
| `SALT_BYTES` | 16 |
| `PBKDF2_ITERATIONS` | 600,000 |
| Iteration bounds on decryption | 100,000 to 10,000,000 inclusive |

## 3. Algorithms

### 3.1 Trace

```
traceBit(d, r)            = 0 if d == r, else 1            (branching, demo only)
traceByte(d, r)           = traceBit applied to bits 7 … 0
traceByteBranchFree(d, r) = (d ⊕ r) & 0xFF                  (used for encryption)
```

### 3.2 Quarter round `mix(x, rot, a, b, c, d)`

```
x[a] ⊞= x[b];  x[d] = (x[d] ⊕ x[a]) ⋘ rot[0]
x[c] ⊞= x[d];  x[b] = (x[b] ⊕ x[c]) ⋘ rot[1]
x[a] ⊞= x[b];  x[d] = (x[d] ⊕ x[a]) ⋘ rot[2]
x[c] ⊞= x[d];  x[b] = (x[b] ⊕ x[c]) ⋘ rot[3]
```

### 3.3 Permutation `permute(x, rounds, rot, roundConstant)`

```
for r = 0 … rounds−1:
    if r even:
        if roundConstant: x[0] ⊕= ROUND_CONSTANT · (r/2 + 1)   (mod 2³²)
        mix(0,4,8,12) mix(1,5,9,13) mix(2,6,10,14) mix(3,7,11,15)
    else:
        mix(0,5,10,15) mix(1,6,11,12) mix(2,7,8,13) mix(3,4,9,14)
```

The cipher calls `permute(x, 24, ROTATIONS, true)`. Reduced-round calls by the harness use the same code, so for an even round count they compute exactly the first r rounds of the cipher.

### 3.4 Block function `keystreamBlock(K, N', t)`

```
s = CONSTANTS[0..3] ‖ words(K) ‖ t mod 2³² ‖ t >> 32 ‖ words(N')    (N' is 8 bytes)
x = permute(copy of s)
return le32(x[i] ⊞ s[i]) for i = 0 … 15                            (64 bytes)
```

### 3.5 Subkey derivation `deriveSubkey(K, N)` (HTrace)

```
x = CONSTANTS[0..3] ‖ words(K) ‖ words(N[0..15])
permute(x)
return le32(x[0], x[1], x[2], x[3], x[12], x[13], x[14], x[15])     (32 bytes)
```

### 3.6 Tag `tag(K_sub, N, A, C)`

```
K_mac = keystreamBlock(K_sub, N[16..23], 0)[0..31]
T     = HMAC-SHA256(K_mac, N ‖ A ‖ C ‖ le64(|A|) ‖ le64(|C|))
```

K_mac is cleared after the MAC is initialised.

### 3.7 Encrypt `encrypt(K, A, P)`

```
check |K| = 32; A = empty if null
N     = 24 bytes from SecureRandom
K_sub = deriveSubkey(K, N)
C[i]  = traceByteBranchFree(P[i], row[i])  where rows = keystreamBlock(K_sub, N[16..23], 1, 2, …)
T     = tag(K_sub, N, A, C)
clear K_sub
return N ‖ C ‖ T
```

### 3.8 Decrypt `decrypt(K, A, M)`

```
check |K| = 32; require |M| ≥ 56, else error "too short"
N = M[0..23];  C = M[24 .. |M|−33];  T = M[|M|−32 .. |M|−1]
K_sub = deriveSubkey(K, N)
if not MessageDigest.isEqual(T, tag(K_sub, N, A, C)): error "Authentication failed"
P = trace C across the same rows
clear K_sub (always, in a finally block)
return P
```

### 3.9 Password mode

```
keyFromPassword(pw, salt, n) = PBKDF2WithHmacSHA256(pw, salt, n, 256 bits)
                               (empty password rejected; PBEKeySpec cleared)

encryptWithPassword(pw, A, P):
    salt = 16 random bytes
    H    = "TCP1" ‖ be32(600,000) ‖ salt                 (24 bytes)
    K    = keyFromPassword(pw, salt, 600,000)
    return H ‖ encrypt(K, H ‖ A, P);  clear K

decryptWithPassword(pw, A, M):
    require |M| ≥ 80
    H = M[0..23]; require H[0..3] = "TCP1"
    n = be32(H[4..7]); require 100,000 ≤ n ≤ 10,000,000
    K = keyFromPassword(pw, H[8..23], n)
    return decrypt(K, H ‖ A, M[24..]);  clear K
```

## 4. Analysis harness `analyse(n)`

Random source: `SplittableRandom(2026)`. Default n = 4,096. Variants: TraceCipher {13,7,17,11, round constant}, ChaCha rotations {16,12,8,7, no round constant}, and for test 4 only, TraceCipher without round constant. Controlled input bits: the 128 bits of words 12–15.

**Detection threshold.** τ(n, m) = √(2 ln(2m / 0.001)) / √n, with m = 128 × 512 = 65,536 bit pairs. For a random function, a single measured bias has standard deviation 1/√n, and the largest of m such values exceeds τ with probability about 0.001. At n = 4,096, τ = 0.096.

| Test | Rounds | Procedure | Reported value |
|---|---|---|---|
| 1. Diffusion | 1–8 | For each of 512 input bits, 64 random states; OR the output differences together | Fraction of the 512 × 512 dependency pairs that are set |
| 2. Differential | 1–7 | For each controlled bit, n random states and their copies with that bit flipped; count each output bit's flips | Largest \|2·count/n − 1\| |
| 3. Linear | 1–7 | Words 0–11 fixed at random once; words 12–15 random per sample; count agreements between each controlled bit and each output bit | Largest \|2·agree/n − 1\| |
| 4. Rotational | 1–6 | 8n random states x and x' = each word ⋘ 1; compare permute(x) ⋘ 1 with permute(x') | Mean fraction of matching bits; number of pairs matching in all 512 bits |

Tests 2 and 3 report "detected" when the value exceeds τ, with an estimated data requirement of 1/value², shown as 2^k for values of 10 or more.

**Summary.** L = the highest round count at which test 2 or 3 detects a bias. Printed: L for each variant, ROUNDS − L, and the estimated margin ROUNDS − L − (7 − L_ChaCha), where 7 is the round count reached by the best published attacks on ChaCha.

### Reference results (n = 4,096, seed 2026)

| | TraceCipher | ChaCha rotations |
|---|---|---|
| Full diffusion | round 3 | round 3 |
| Differential, last detected | round 3, bias 0.129 | round 3, bias 0.214 |
| Linear, last detected | round 1, 0.986 | round 1, 0.946 |
| Rotational, round 1 | 69.73% (no round constant: 76.36%) | — |
| Estimated margin | about 17 rounds | — |

Run time on the test machine: about 6 s.

## 5. Command-line behaviour

| Command | Behaviour |
|---|---|
| `demo` | Runs the nine demonstration sections |
| `analyse [n]` | Runs the harness; n must be at least 64 (`analyze` is also accepted) |
| `keygen f` | Writes 32 random bytes as hex to f; refuses to overwrite an existing file |
| `encrypt k in out [a]` / `decrypt …` | k is a key file or `-p`; a is UTF-8 associated data |

With `-p`, the password is read through `System.console().readPassword` (twice when encrypting; it must match). Without a console, the first line of standard input is read and a notice goes to standard error. Security errors print `Error: …` and exit with status 1.

## 6. Test record (31 December 2026, OpenJDK 21)

| Check | Result |
|---|---|
| Trace vs XOR; trace vs branch-free (65,536 pairs each) | 0 mismatches |
| Round trips: plain, with associated data, password (API and CLI) | Pass |
| Rejections: flipped bit, wrong key, altered / missing associated data, moved boundary, wrong password, altered salt, wrong CLI associated data | All rejected |
| File sizes for a 14-byte input | 70 bytes (key file), 94 bytes (password) |
| Key / nonce avalanche | 49.96% / 49.98% |
| Bit balance, 10,240,000 bits | 50.02% ones |
| PBKDF2 derivation time | about 0.3 s |
