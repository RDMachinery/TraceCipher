import java.io.BufferedReader;
import java.io.Console;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.SplittableRandom;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * TraceCipher - an authenticated stream cipher built around the two-row trace transform.
 *
 * How it works:
 *   1. A secret 256-bit key and a fresh 192-bit nonce seed a ChaCha-style keystream generator,
 *      which produces the "random row" 64 bytes at a time. The first 128 nonce bits derive a
 *      per-message subkey (as in XChaCha20); the last 64 go into the block function.
 *   2. Each data bit is traced across the random row and its inverse: the path goes to
 *      whichever row holds the data bit in that column. The path (top = 0, bottom = 1)
 *      is the ciphertext. Decryption traces the ciphertext across the same rows.
 *      The encryption path uses the branch-free form of the trace, which is proved equal
 *      to the branching form for every pair of bytes.
 *   3. An HMAC-SHA256 tag over the nonce, the associated data, the ciphertext and both of
 *      their lengths detects any tampering.
 *   4. Optionally, the key is derived from a password with PBKDF2-HMAC-SHA256.
 *
 * Differences from ChaCha20: its own constants ("two rows, trace!"), different rotation
 * amounts in the mixing function (13, 7, 17, 11), a per-round constant injected into the
 * state, 24 rounds instead of 20, an XChaCha-style 192-bit nonce with a 64-bit block counter,
 * and HMAC-SHA256 instead of Poly1305.
 *
 * EDUCATIONAL ONLY. The keystream generator has not been analysed by cryptographers, so
 * it must not be trusted with real secrets. Use ChaCha20-Poly1305 or AES-GCM for that.
 *
 * Usage (Java 17+):
 *   java TraceCipher.java demo
 *   java TraceCipher.java analyse [samples]
 *   java TraceCipher.java keygen  <keyfile>
 *   java TraceCipher.java encrypt <keyfile | -p> <input> <output> [associated-data]
 *   java TraceCipher.java decrypt <keyfile | -p> <input> <output> [associated-data]
 *
 * Author: Mario Gianota
 */
public class TraceCipher {

    public static final int KEY_BYTES = 32;
    public static final int NONCE_BYTES = 24;      // 192 bits
    public static final int TAG_BYTES = 32;
    private static final int BLOCK_BYTES = 64;
    public static final int ROUNDS = 24;           // 12 double rounds
    private static final int[] ROTATIONS = {13, 7, 17, 11};
    private static final int[] CHACHA_ROTATIONS = {16, 12, 8, 7};
    private static final int ROUND_CONSTANT = 0x9E3779B9;
    private static final int[] CONSTANTS =
            littleEndianWords("two rows, trace!".getBytes(StandardCharsets.US_ASCII));
    private static final SecureRandom RNG = new SecureRandom();

    // Password-based keys
    private static final byte[] PASSWORD_MAGIC = "TCP1".getBytes(StandardCharsets.US_ASCII);
    public static final int SALT_BYTES = 16;
    public static final int PBKDF2_ITERATIONS = 600_000;
    private static final int MIN_ITERATIONS = 100_000;
    private static final int MAX_ITERATIONS = 10_000_000;
    private static final int PASSWORD_HEADER_BYTES = 4 + 4 + SALT_BYTES;

    // =====================================================================
    // 1. The two-row trace transform
    // =====================================================================

    /** Traces one column: returns 0 if the data bit is found on the top row, 1 if on the bottom. */
    static int traceBit(int dataBit, int rowBit) {
        int top = rowBit;
        int bottom = 1 - rowBit;          // the inverted row
        if (dataBit == top) return 0;
        if (dataBit == bottom) return 1;
        throw new IllegalArgumentException("bits must be 0 or 1");
    }

    /** Traces eight columns at once, most significant bit first (the visual, branching form). */
    static int traceByte(int data, int row) {
        int out = 0;
        for (int i = 7; i >= 0; i--) {
            out = (out << 1) | traceBit((data >>> i) & 1, (row >>> i) & 1);
        }
        return out;
    }

    /**
     * The same trace with no branches: the path is on the bottom row exactly when the data bit
     * differs from the row bit, so all eight columns are traced at once by XOR. Its running
     * time does not depend on the data. The demo checks it against traceByte for all 65,536
     * pairs of bytes.
     */
    static int traceByteBranchFree(int data, int row) {
        return (data ^ row) & 0xFF;
    }

    /** Draws the traced path for one byte using - for the top row and _ for the bottom. */
    static String drawPath(int data, int row) {
        StringBuilder sb = new StringBuilder();
        int previous = -1;
        for (int i = 7; i >= 0; i--) {
            int level = traceBit((data >>> i) & 1, (row >>> i) & 1);
            if (previous == 1 && level == 0) sb.append("/ ");
            if (previous == 0 && level == 1) sb.append("\\ ");
            sb.append(level == 0 ? "- " : "_ ");
            previous = level;
        }
        return sb.toString().trim();
    }

    // =====================================================================
    // 2. The keystream generator (produces the random rows)
    // =====================================================================

    private static void mix(int[] x, int[] rot, int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], rot[0]);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], rot[1]);
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], rot[2]);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], rot[3]);
    }

    /**
     * The permutation. Even-numbered rounds are column rounds, odd-numbered rounds diagonal
     * rounds. Before each column round (that is, before each double round) the round constant
     * 0x9E3779B9 * (double-round number + 1) is XORed into word 0.
     * The cipher always calls this with 24 rounds, its own rotations and the round constant;
     * the analysis harness calls it with fewer rounds and other settings.
     */
    static void permute(int[] x, int rounds, int[] rot, boolean roundConstant) {
        for (int r = 0; r < rounds; r++) {
            if ((r & 1) == 0) {
                if (roundConstant) x[0] ^= ROUND_CONSTANT * (r / 2 + 1);
                mix(x, rot, 0, 4, 8, 12); mix(x, rot, 1, 5, 9, 13);    // columns
                mix(x, rot, 2, 6, 10, 14); mix(x, rot, 3, 7, 11, 15);
            } else {
                mix(x, rot, 0, 5, 10, 15); mix(x, rot, 1, 6, 11, 12);  // diagonals
                mix(x, rot, 2, 7, 8, 13); mix(x, rot, 3, 4, 9, 14);
            }
        }
    }

    private static void permute(int[] x) {
        permute(x, ROUNDS, ROTATIONS, true);
    }

    /**
     * Derives a 256-bit per-message subkey from the key and the first 128 bits of the
     * 192-bit nonce (the same construction as HChaCha in XChaCha20). The permutation is run
     * without the feed-forward, and words 0-3 and 12-15 are taken as the subkey.
     */
    static byte[] deriveSubkey(byte[] key, byte[] nonce) {
        int[] x = new int[16];
        System.arraycopy(CONSTANTS, 0, x, 0, 4);
        System.arraycopy(littleEndianWords(key), 0, x, 4, 8);
        System.arraycopy(littleEndianWords(Arrays.copyOf(nonce, 16)), 0, x, 12, 4);
        permute(x);
        byte[] sub = new byte[KEY_BYTES];
        int[] pick = {0, 1, 2, 3, 12, 13, 14, 15};
        for (int i = 0; i < 8; i++) putWord(sub, 4 * i, x[pick[i]]);
        return sub;
    }

    /** The last 64 bits of the 192-bit nonce, used inside the block function. */
    static byte[] innerNonce(byte[] nonce) {
        return Arrays.copyOfRange(nonce, 16, NONCE_BYTES);
    }

    /** One random row for a full 192-bit nonce: subkey derivation, then the block function. */
    static byte[] row(byte[] key, byte[] nonce, long counter) {
        return keystreamBlock(deriveSubkey(key, nonce), innerNonce(nonce), counter);
    }

    /** Generates one 64-byte random row from a (sub)key, a 64-bit nonce and the block number. */
    static byte[] keystreamBlock(byte[] key, byte[] nonce, long counter) {
        int[] state = new int[16];
        System.arraycopy(CONSTANTS, 0, state, 0, 4);
        System.arraycopy(littleEndianWords(key), 0, state, 4, 8);
        state[12] = (int) counter;
        state[13] = (int) (counter >>> 32);
        int[] n = littleEndianWords(nonce);
        state[14] = n[0];
        state[15] = n[1];

        int[] x = state.clone();
        permute(x);

        byte[] out = new byte[BLOCK_BYTES];
        for (int i = 0; i < 16; i++) {
            putWord(out, 4 * i, x[i] + state[i]);  // feed-forward makes it one-way
        }
        return out;
    }

    // =====================================================================
    // 3. Encryption and decryption
    // =====================================================================

    /** Traces every byte of the input across successive random rows (branch-free form). */
    static byte[] traceStream(byte[] subkey, byte[] innerNonce, long firstCounter, byte[] in) {
        byte[] out = new byte[in.length];
        long counter = firstCounter;
        for (int off = 0; off < in.length; off += BLOCK_BYTES) {
            byte[] row = keystreamBlock(subkey, innerNonce, counter++);
            int n = Math.min(BLOCK_BYTES, in.length - off);
            for (int i = 0; i < n; i++) {
                out[off + i] = (byte) traceByteBranchFree(in[off + i] & 0xFF, row[i] & 0xFF);
            }
        }
        return out;
    }

    /**
     * Block 0 of the keystream is reserved for the authentication key. The tag covers
     * nonce || associated data || ciphertext || len(associated data) || len(ciphertext),
     * with both lengths as 64-bit little-endian byte counts, so the boundary between the
     * associated data and the ciphertext cannot be moved.
     */
    private static byte[] tag(byte[] subkey, byte[] nonce, byte[] aad, byte[] ciphertext)
            throws GeneralSecurityException {
        byte[] macKey = Arrays.copyOf(keystreamBlock(subkey, innerNonce(nonce), 0), 32);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        Arrays.fill(macKey, (byte) 0);
        mac.update(nonce);
        mac.update(aad);
        mac.update(ciphertext);
        mac.update(le64(aad.length));
        mac.update(le64(ciphertext.length));
        return mac.doFinal();
    }

    public static byte[] encrypt(byte[] key, byte[] plaintext) throws GeneralSecurityException {
        return encrypt(key, new byte[0], plaintext);
    }

    /**
     * Returns nonce || ciphertext || tag. The associated data is authenticated but not
     * encrypted and not included in the output: the receiver must supply the same bytes.
     */
    public static byte[] encrypt(byte[] key, byte[] aad, byte[] plaintext) throws GeneralSecurityException {
        checkKey(key);
        if (aad == null) aad = new byte[0];
        byte[] nonce = new byte[NONCE_BYTES];
        RNG.nextBytes(nonce);
        byte[] subkey = deriveSubkey(key, nonce);
        byte[] ciphertext = traceStream(subkey, innerNonce(nonce), 1, plaintext);
        byte[] t = tag(subkey, nonce, aad, ciphertext);
        Arrays.fill(subkey, (byte) 0);
        return concat(nonce, ciphertext, t);
    }

    public static byte[] decrypt(byte[] key, byte[] message) throws GeneralSecurityException {
        return decrypt(key, new byte[0], message);
    }

    public static byte[] decrypt(byte[] key, byte[] aad, byte[] message) throws GeneralSecurityException {
        checkKey(key);
        if (aad == null) aad = new byte[0];
        if (message.length < NONCE_BYTES + TAG_BYTES) {
            throw new GeneralSecurityException("Message is too short to be valid");
        }
        byte[] nonce = Arrays.copyOfRange(message, 0, NONCE_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(message, NONCE_BYTES, message.length - TAG_BYTES);
        byte[] t = Arrays.copyOfRange(message, message.length - TAG_BYTES, message.length);
        byte[] subkey = deriveSubkey(key, nonce);
        try {
            if (!MessageDigest.isEqual(t, tag(subkey, nonce, aad, ciphertext))) {
                throw new GeneralSecurityException(
                        "Authentication failed: wrong key, wrong associated data, or the message has been altered");
            }
            return traceStream(subkey, innerNonce(nonce), 1, ciphertext);
        } finally {
            Arrays.fill(subkey, (byte) 0);
        }
    }

    // =====================================================================
    // 4. Password-based keys (PBKDF2-HMAC-SHA256)
    // =====================================================================

    /** Derives a 256-bit key from a password with PBKDF2-HMAC-SHA256. */
    static byte[] keyFromPassword(char[] password, byte[] salt, int iterations) throws GeneralSecurityException {
        if (password == null || password.length == 0) {
            throw new GeneralSecurityException("Password must not be empty");
        }
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, KEY_BYTES * 8);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * Returns header || nonce || ciphertext || tag, where header = "TCP1" || iterations
     * (32-bit big-endian) || salt (16 bytes). The header is authenticated as the first part
     * of the associated data, so the salt and iteration count cannot be altered unnoticed.
     */
    public static byte[] encryptWithPassword(char[] password, byte[] aad, byte[] plaintext)
            throws GeneralSecurityException {
        if (aad == null) aad = new byte[0];
        byte[] salt = new byte[SALT_BYTES];
        RNG.nextBytes(salt);
        byte[] header = passwordHeader(PBKDF2_ITERATIONS, salt);
        byte[] key = keyFromPassword(password, salt, PBKDF2_ITERATIONS);
        try {
            return concat(header, encrypt(key, concat(header, aad), plaintext));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    public static byte[] decryptWithPassword(char[] password, byte[] aad, byte[] message)
            throws GeneralSecurityException {
        if (aad == null) aad = new byte[0];
        if (message.length < PASSWORD_HEADER_BYTES + NONCE_BYTES + TAG_BYTES) {
            throw new GeneralSecurityException("Message is too short to be a password-encrypted file");
        }
        byte[] header = Arrays.copyOf(message, PASSWORD_HEADER_BYTES);
        if (!Arrays.equals(Arrays.copyOf(header, 4), PASSWORD_MAGIC)) {
            throw new GeneralSecurityException("Not a password-encrypted TraceCipher file");
        }
        int iterations = ((header[4] & 0xFF) << 24) | ((header[5] & 0xFF) << 16)
                       | ((header[6] & 0xFF) << 8) | (header[7] & 0xFF);
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new GeneralSecurityException("Iteration count " + iterations + " is outside the allowed range");
        }
        byte[] salt = Arrays.copyOfRange(header, 8, PASSWORD_HEADER_BYTES);
        byte[] key = keyFromPassword(password, salt, iterations);
        try {
            return decrypt(key, concat(header, aad),
                    Arrays.copyOfRange(message, PASSWORD_HEADER_BYTES, message.length));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static byte[] passwordHeader(int iterations, byte[] salt) {
        byte[] h = new byte[PASSWORD_HEADER_BYTES];
        System.arraycopy(PASSWORD_MAGIC, 0, h, 0, 4);
        h[4] = (byte) (iterations >>> 24); h[5] = (byte) (iterations >>> 16);
        h[6] = (byte) (iterations >>> 8);  h[7] = (byte) iterations;
        System.arraycopy(salt, 0, h, 8, SALT_BYTES);
        return h;
    }

    // =====================================================================
    // 5. Demonstration and tests
    // =====================================================================

    static void demo() throws GeneralSecurityException {
        HexFormat hex = HexFormat.of();

        System.out.println("=== 1. The trace on the original example ===");
        int row = 0b10110010, data = 0b01101001;
        System.out.println("Random row: " + bits(row));
        System.out.println("Inverted:   " + bits(~row & 0xFF));
        System.out.println("Data:       " + bits(data));
        System.out.println("Path:       " + drawPath(data, row));
        System.out.println("Output:     " + bits(traceByte(data, row)));

        System.out.println("\n=== 2. Trace equals XOR, and the branch-free form equals the trace ===");
        int xorMismatches = 0, branchFreeMismatches = 0;
        for (int d = 0; d < 256; d++)
            for (int r = 0; r < 256; r++) {
                if (traceByte(d, r) != (d ^ r)) xorMismatches++;
                if (traceByte(d, r) != traceByteBranchFree(d, r)) branchFreeMismatches++;
            }
        System.out.println("Trace vs XOR, mismatches out of 65,536 pairs:         " + xorMismatches);
        System.out.println("Trace vs branch-free, mismatches out of 65,536 pairs: " + branchFreeMismatches);

        System.out.println("\n=== 3. Round trip ===");
        byte[] key = new byte[KEY_BYTES];
        RNG.nextBytes(key);
        String text = "Meet me by the old pier at midnight. Bring the schematics.";
        byte[] message = encrypt(key, text.getBytes(StandardCharsets.UTF_8));
        String back = new String(decrypt(key, message), StandardCharsets.UTF_8);
        System.out.println("Plaintext:  " + text);
        System.out.println("Encrypted:  " + hex.formatHex(message, 0, 32) + "...");
        System.out.println("Decrypted:  " + back);
        System.out.println("Match:      " + text.equals(back));

        System.out.println("\n=== 4. Same message twice gives different ciphertexts (fresh nonce) ===");
        byte[] again = encrypt(key, text.getBytes(StandardCharsets.UTF_8));
        System.out.println("First:      " + hex.formatHex(message, 0, 24) + "...");
        System.out.println("Second:     " + hex.formatHex(again, 0, 24) + "...");

        System.out.println("\n=== 5. Tampering is detected ===");
        byte[] tampered = message.clone();
        tampered[NONCE_BYTES] ^= 1;                // flip one ciphertext bit
        expectRejected("Flipped bit:", () -> decrypt(key, tampered));
        byte[] wrongKey = key.clone();
        wrongKey[0] ^= 1;
        expectRejected("Wrong key:  ", () -> decrypt(wrongKey, message));

        System.out.println("\n=== 6. Associated data ===");
        byte[] header = "To: harbour master | Date: 31 Dec 2026".getBytes(StandardCharsets.UTF_8);
        byte[] withAad = encrypt(key, header, text.getBytes(StandardCharsets.UTF_8));
        String aadBack = new String(decrypt(key, header, withAad), StandardCharsets.UTF_8);
        System.out.println("Header:     " + new String(header, StandardCharsets.UTF_8));
        System.out.println("Round trip: " + text.equals(aadBack));
        byte[] alteredHeader = "To: harbour master | Date: 01 Jan 2027".getBytes(StandardCharsets.UTF_8);
        expectRejected("Altered header:", () -> decrypt(key, alteredHeader, withAad));
        expectRejected("Header missing:", () -> decrypt(key, new byte[0], withAad));
        // Move the last header byte to the front of the ciphertext. Without the length fields
        // the MAC would see exactly the same bytes and accept the forgery.
        byte[] shortHeader = Arrays.copyOf(header, header.length - 1);
        byte[] forged = concat(Arrays.copyOf(withAad, NONCE_BYTES),
                new byte[] {header[header.length - 1]},
                Arrays.copyOfRange(withAad, NONCE_BYTES, withAad.length));
        expectRejected("Boundary moved:", () -> decrypt(key, shortHeader, forged));

        System.out.println("\n=== 7. Password-based key (PBKDF2-HMAC-SHA256, "
                + String.format("%,d", PBKDF2_ITERATIONS) + " iterations) ===");
        char[] password = "correct horse battery staple".toCharArray();
        long t0 = System.nanoTime();
        byte[] pwMessage = encryptWithPassword(password, header, text.getBytes(StandardCharsets.UTF_8));
        long ms = (System.nanoTime() - t0) / 1_000_000;
        String pwBack = new String(decryptWithPassword(password, header, pwMessage), StandardCharsets.UTF_8);
        System.out.println("Round trip: " + text.equals(pwBack) + "   (key derivation took about " + ms + " ms)");
        expectRejected("Wrong password:", () -> decryptWithPassword("correct horse battery stapler".toCharArray(),
                header, pwMessage));
        byte[] saltChanged = pwMessage.clone();
        saltChanged[8] ^= 1;
        expectRejected("Salt altered:  ", () -> decryptWithPassword(password, header, saltChanged));

        System.out.println("\n=== 8. Avalanche: flip one input bit, count changed row bits (ideal 50%) ===");
        avalanche("key bit", true);
        avalanche("nonce bit", false);

        System.out.println("\n=== 9. Bit balance of the random rows (ideal 50% ones) ===");
        long ones = 0, total = 0;
        byte[] nonce = new byte[NONCE_BYTES];
        byte[] subkey = deriveSubkey(key, nonce);
        for (long c = 0; c < 20_000; c++) {
            for (byte b : keystreamBlock(subkey, innerNonce(nonce), c)) ones += Integer.bitCount(b & 0xFF);
            total += BLOCK_BYTES * 8L;
        }
        System.out.printf("Ones: %.4f%% of %,d bits%n", 100.0 * ones / total, total);
        System.out.println("\nFor reduced-round cryptanalysis, run: java TraceCipher.java analyse");
    }

    private interface Attempt { void run() throws GeneralSecurityException; }

    private static void expectRejected(String label, Attempt a) {
        try {
            a.run();
            System.out.println(label + " ACCEPTED (this should not happen)");
        } catch (GeneralSecurityException e) {
            System.out.println(label + " rejected");
        }
    }

    private static void avalanche(String label, boolean flipKey) {
        int trials = 2000, min = Integer.MAX_VALUE, max = 0;
        long sum = 0;
        for (int t = 0; t < trials; t++) {
            byte[] key = new byte[KEY_BYTES], nonce = new byte[NONCE_BYTES];
            RNG.nextBytes(key);
            RNG.nextBytes(nonce);
            byte[] key2 = key.clone(), nonce2 = nonce.clone();
            if (flipKey) {
                int bit = RNG.nextInt(KEY_BYTES * 8);
                key2[bit / 8] ^= (byte) (1 << (bit % 8));
            } else {
                int bit = RNG.nextInt(NONCE_BYTES * 8);
                nonce2[bit / 8] ^= (byte) (1 << (bit % 8));
            }
            byte[] a = row(key, nonce, 1), b = row(key2, nonce2, 1);
            int diff = 0;
            for (int i = 0; i < BLOCK_BYTES; i++) diff += Integer.bitCount((a[i] ^ b[i]) & 0xFF);
            sum += diff;
            min = Math.min(min, diff);
            max = Math.max(max, diff);
        }
        System.out.printf("Flip one %-11s average %.2f%% changed (min %d, max %d of 512 bits)%n",
                label + ":", 100.0 * sum / (trials * 512.0), min, max);
    }

    // =====================================================================
    // 6. Analysis harness: reduced-round tests, TraceCipher against ChaCha
    // =====================================================================

    private record Variant(String name, int[] rot, boolean roundConstant) {}

    private static final Variant TRACE = new Variant("TraceCipher", ROTATIONS, true);
    private static final Variant CHACHA = new Variant("ChaCha rotations", CHACHA_ROTATIONS, false);
    private static final Variant TRACE_NO_RC = new Variant("Trace, no round const", ROTATIONS, false);

    /** Number of input bits the attacker controls: words 12-15 (counter and inner nonce). */
    private static final int CONTROLLED_BITS = 128;

    static void analyse(int samples) {
        SplittableRandom rng = new SplittableRandom(2026);
        Variant[] pair = {TRACE, CHACHA};
        int maxRounds = 8;
        long start = System.nanoTime();

        System.out.println("TraceCipher analysis harness");
        System.out.println("Each test runs reduced-round versions of the permutation on random states,");
        System.out.println("with TraceCipher's settings and, for comparison, ChaCha's rotations (16,12,8,7).");
        System.out.printf("Samples per measurement: %,d.  Random seed: 2026 (results are repeatable).%n", samples);
        double threshold = detectionThreshold(samples, CONTROLLED_BITS * 512);
        System.out.printf("A bias is reported as detected when it exceeds %.3f, which a truly random%n", threshold);
        System.out.println("function would exceed by chance in only about 1 run in 1,000.");

        System.out.println("\n--- Test 1. Diffusion ---");
        System.out.println("Fraction of (input bit, output bit) pairs where flipping the input bit ever");
        System.out.println("changes the output bit (64 trials per input bit, all 512 input bits). 100%");
        System.out.println("means every output bit depends on every input bit.");
        header(pair);
        int[] fullAt = {-1, -1};
        for (int r = 1; r <= maxRounds; r++) {
            StringBuilder line = new StringBuilder(String.format("  %2d    ", r));
            for (int v = 0; v < pair.length; v++) {
                double f = dependency(pair[v], r, 64, rng);
                if (f == 1.0 && fullAt[v] < 0) fullAt[v] = r;
                line.append(String.format("%-24s", String.format("%.2f%%", 100 * f)));
            }
            System.out.println(line);
        }
        System.out.printf("Full diffusion reached at round %d (TraceCipher) and %d (ChaCha rotations).%n",
                fullAt[0], fullAt[1]);

        System.out.println("\n--- Test 2. Best single-bit differential ---");
        System.out.println("Flip one bit of the counter or nonce words (128 bits the attacker controls) and");
        System.out.println("look for any state bit whose change is biased after r rounds. Shown as the");
        System.out.println("bias e (0 = none, 1 = certain) and the data needed to see it, about 1/e^2 pairs.");
        header(pair);
        int[] lastDiff = {0, 0};
        for (int r = 1; r <= 7; r++) {
            StringBuilder line = new StringBuilder(String.format("  %2d    ", r));
            for (int v = 0; v < pair.length; v++) {
                double e = bestDifferential(pair[v], r, samples, rng);
                boolean hit = e > threshold;
                if (hit) lastDiff[v] = r;
                line.append(String.format("%-24s", cell(e, hit, "pairs")));
            }
            System.out.println(line);
        }

        System.out.println("\n--- Test 3. Best single-bit linear correlation ---");
        System.out.println("With the key fixed and unknown, vary the counter and nonce, and look for any");
        System.out.println("counter or nonce bit that agrees with any state bit after r rounds more or less");
        System.out.println("often than half the time. Shown as the correlation c.");
        header(pair);
        int[] lastLin = {0, 0};
        for (int r = 1; r <= 7; r++) {
            StringBuilder line = new StringBuilder(String.format("  %2d    ", r));
            for (int v = 0; v < pair.length; v++) {
                double c = bestLinear(pair[v], r, samples, rng);
                boolean hit = c > threshold;
                if (hit) lastLin[v] = r;
                line.append(String.format("%-24s", cell(c, hit, "samples")));
            }
            System.out.println(line);
        }

        System.out.println("\n--- Test 4. Rotational pairs ---");
        System.out.println("Rotate every word of a state left by one bit. Without a round constant, ARX");
        System.out.println("operations tend to keep such pairs rotated. Shown: percentage of output bits");
        System.out.println("that still match the rotated relation (ideal 50%), then pairs kept exactly.");
        Variant[] rotPair = {TRACE, TRACE_NO_RC};
        header(rotPair);
        int rotSamples = Math.max(samples * 8, 1);
        for (int r = 1; r <= 6; r++) {
            StringBuilder line = new StringBuilder(String.format("  %2d    ", r));
            for (Variant v : rotPair) {
                double[] m = rotational(v, r, rotSamples, rng);
                line.append(String.format("%-24s", String.format("%.2f%%, %d kept", 100 * m[0], (long) m[1])));
            }
            System.out.println(line);
        }
        System.out.printf("(%,d pairs per round count.)%n", rotSamples);

        int lastTrace = Math.max(lastDiff[0], lastLin[0]);
        int lastChaCha = Math.max(lastDiff[1], lastLin[1]);
        System.out.println("\n--- Summary ---");
        System.out.printf("Highest round count with a detected bias: TraceCipher %d, ChaCha rotations %d.%n",
                lastTrace, lastChaCha);
        System.out.printf("TraceCipher uses %d rounds, %d more than the last round with a detected bias.%n",
                ROUNDS, ROUNDS - lastTrace);
        System.out.printf("The best published attacks on ChaCha reach 7 of its 20 rounds, %d more than these%n",
                7 - lastChaCha);
        System.out.println("tests detect, by combining differentials with linear approximations and");
        System.out.println("probabilistic neutral bits. Allowing the same extra reach for TraceCipher still");
        System.out.printf("leaves a margin of about %d rounds. These tests find gross weaknesses;%n",
                ROUNDS - lastTrace - (7 - lastChaCha));
        System.out.println("passing them is not evidence of security.");
        System.out.printf("Run time: %.1f s%n", (System.nanoTime() - start) / 1e9);
    }

    private static void header(Variant[] vs) {
        StringBuilder sb = new StringBuilder("rounds  ");
        for (Variant v : vs) sb.append(String.format("%-24s", v.name()));
        System.out.println(sb);
    }

    private static String cell(double e, boolean hit, String unit) {
        if (!hit) return String.format("%.3f  not detected", e);
        double data = 1 / (e * e);
        return String.format("%.3f  ~%s %s", e, data < 10 ? String.format("%.0f", Math.max(1, data))
                : String.format("2^%.1f", Math.log(data) / Math.log(2)), unit);
    }

    /**
     * For a random function, a measured bias of a single bit over n samples has standard
     * deviation 1/sqrt(n). Taking the largest of m such measurements, the value below is
     * exceeded by chance with probability about 0.001.
     */
    static double detectionThreshold(int n, int m) {
        return Math.sqrt(2 * Math.log(2.0 * m / 0.001)) / Math.sqrt(n);
    }

    private static int[] randomState(SplittableRandom rng) {
        int[] x = new int[16];
        for (int i = 0; i < 16; i++) x[i] = rng.nextInt();
        return x;
    }

    static double dependency(Variant v, int rounds, int trials, SplittableRandom rng) {
        long dependent = 0;
        for (int ib = 0; ib < 512; ib++) {
            int[] dep = new int[16];
            for (int t = 0; t < trials; t++) {
                int[] x = randomState(rng), y = x.clone();
                y[ib >>> 5] ^= 1 << (ib & 31);
                permute(x, rounds, v.rot(), v.roundConstant());
                permute(y, rounds, v.rot(), v.roundConstant());
                for (int w = 0; w < 16; w++) dep[w] |= x[w] ^ y[w];
            }
            for (int w = 0; w < 16; w++) dependent += Integer.bitCount(dep[w]);
        }
        return dependent / (512.0 * 512.0);
    }

    static double bestDifferential(Variant v, int rounds, int n, SplittableRandom rng) {
        double best = 0;
        int[] count = new int[512];
        for (int ib = 0; ib < CONTROLLED_BITS; ib++) {
            Arrays.fill(count, 0);
            for (int t = 0; t < n; t++) {
                int[] x = randomState(rng), y = x.clone();
                y[12 + (ib >>> 5)] ^= 1 << (ib & 31);
                permute(x, rounds, v.rot(), v.roundConstant());
                permute(y, rounds, v.rot(), v.roundConstant());
                for (int w = 0; w < 16; w++) {
                    int d = x[w] ^ y[w];
                    while (d != 0) { count[(w << 5) + Integer.numberOfTrailingZeros(d)]++; d &= d - 1; }
                }
            }
            for (int o = 0; o < 512; o++) best = Math.max(best, Math.abs(2.0 * count[o] / n - 1));
        }
        return best;
    }

    /**
     * Models the real setting: words 0-11 (constants and key) are fixed but unknown, chosen
     * at random once; words 12-15 (counter and nonce) vary from sample to sample.
     */
    static double bestLinear(Variant v, int rounds, int n, SplittableRandom rng) {
        int[][] agree = new int[CONTROLLED_BITS][512];
        int[] fixed = randomState(rng);
        for (int t = 0; t < n; t++) {
            int[] x = fixed.clone();
            for (int i = 12; i < 16; i++) x[i] = rng.nextInt();
            int[] y = x.clone();
            permute(y, rounds, v.rot(), v.roundConstant());
            for (int ib = 0; ib < CONTROLLED_BITS; ib++) {
                int mask = -((x[12 + (ib >>> 5)] >>> (ib & 31)) & 1);
                int[] a = agree[ib];
                for (int w = 0; w < 16; w++) {
                    int same = ~(y[w] ^ mask);
                    while (same != 0) { a[(w << 5) + Integer.numberOfTrailingZeros(same)]++; same &= same - 1; }
                }
            }
        }
        double best = 0;
        for (int[] a : agree)
            for (int o = 0; o < 512; o++) best = Math.max(best, Math.abs(2.0 * a[o] / n - 1));
        return best;
    }

    static double[] rotational(Variant v, int rounds, int n, SplittableRandom rng) {
        long matching = 0, kept = 0;
        for (int t = 0; t < n; t++) {
            int[] x = randomState(rng), y = new int[16];
            for (int i = 0; i < 16; i++) y[i] = Integer.rotateLeft(x[i], 1);
            permute(x, rounds, v.rot(), v.roundConstant());
            permute(y, rounds, v.rot(), v.roundConstant());
            int same = 0;
            for (int i = 0; i < 16; i++) same += 32 - Integer.bitCount(Integer.rotateLeft(x[i], 1) ^ y[i]);
            matching += same;
            if (same == 512) kept++;
        }
        return new double[] {matching / (512.0 * n), kept};
    }

    // =====================================================================
    // 7. Command line and helpers
    // =====================================================================

    public static void main(String[] args) throws Exception {
        if (args.length == 0) { usage(); return; }
        try {
            switch (args[0]) {
                case "demo" -> demo();
                case "analyse", "analyze" -> {
                    int samples = args.length > 1 ? Integer.parseInt(args[1]) : 4096;
                    if (samples < 64) { System.out.println("Use at least 64 samples."); return; }
                    analyse(samples);
                }
                case "keygen" -> {
                    if (args.length != 2) { usage(); return; }
                    byte[] key = new byte[KEY_BYTES];
                    RNG.nextBytes(key);
                    Files.writeString(Path.of(args[1]), HexFormat.of().formatHex(key) + "\n",
                            StandardOpenOption.CREATE_NEW);
                    System.out.println("New key written to " + args[1] + ". Keep it secret.");
                }
                case "encrypt", "decrypt" -> {
                    if (args.length != 4 && args.length != 5) { usage(); return; }
                    boolean enc = args[0].equals("encrypt");
                    byte[] aad = args.length == 5 ? args[4].getBytes(StandardCharsets.UTF_8) : new byte[0];
                    byte[] in = Files.readAllBytes(Path.of(args[2]));
                    byte[] out;
                    if (args[1].equals("-p")) {
                        char[] pw = readPassword(enc);
                        try {
                            out = enc ? encryptWithPassword(pw, aad, in) : decryptWithPassword(pw, aad, in);
                        } finally {
                            Arrays.fill(pw, '\0');
                        }
                    } else {
                        byte[] key = readKey(args[1]);
                        out = enc ? encrypt(key, aad, in) : decrypt(key, aad, in);
                        Arrays.fill(key, (byte) 0);
                    }
                    Files.write(Path.of(args[3]), out);
                    System.out.println((enc ? "Encrypted " : "Decrypted ") + args[2] + " -> " + args[3]);
                }
                default -> usage();
            }
        } catch (GeneralSecurityException e) {
            System.err.println("Error: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void usage() {
        System.out.println("""
                TraceCipher - educational stream cipher using the two-row trace transform

                  java TraceCipher.java demo
                  java TraceCipher.java analyse [samples]
                  java TraceCipher.java keygen  <keyfile>
                  java TraceCipher.java encrypt <keyfile | -p> <input> <output> [associated-data]
                  java TraceCipher.java decrypt <keyfile | -p> <input> <output> [associated-data]

                  -p asks for a password instead of a key file (PBKDF2-HMAC-SHA256).
                  associated-data is text that is authenticated but not encrypted; the same
                  text must be given to decrypt.
                """);
    }

    /** Reads a password from the terminal without echo; asks twice when encrypting. */
    private static char[] readPassword(boolean confirm) throws Exception {
        Console console = System.console();
        char[] pw;
        if (console != null) {
            pw = console.readPassword("Password: ");
            if (pw == null) throw new GeneralSecurityException("No password given");
            if (confirm) {
                char[] again = console.readPassword("Repeat password: ");
                boolean same = again != null && Arrays.equals(pw, again);
                if (again != null) Arrays.fill(again, '\0');
                if (!same) {
                    Arrays.fill(pw, '\0');
                    throw new GeneralSecurityException("The passwords do not match");
                }
            }
        } else {
            System.err.println("No terminal: reading the password from the first line of standard input.");
            String line = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
            if (line == null) throw new GeneralSecurityException("No password given");
            pw = line.toCharArray();
        }
        if (pw.length == 0) throw new GeneralSecurityException("Password must not be empty");
        return pw;
    }

    private static byte[] readKey(String file) throws Exception {
        byte[] key = HexFormat.of().parseHex(Files.readString(Path.of(file)).trim());
        checkKey(key);
        return key;
    }

    private static void checkKey(byte[] key) throws GeneralSecurityException {
        if (key == null || key.length != KEY_BYTES) {
            throw new GeneralSecurityException("Key must be exactly " + KEY_BYTES + " bytes");
        }
    }

    private static int[] littleEndianWords(byte[] b) {
        int[] w = new int[b.length / 4];
        for (int i = 0; i < w.length; i++) {
            w[i] = (b[4 * i] & 0xFF) | (b[4 * i + 1] & 0xFF) << 8
                 | (b[4 * i + 2] & 0xFF) << 16 | (b[4 * i + 3] & 0xFF) << 24;
        }
        return w;
    }

    private static void putWord(byte[] b, int off, int w) {
        b[off]     = (byte) w;
        b[off + 1] = (byte) (w >>> 8);
        b[off + 2] = (byte) (w >>> 16);
        b[off + 3] = (byte) (w >>> 24);
    }

    private static byte[] le64(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) b[i] = (byte) (v >>> (8 * i));
        return b;
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int off = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, out, off, p.length); off += p.length; }
        return out;
    }

    private static String bits(int v) {
        StringBuilder sb = new StringBuilder();
        for (int i = 7; i >= 0; i--) sb.append((v >>> i) & 1).append(' ');
        return sb.toString().trim();
    }
}
