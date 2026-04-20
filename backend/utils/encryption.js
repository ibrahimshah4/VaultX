    // ============================================================
    // VaultX — backend/utils/encryption.js
    //
    // This file handles AES-256-CBC encryption and decryption.
    // It is used to encrypt passwords before saving to the database
    // and decrypt them when the user wants to view them.
    //
    // WHAT IS AES-256-CBC?
    //   AES    = Advanced Encryption Standard
    //   256    = 256-bit key length (very strong)
    //   CBC    = Cipher Block Chaining (encryption mode)
    //
    // This is the same standard used by:
    //   - The US military and government
    //   - Banks and financial institutions
    //   - Apple, Google, WhatsApp
    //
    // HOW IT WORKS:
    //   1. Take plain text: "mypassword"
    //   2. Generate random IV (Initialization Vector) for each encryption
    //   3. Combine key + IV to encrypt → produces cipher text
    //   4. Store: IV + encrypted text together
    //   5. To decrypt: use same key + stored IV → recover plain text
    //
    // WHY IV (Initialization Vector)?
    //   Without IV, the same password always produces the same
    //   encrypted output — attackers can spot patterns.
    //   With a random IV each time, even identical passwords
    //   produce completely different encrypted strings.
    //   Example:
    //     encrypt("hello") → "a3f8c2..."
    //     encrypt("hello") → "9d2e71..."  ← different every time!
    // ============================================================

    const crypto = require('crypto'); // Built-in Node.js crypto module — no install needed

    // ============================================================
    // CONFIGURATION
    // ============================================================
    // AES-256 requires exactly a 32-byte key.
    // We read from .env and ensure it's exactly 32 bytes.
    // crypto.scryptSync derives a proper 32-byte key from any string.
    const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'vaultx_32char_secret_key_here!!';
    const ALGORITHM      = 'aes-256-cbc';

    // Derive a proper 32-byte key using scrypt
    // scrypt is a key derivation function — converts any string to exact key size
    const KEY = crypto.scryptSync(ENCRYPTION_KEY, 'vaultx_salt', 32);

    // ============================================================
    // ENCRYPT FUNCTION
    // ============================================================
    // Takes plain text and returns encrypted string.
    // The returned string contains the IV + encrypted data,
    // separated by a colon, both in hex format.
    //
    // Format: "iv_hex:encrypted_hex"
    // Example: "a3f8c2d1e4b7...:9d2e71f3c5a8..."
    // ============================================================
    function encrypt(text) {
    if (!text) return null;

    try {
        // Generate a random 16-byte IV for this specific encryption
        // Every encryption gets a DIFFERENT IV — this is critical for security
        const iv = crypto.randomBytes(16);

        // Create cipher with algorithm, key, and IV
        const cipher = crypto.createCipheriv(ALGORITHM, KEY, iv);

        // Encrypt the text
        // update() encrypts the main data
        // final() flushes any remaining data in the buffer
        let encrypted = cipher.update(text, 'utf8', 'hex');
        encrypted += cipher.final('hex');

        // Return IV + encrypted data together
        // We need the IV to decrypt later — it's safe to store (not secret)
        return iv.toString('hex') + ':' + encrypted;

    } catch (err) {
        console.error('Encryption error:', err.message);
        return null;
    }
    }

    // ============================================================
    // DECRYPT FUNCTION
    // ============================================================
    // Takes the encrypted string (iv:data format) and returns plain text.
    // If decryption fails for any reason, returns null safely.
    // ============================================================
    function decrypt(encryptedText) {
    if (!encryptedText) return null;

    try {
        // Split the stored string back into IV and encrypted data
        const parts = encryptedText.split(':');

        if (parts.length !== 2) return null;

        const iv        = Buffer.from(parts[0], 'hex'); // Recover the IV
        const encrypted = parts[1];                      // The actual encrypted data

        // Create decipher with same algorithm, key, and recovered IV
        const decipher = crypto.createDecipheriv(ALGORITHM, KEY, iv);

        // Decrypt
        let decrypted = decipher.update(encrypted, 'hex', 'utf8');
        decrypted += decipher.final('utf8');

        return decrypted; // The original plain text

    } catch (err) {
        // If decryption fails (wrong key, corrupted data), return null
        // Never crash the server over a decryption error
        console.error('Decryption error:', err.message);
        return null;
    }
    }

    // ============================================================
    // PASSWORD STRENGTH ANALYZER
    // ============================================================
    // Analyzes a plain text password and returns a strength rating.
    // Called before encryption when saving a new password.
    //
    // Strength levels:
    //   weak   → easy to guess, short, no variety
    //   medium → some complexity but improvable
    //   strong → long, mixed characters, hard to crack
    // ============================================================
    function analyzePasswordStrength(password) {
    if (!password) return 'weak';

    let score = 0;

    // Length scoring
    if (password.length >= 8)  score++;
    if (password.length >= 12) score++;
    if (password.length >= 16) score++;

    // Character variety scoring
    if (/[a-z]/.test(password)) score++;        // Has lowercase
    if (/[A-Z]/.test(password)) score++;        // Has uppercase
    if (/[0-9]/.test(password)) score++;        // Has numbers
    if (/[^a-zA-Z0-9]/.test(password)) score++; // Has special chars (!@#$...)

    // Penalty for common patterns
    if (/^[0-9]+$/.test(password)) score -= 2;  // Only numbers
    if (/^[a-z]+$/.test(password)) score -= 1;  // Only lowercase letters
    if (password.length < 6)       score -= 2;  // Very short

    // Convert score to label
    if (score <= 2) return 'weak';
    if (score <= 4) return 'medium';
    return 'strong';
    }

    module.exports = { encrypt, decrypt, analyzePasswordStrength };