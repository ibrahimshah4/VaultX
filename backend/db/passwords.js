    // ============================================================
    // VaultX — backend/db/passwords.js
    // Data Access Layer for the PASSWORDS table.
    //
    // IMPORTANT SECURITY NOTE:
    // Passwords are NEVER stored or retrieved as plain text here.
    // This layer only handles encrypted strings.
    // Encryption/decryption happens in the route layer BEFORE
    // calling these functions.
    //
    // Data flow for saving:
    //   User types password → route encrypts it → calls createPassword()
    //
    // Data flow for viewing:
    //   calls getPasswords() → route decrypts result → sends to frontend
    // ============================================================

    const db = require('../database');

    // ============================================================
    // CREATE A NEW PASSWORD ENTRY
    // ============================================================
    // All parameters come from the frontend form.
    // password parameter must ALREADY be encrypted before calling this.
    // ============================================================
    function createPassword(userId, { platform, site_url, username_email, password, category_id, notes, password_strength }) {
    const stmt = db.prepare(`
        INSERT INTO passwords
        (user_id, platform, site_url, username_email, password, category_id, notes, password_strength)
        VALUES
        (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const result = stmt.run(
        userId,
        platform,
        site_url       || null, // Optional fields default to null
        username_email,
        password,               // Already encrypted
        category_id    || null,
        notes          || null,
        password_strength || 'weak'
    );

    return result.lastInsertRowid;
    }

    // ============================================================
    // GET ALL PASSWORDS FOR A USER
    // ============================================================
    // We JOIN with categories to get category name and icon
    // alongside each password — saves a second query.
    //
    // SQL JOIN explained:
    //   passwords table has category_id (just a number)
    //   categories table has the actual name and icon
    //   JOIN links them together in one result
    // ============================================================
    function getPasswordsByUser(userId) {
    const stmt = db.prepare(`
        SELECT
        p.*,
        c.name  AS category_name,
        c.icon  AS category_icon,
        c.color AS category_color
        FROM passwords p
        LEFT JOIN categories c ON p.category_id = c.id
        WHERE p.user_id = ?
        ORDER BY p.updated_at DESC
    `);
    // LEFT JOIN = include the password row even if category_id is null
    return stmt.all(userId);
    }

    // ============================================================
    // GET A SINGLE PASSWORD BY ID
    // ============================================================
    // We verify user_id to ensure a user can ONLY access
    // their own passwords — never someone else's.
    // This is called "ownership check" — critical for security.
    // ============================================================
    function getPasswordById(id, userId) {
    const stmt = db.prepare(`
        SELECT p.*, c.name AS category_name, c.icon AS category_icon
        FROM passwords p
        LEFT JOIN categories c ON p.category_id = c.id
        WHERE p.id = ? AND p.user_id = ?
    `);
    return stmt.get(id, userId);
    }

    // ============================================================
    // UPDATE A PASSWORD ENTRY
    // ============================================================
    // We use updated_at = datetime('now') to auto-timestamp the edit.
    // Again, user_id check prevents editing someone else's password.
    // ============================================================
    function updatePassword(id, userId, { platform, site_url, username_email, password, category_id, notes, password_strength }) {
    const stmt = db.prepare(`
        UPDATE passwords
        SET
        platform          = ?,
        site_url          = ?,
        username_email    = ?,
        password          = ?,
        category_id       = ?,
        notes             = ?,
        password_strength = ?,
        updated_at        = datetime('now')
        WHERE id = ? AND user_id = ?
    `);

    const result = stmt.run(
        platform,
        site_url          || null,
        username_email,
        password,
        category_id       || null,
        notes             || null,
        password_strength || 'weak',
        id,
        userId
    );

    return result.changes > 0; // true = updated, false = not found
    }

    // ============================================================
    // DELETE A PASSWORD ENTRY
    // ============================================================
    // Returns true if deleted, false if not found.
    // user_id check ensures ownership.
    // ============================================================
    function deletePassword(id, userId) {
    const stmt = db.prepare(`
        DELETE FROM passwords
        WHERE id = ? AND user_id = ?
    `);
    const result = stmt.run(id, userId);
    return result.changes > 0;
    }

    // ============================================================
    // TOGGLE FAVORITE
    // ============================================================
    // SQLite stores booleans as 0 (false) or 1 (true).
    // CASE WHEN flips the current value — if 1 make it 0, if 0 make it 1.
    // ============================================================
    function toggleFavorite(id, userId) {
    const stmt = db.prepare(`
        UPDATE passwords
        SET is_favorite = CASE WHEN is_favorite = 1 THEN 0 ELSE 1 END
        WHERE id = ? AND user_id = ?
    `);
    stmt.run(id, userId);
    }

    // ============================================================
    // SEARCH PASSWORDS BY PLATFORM NAME
    // ============================================================
    // LIKE with % is SQL's wildcard search.
    // '%' || ? || '%' means "contains this text anywhere"
    // Example: searching "goo" finds "Google", "Google Drive" etc.
    // ============================================================
    function searchPasswords(userId, query) {
    const stmt = db.prepare(`
        SELECT p.*, c.name AS category_name, c.icon AS category_icon
        FROM passwords p
        LEFT JOIN categories c ON p.category_id = c.id
        WHERE p.user_id = ?
        AND (p.platform LIKE '%' || ? || '%'
        OR p.username_email LIKE '%' || ? || '%')
        ORDER BY p.platform ASC
    `);
    return stmt.all(userId, query, query);
    }

    // ============================================================
    // GET PASSWORD COUNT FOR A USER
    // ============================================================
    function getPasswordCount(userId) {
    const stmt = db.prepare(`
        SELECT COUNT(*) as count FROM passwords WHERE user_id = ?
    `);
    return stmt.get(userId).count;
    }

    // ============================================================
    // GET ALL PASSWORDS FOR ANALYSIS  (used by analysis engine)
    // ============================================================
    // Returns raw encrypted password data for pattern analysis.
    // Admin uses this to analyze patterns across all users.
    // ============================================================
    function getAllPasswordsForAnalysis(userId) {
    const stmt = db.prepare(`
        SELECT id, platform, password_strength, created_at, updated_at
        FROM passwords
        WHERE user_id = ?
    `);
    return stmt.all(userId);
    }

    module.exports = {
    createPassword,
    getPasswordsByUser,
    getPasswordById,
    updatePassword,
    deletePassword,
    toggleFavorite,
    searchPasswords,
    getPasswordCount,
    getAllPasswordsForAnalysis,
    };