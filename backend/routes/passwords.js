    // ============================================================
    // VaultX — backend/routes/passwords.js
    //
    // This file defines all password vault API endpoints:
    //   GET    /api/passwords          → Get all passwords
    //   GET    /api/passwords/search   → Search passwords
    //   GET    /api/passwords/:id      → Get one password
    //   POST   /api/passwords          → Save new password
    //   PUT    /api/passwords/:id      → Update password
    //   DELETE /api/passwords/:id      → Delete password
    //   PATCH  /api/passwords/:id/favorite → Toggle favorite
    //
    // SECURITY FLOW:
    //   Every route is protected by requireAuth middleware.
    //   User can ONLY access their OWN passwords.
    //   Passwords are encrypted before saving, decrypted before sending.
    // ============================================================

    const express = require('express');
    const router  = express.Router();

    // Import DAL functions from Phase 2
    const {
    createPassword,
    getPasswordsByUser,
    getPasswordById,
    updatePassword,
    deletePassword,
    toggleFavorite,
    searchPasswords,
    getPasswordCount,
    } = require('../db/passwords');

    const { getAllCategories }               = require('../db/categories');
    const { logAction, ACTIONS }             = require('../db/audit');
    const { requireAuth }                    = require('../middleware/auth');
    const { encrypt, decrypt, analyzePasswordStrength } = require('../utils/encryption');

    // ── Response helpers ──────────────────────────────────────────
    const ok   = (res, data, code = 200) => res.status(code).json({ status: 'success', ...data });
    const fail = (res, message, code = 400) => res.status(code).json({ status: 'error', message });

    // ============================================================
    // HELPER: Decrypt a password entry
    // ============================================================
    // Takes a raw DB row and decrypts the password field.
    // All other fields are returned as-is.
    // If decryption fails, password is returned as null (safe).
    // ============================================================
    function decryptEntry(entry) {
    if (!entry) return null;
    return {
        ...entry,
        password: decrypt(entry.password), // Decrypt for display
    };
    }

    // ============================================================
    // Apply requireAuth to ALL routes in this file
    // ============================================================
    // router.use() applies middleware to every route defined below.
    // This means EVERY endpoint here requires a valid session token.
    // We don't need to add requireAuth individually to each route.
    router.use(requireAuth);

    // ============================================================
    // GET /api/passwords
    // ============================================================
    // Returns all passwords for the logged-in user.
    // Passwords are decrypted before sending to frontend.
    // ============================================================
    router.get('/', (req, res) => {
    try {
        const entries = getPasswordsByUser(req.user.id);

        // Decrypt every entry's password field
        const decrypted = entries.map(decryptEntry);

        return ok(res, {
        count  : decrypted.length,
        entries: decrypted,
        });

    } catch (err) {
        console.error('Get passwords error:', err);
        return fail(res, 'Failed to fetch passwords.', 500);
    }
    });

    // ============================================================
    // GET /api/passwords/search?q=google
    // ============================================================
    // Searches passwords by platform name or username/email.
    // The search query comes from URL query parameter: ?q=google
    //
    // IMPORTANT: This route must be defined BEFORE /:id route
    // Otherwise Express matches "search" as an :id parameter
    // ============================================================
    router.get('/search', (req, res) => {
    try {
        const query = req.query.q;

        if (!query || query.trim().length === 0) {
        return fail(res, 'Search query is required. Use ?q=yourquery');
        }

        const results = searchPasswords(req.user.id, query.trim());
        const decrypted = results.map(decryptEntry);

        return ok(res, {
        query,
        count  : decrypted.length,
        entries: decrypted,
        });

    } catch (err) {
        console.error('Search error:', err);
        return fail(res, 'Search failed.', 500);
    }
    });

    // ============================================================
    // GET /api/passwords/:id
    // ============================================================
    // Returns one specific password entry by its ID.
    // The :id is a route parameter — Express extracts it from URL.
    // Example: GET /api/passwords/5 → req.params.id = "5"
    // ============================================================
    router.get('/:id', (req, res) => {
    try {
        const id    = parseInt(req.params.id);
        // parseInt converts "5" (string) to 5 (number)

        if (isNaN(id)) {
        return fail(res, 'Invalid password ID.');
        }

        // getPasswordById checks BOTH id AND user_id — ownership check
        const entry = getPasswordById(id, req.user.id);

        if (!entry) {
        return fail(res, 'Password entry not found.', 404);
        }

        // Log that user viewed this password
        logAction(req.user.id, ACTIONS.PASSWORD_VIEWED, `Viewed: ${entry.platform}`);

        return ok(res, { entry: decryptEntry(entry) });

    } catch (err) {
        console.error('Get password error:', err);
        return fail(res, 'Failed to fetch password.', 500);
    }
    });

    // ============================================================
    // POST /api/passwords
    // ============================================================
    // Saves a new password entry.
    //
    // Expected request body:
    // {
    //   "platform":       "Google",
    //   "site_url":       "google.com",       (optional)
    //   "username_email": "ibrahim@gmail.com",
    //   "password":       "myGooglePass123!",
    //   "category_id":    1,                  (optional)
    //   "notes":          "Main account"      (optional)
    // }
    //
    // Steps:
    //   1. Validate required fields
    //   2. Analyze password strength
    //   3. Encrypt the password
    //   4. Save to database
    //   5. Log the action
    // ============================================================
    router.post('/', (req, res) => {
    try {
        const { platform, site_url, username_email, password, category_id, notes } = req.body;

        // ── Step 1: Validate ──────────────────────────────────
        if (!platform || !username_email || !password) {
        return fail(res, 'Platform, username/email, and password are required.');
        }

        if (platform.trim().length === 0) {
        return fail(res, 'Platform name cannot be empty.');
        }

        if (password.length === 0) {
        return fail(res, 'Password cannot be empty.');
        }

        // ── Step 2: Analyze strength ──────────────────────────
        // Do this BEFORE encryption — we analyze the plain text
        const password_strength = analyzePasswordStrength(password);

        // ── Step 3: Encrypt ───────────────────────────────────
        // NEVER store plain text — always encrypt first
        const encryptedPassword = encrypt(password);

        if (!encryptedPassword) {
        return fail(res, 'Encryption failed. Please try again.', 500);
        }

        // ── Step 4: Save to database ──────────────────────────
        const newId = createPassword(req.user.id, {
        platform       : platform.trim(),
        site_url       : site_url || null,
        username_email : username_email.trim(),
        password       : encryptedPassword, // Encrypted version saved
        category_id    : category_id || null,
        notes          : notes || null,
        password_strength,
        });

        // ── Step 5: Log the action ────────────────────────────
        logAction(req.user.id, ACTIONS.PASSWORD_ADDED, `Added: ${platform}`);

        return ok(res, {
        message          : 'Password saved successfully!',
        id               : newId,
        password_strength, // Tell frontend how strong the password was
        }, 201);

    } catch (err) {
        console.error('Create password error:', err);
        return fail(res, 'Failed to save password.', 500);
    }
    });

    // ============================================================
    // PUT /api/passwords/:id
    // ============================================================
    // Updates an existing password entry.
    // User can update any field — all are optional except the key ones.
    // ============================================================
    router.put('/:id', (req, res) => {
    try {
        const id = parseInt(req.params.id);

        if (isNaN(id)) return fail(res, 'Invalid password ID.');

        // Verify entry exists and belongs to this user
        const existing = getPasswordById(id, req.user.id);
        if (!existing) return fail(res, 'Password entry not found.', 404);

        const { platform, site_url, username_email, password, category_id, notes } = req.body;

        if (!platform || !username_email || !password) {
        return fail(res, 'Platform, username/email, and password are required.');
        }

        // Analyze new password strength
        const password_strength = analyzePasswordStrength(password);

        // Encrypt new password
        const encryptedPassword = encrypt(password);
        if (!encryptedPassword) return fail(res, 'Encryption failed.', 500);

        const updated = updatePassword(id, req.user.id, {
        platform       : platform.trim(),
        site_url       : site_url || null,
        username_email : username_email.trim(),
        password       : encryptedPassword,
        category_id    : category_id || null,
        notes          : notes || null,
        password_strength,
        });

        if (!updated) return fail(res, 'Update failed.', 500);

        logAction(req.user.id, ACTIONS.PASSWORD_UPDATED, `Updated: ${platform}`);

        return ok(res, {
        message          : 'Password updated successfully!',
        password_strength,
        });

    } catch (err) {
        console.error('Update password error:', err);
        return fail(res, 'Failed to update password.', 500);
    }
    });

    // ============================================================
    // DELETE /api/passwords/:id
    // ============================================================
    // Permanently deletes a password entry.
    // Cannot be undone — we log this action for audit purposes.
    // ============================================================
    router.delete('/:id', (req, res) => {
    try {
        const id = parseInt(req.params.id);

        if (isNaN(id)) return fail(res, 'Invalid password ID.');

        // Get entry first (for logging the platform name)
        const existing = getPasswordById(id, req.user.id);
        if (!existing) return fail(res, 'Password entry not found.', 404);

        const deleted = deletePassword(id, req.user.id);

        if (!deleted) return fail(res, 'Delete failed.', 500);

        logAction(req.user.id, ACTIONS.PASSWORD_DELETED, `Deleted: ${existing.platform}`);

        return ok(res, { message: 'Password deleted successfully.' });

    } catch (err) {
        console.error('Delete password error:', err);
        return fail(res, 'Failed to delete password.', 500);
    }
    });

    // ============================================================
    // PATCH /api/passwords/:id/favorite
    // ============================================================
    // Toggles the favorite status of a password entry.
    // PATCH is used for partial updates — we're only changing
    // one field (is_favorite), not the entire resource.
    // ============================================================
    router.patch('/:id/favorite', (req, res) => {
    try {
        const id = parseInt(req.params.id);

        if (isNaN(id)) return fail(res, 'Invalid password ID.');

        const existing = getPasswordById(id, req.user.id);
        if (!existing) return fail(res, 'Password entry not found.', 404);

        toggleFavorite(id, req.user.id);

        const newStatus = existing.is_favorite === 1 ? false : true;

        return ok(res, {
        message   : newStatus ? 'Added to favorites!' : 'Removed from favorites.',
        is_favorite: newStatus,
        });

    } catch (err) {
        console.error('Toggle favorite error:', err);
        return fail(res, 'Failed to toggle favorite.', 500);
    }
    });

    // ============================================================
    // GET /api/passwords/stats/summary
    // ============================================================
    // Returns statistics about the user's vault.
    // Used by the dashboard to show counts and security score.
    // ============================================================
    router.get('/stats/summary', (req, res) => {
    try {
        const entries = getPasswordsByUser(req.user.id);

        const total  = entries.length;
        const weak   = entries.filter(e => e.password_strength === 'weak').length;
        const medium = entries.filter(e => e.password_strength === 'medium').length;
        const strong = entries.filter(e => e.password_strength === 'strong').length;
        const favorites = entries.filter(e => e.is_favorite === 1).length;

        // Security score calculation:
        // strong passwords = full points
        // medium passwords = half points
        // weak passwords   = no points
        const score = total === 0 ? 0 :
        Math.round(((strong * 1) + (medium * 0.5)) / total * 100);

        return ok(res, {
        total,
        weak,
        medium,
        strong,
        favorites,
        security_score: score,
        });

    } catch (err) {
        console.error('Stats error:', err);
        return fail(res, 'Failed to fetch stats.', 500);
    }
    });


    //phase 7
    // ============================================================
    // GET /api/passwords/export
    // ============================================================
    // Exports all passwords as a JSON file download.
    // Passwords are included in plain text — user should store
    // this file securely. We log this action for audit purposes.
    // ============================================================
    router.get('/export', (req, res) => {
    try {
        const entries = getPasswordsByUser(req.user.id);

        // Decrypt all passwords for export
        const exportData = entries.map(e => ({
        platform      : e.platform,
        site_url      : e.site_url,
        username_email: e.username_email,
        password      : decrypt(e.password),
        category      : e.category_name || 'Uncategorized',
        notes         : e.notes,
        created_at    : e.created_at,
        }));

        const exportObj = {
        exported_by  : req.user.username,
        exported_at  : new Date().toISOString(),
        total        : exportData.length,
        passwords    : exportData,
        };

        logAction(req.user.id, ACTIONS.EXPORT_DATA, `Exported ${exportData.length} passwords`);

        // Set headers to trigger file download in browser
        res.setHeader('Content-Type', 'application/json');
        res.setHeader('Content-Disposition', 'attachment; filename="vaultx-export.json"');
        res.json(exportObj);

    } catch (err) {
        console.error('Export error:', err);
        return fail(res, 'Export failed.', 500);
    }
    });

    // ============================================================
    // POST /api/passwords/import
    // ============================================================
    // Imports passwords from a JSON array.
    // Expected body: { "passwords": [ { platform, username_email, password, ... } ] }
    // ============================================================
    router.post('/import', (req, res) => {
    try {
        const { passwords } = req.body;

        if (!Array.isArray(passwords) || passwords.length === 0) {
        return fail(res, 'No passwords provided for import.');
        }

        let imported = 0;
        let failed   = 0;

        passwords.forEach(p => {
        try {
            if (!p.platform || !p.username_email || !p.password) { failed++; return; }

            const strength         = analyzePasswordStrength(p.password);
            const encryptedPassword = encrypt(p.password);

            createPassword(req.user.id, {
            platform       : p.platform,
            site_url       : p.site_url || null,
            username_email : p.username_email,
            password       : encryptedPassword,
            category_id    : null,
            notes          : p.notes || null,
            password_strength: strength,
            });
            imported++;
        } catch { failed++; }
        });

        logAction(req.user.id, ACTIONS.IMPORT_DATA, `Imported ${imported} passwords`);

        return ok(res, {
        message : `Import complete! ${imported} imported, ${failed} failed.`,
        imported,
        failed,
        });

    } catch (err) {
        console.error('Import error:', err);
        return fail(res, 'Import failed.', 500);
    }
    });

    module.exports = router;