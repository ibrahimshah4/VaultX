    // ============================================================
    // VaultX — backend/db/sessions.js
    // Data Access Layer for the SESSIONS table.
    //
    // Sessions are how we keep users "logged in" between requests.
    // HTTP is stateless — every request is independent. Sessions
    // solve this by giving the user a token after login. Every
    // subsequent request includes that token to prove identity.
    //
    // Flow:
    //   Login  → create session token → store in DB → send to frontend
    //   Request → frontend sends token → we verify it here → allow/deny
    //   Logout → delete session from DB → token is now invalid
    // ============================================================

    const db  = require('../database');
    const { v4: uuidv4 } = require('uuid');

    // ============================================================
    // CREATE A NEW SESSION
    // ============================================================
    // Called immediately after successful login.
    // uuidv4() generates a random unique string like:
    //   "550e8400-e29b-41d4-a716-446655440000"
    // This becomes the session token sent to the frontend.
    //
    // Session expires after 30 minutes by default.
    // datetime('now', '+30 minutes') is SQLite's way of adding time.
    // ============================================================
    function createSession(userId) {
    const token = uuidv4(); // Generate random unique token

    const stmt = db.prepare(`
        INSERT INTO sessions (user_id, token, expires_at)
        VALUES (?, ?, datetime('now', '+30 minutes'))
    `);

    stmt.run(userId, token);
    return token; // Return token to send to frontend
    }

    // ============================================================
    // GET SESSION BY TOKEN
    // ============================================================
    // Called on every protected API request to verify the user.
    // We also check expires_at to auto-reject expired sessions.
    // datetime('now') compares with the stored expiry time.
    // ============================================================
    function getSession(token) {
    const stmt = db.prepare(`
        SELECT s.*, u.id as userId, u.username, u.role
        FROM sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.token = ?
        AND s.expires_at > datetime('now')
    `);
    // JOIN = combining sessions and users tables in one query
    // This gives us user info alongside session info
    return stmt.get(token);
    }

    // ============================================================
    // REFRESH SESSION EXPIRY
    // ============================================================
    // Called on every successful request to extend the session.
    // This implements "sliding expiry" — as long as the user is
    // active, they stay logged in. Like how Gmail keeps you logged
    // in as long as you're using it.
    // ============================================================
    function refreshSession(token) {
    const stmt = db.prepare(`
        UPDATE sessions
        SET expires_at = datetime('now', '+30 minutes')
        WHERE token = ?
    `);
    stmt.run(token);
    }

    // ============================================================
    // DELETE A SESSION (Logout)
    // ============================================================
    // When user logs out, we delete their token from the database.
    // Even if someone stole the token, it's now useless.
    // ============================================================
    function deleteSession(token) {
    const stmt = db.prepare(`
        DELETE FROM sessions WHERE token = ?
    `);
    stmt.run(token);
    }

    // ============================================================
    // DELETE ALL SESSIONS FOR A USER
    // ============================================================
    // Called when user changes their master password.
    // Forces logout from all devices — a security best practice.
    // ============================================================
    function deleteAllUserSessions(userId) {
    const stmt = db.prepare(`
        DELETE FROM sessions WHERE user_id = ?
    `);
    stmt.run(userId);
    }

    // ============================================================
    // CLEAN UP EXPIRED SESSIONS
    // ============================================================
    // Over time, expired sessions pile up in the database.
    // This function deletes them all. We will call it
    // periodically to keep the database clean.
    // ============================================================
    function cleanExpiredSessions() {
    const stmt = db.prepare(`
        DELETE FROM sessions
        WHERE expires_at <= datetime('now')
    `);
    const result = stmt.run();
    return result.changes; // Returns how many were deleted
    }

    module.exports = {
    createSession,
    getSession,
    refreshSession,
    deleteSession,
    deleteAllUserSessions,
    cleanExpiredSessions,
    };