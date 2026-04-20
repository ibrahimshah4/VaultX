    // ============================================================
    // VaultX — backend/db/audit.js
    // Data Access Layer for the AUDIT_LOG table.
    //
    // Every important action in VaultX is logged here.
    // This is called an Audit Trail — used by banks, hospitals,
    // and enterprise software to track what happened and when.
    //
    // We will call logAction() from every route after any
    // significant operation completes.
    // ============================================================

    const db = require('../database');

    // ============================================================
    // ACTION CONSTANTS
    // ============================================================
    // We define action names as constants to avoid typos.
    // Instead of typing 'LOGIN' manually everywhere (risk of
    // typo like 'LOGON'), we use ACTIONS.LOGIN everywhere.
    // This is called using constants for "magic strings".
    // ============================================================
    const ACTIONS = {
    // Auth actions
    REGISTER          : 'REGISTER',
    LOGIN             : 'LOGIN',
    LOGIN_FAILED      : 'LOGIN_FAILED',
    LOGOUT            : 'LOGOUT',
    PASSWORD_CHANGED  : 'PASSWORD_CHANGED',

    // Vault actions
    PASSWORD_ADDED    : 'PASSWORD_ADDED',
    PASSWORD_VIEWED   : 'PASSWORD_VIEWED',
    PASSWORD_UPDATED  : 'PASSWORD_UPDATED',
    PASSWORD_DELETED  : 'PASSWORD_DELETED',
    PASSWORD_COPIED   : 'PASSWORD_COPIED',

    // System actions
    EXPORT_DATA       : 'EXPORT_DATA',
    IMPORT_DATA       : 'IMPORT_DATA',
    ADMIN_ACCESS      : 'ADMIN_ACCESS',
    };

    // ============================================================
    // LOG AN ACTION
    // ============================================================
    // Called throughout the app to record what happened.
    // userId can be null for failed login attempts (no user found).
    // details is optional extra info about the action.
    //
    // Example calls:
    //   logAction(1, ACTIONS.LOGIN, 'Logged in from Chrome')
    //   logAction(1, ACTIONS.PASSWORD_ADDED, 'Platform: Google')
    //   logAction(null, ACTIONS.LOGIN_FAILED, 'Username: unknown_user')
    // ============================================================
    function logAction(userId, action, details = null) {
    const stmt = db.prepare(`
        INSERT INTO audit_log (user_id, action, details)
        VALUES (?, ?, ?)
    `);
    stmt.run(userId, action, details);
    }

    // ============================================================
    // GET AUDIT LOG FOR A SPECIFIC USER
    // ============================================================
    // Used on the user's personal Audit Log page.
    // They can only see their OWN actions.
    // LIMIT 100 = only return the most recent 100 entries.
    // ============================================================
    function getUserAuditLog(userId, limit = 100) {
    const stmt = db.prepare(`
        SELECT *
        FROM audit_log
        WHERE user_id = ?
        ORDER BY timestamp DESC
        LIMIT ?
    `);
    return stmt.all(userId, limit);
    }

    // ============================================================
    // GET FULL SYSTEM AUDIT LOG  (Admin only)
    // ============================================================
    // Admin sees ALL actions from ALL users.
    // We JOIN with users to show the username alongside each action.
    // ============================================================
    function getFullAuditLog(limit = 500) {
    const stmt = db.prepare(`
        SELECT
        a.*,
        u.username
        FROM audit_log a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.timestamp DESC
        LIMIT ?
    `);
    return stmt.all(limit);
    }

    // ============================================================
    // GET AUDIT LOG BY ACTION TYPE  (Admin only)
    // ============================================================
    // Filter audit log by a specific action type.
    // Useful for "show me all failed login attempts"
    // ============================================================
    function getAuditLogByAction(action, limit = 100) {
    const stmt = db.prepare(`
        SELECT a.*, u.username
        FROM audit_log a
        LEFT JOIN users u ON a.user_id = u.id
        WHERE a.action = ?
        ORDER BY a.timestamp DESC
        LIMIT ?
    `);
    return stmt.all(action, limit);
    }

    module.exports = {
    ACTIONS,
    logAction,
    getUserAuditLog,
    getFullAuditLog,
    getAuditLogByAction,
    };