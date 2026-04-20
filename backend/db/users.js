    // ============================================================
    // VaultX — backend/db/users.js
    // Data Access Layer for the USERS table.
    //
    // This file contains ALL database operations related to users.
    // No other file should write raw SQL for users — they call
    // these functions instead. This is the DAL (Data Access Layer)
    // pattern used in professional applications.
    // ============================================================

    const db = require('../database');

    // ============================================================
    // CREATE A NEW USER
    // ============================================================
    // Called during registration.
    // Parameters:
    //   username        → chosen display name
    //   hashedPassword  → bcrypt hash of master password (NEVER plain text)
    //   role            → 'user' or 'admin' (default: 'user')
    //
    // db.prepare() creates a reusable SQL statement.
    // The ? marks are placeholders — they prevent SQL injection.
    // .run() executes the statement and returns info about the operation.
    // ============================================================
    function createUser(username, hashedPassword, role = 'user') {
    const stmt = db.prepare(`
        INSERT INTO users (username, master_password, role)
        VALUES (?, ?, ?)
    `);

    // .run() returns an object with:
    //   lastInsertRowid → the ID of the newly created row
    //   changes         → how many rows were affected
    const result = stmt.run(username, hashedPassword, role);
    return result.lastInsertRowid; // Return the new user's ID
    }

    // ============================================================
    // FIND A USER BY USERNAME
    // ============================================================
    // Called during login to check if username exists.
    // .get() returns ONE row or undefined if not found.
    // .all() would return ALL matching rows as an array.
    // ============================================================
    function getUserByUsername(username) {
    const stmt = db.prepare(`
        SELECT * FROM users WHERE username = ?
    `);
    return stmt.get(username); // Returns user object or undefined
    }

    // ============================================================
    // FIND A USER BY ID
    // ============================================================
    // Called when we have a session token and need user details.
    // ============================================================
    function getUserById(id) {
    const stmt = db.prepare(`
        SELECT id, username, role, created_at, last_login
        FROM users
        WHERE id = ?
    `);
    // Notice we DON'T select master_password here — never send
    // the password hash to the frontend, even hashed.
    return stmt.get(id);
    }

    // ============================================================
    // UPDATE LAST LOGIN TIMESTAMP
    // ============================================================
    // Called every time a user successfully logs in.
    // datetime('now') is a SQLite function that returns current time.
    // ============================================================
    function updateLastLogin(userId) {
    const stmt = db.prepare(`
        UPDATE users
        SET last_login = datetime('now')
        WHERE id = ?
    `);
    stmt.run(userId);
    }

    // ============================================================
    // UPDATE MASTER PASSWORD
    // ============================================================
    // Called from the Settings page when user changes their password.
    // Only accepts a pre-hashed password — never plain text.
    // ============================================================
    function updateMasterPassword(userId, newHashedPassword) {
    const stmt = db.prepare(`
        UPDATE users
        SET master_password = ?
        WHERE id = ?
    `);
    stmt.run(newHashedPassword, userId);
    }

    // ============================================================
    // GET ALL USERS  (Admin only)
    // ============================================================
    // Returns a list of all users for the admin dashboard.
    // We deliberately exclude master_password from the result.
    // ============================================================
    function getAllUsers() {
    const stmt = db.prepare(`
        SELECT id, username, role, created_at, last_login
        FROM users
        ORDER BY created_at DESC
    `);
    return stmt.all(); // Returns array of user objects
    }

    // ============================================================
    // CHECK IF USERNAME ALREADY EXISTS
    // ============================================================
    // Called during registration to prevent duplicate usernames.
    // Returns true if taken, false if available.
    // ============================================================
    function usernameExists(username) {
    const stmt = db.prepare(`
        SELECT COUNT(*) as count FROM users WHERE username = ?
    `);
    const result = stmt.get(username);
    return result.count > 0; // true = taken, false = available
    }

    // ============================================================
    // EXPORT ALL FUNCTIONS
    // ============================================================
    // Any file that does require('./db/users') gets access
    // to all these functions.
    module.exports = {
    createUser,
    getUserByUsername,
    getUserById,
    updateLastLogin,
    updateMasterPassword,
    getAllUsers,
    usernameExists,
    };