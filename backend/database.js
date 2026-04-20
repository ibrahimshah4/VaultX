    // ============================================================
    // VaultX — database.js
    // This file sets up the SQLite database connection and
    // creates all tables if they don't already exist.
    //
    // HOW IT WORKS:
    // - We import better-sqlite3 (our SQLite driver)
    // - We connect to (or create) a file called vaultx.db
    // - We define all our table schemas using SQL
    // - We export the db connection so other files can use it
    // ============================================================

    const Database = require('better-sqlite3');
    const path     = require('path');

    // ============================================================
    // CONNECT TO DATABASE
    // ============================================================
    // better-sqlite3 creates the .db file automatically if it
    // doesn't exist. The file is stored in the backend/ folder.
    // This single file IS your entire database — no server needed.
    const dbPath = path.join(__dirname, 'vaultx.db');
    const db     = new Database(dbPath);

    console.log('📦 Database connected:', dbPath);

    // ============================================================
    // ENABLE WAL MODE
    // ============================================================
    // WAL = Write-Ahead Logging. This is a performance optimization
    // for SQLite that allows reads and writes to happen simultaneously.
    // Always enable this for any serious SQLite project.
    db.pragma('journal_mode = WAL');
    db.pragma('foreign_keys = ON'); // Enforce foreign key relationships

    // ============================================================
    // CREATE TABLES
    // ============================================================
    // We use db.exec() to run multiple SQL statements at once.
    // "IF NOT EXISTS" means this is safe to run every time the
    // server starts — it won't duplicate tables or delete data.
    //
    // SQL Data Types used:
    //   INTEGER  → Whole numbers (1, 2, 100)
    //   TEXT     → Any string of characters
    //   REAL     → Decimal numbers
    //   DATETIME → Date and time stored as TEXT in ISO format
    // ============================================================

    db.exec(`

    -- ─────────────────────────────────────────────────────────
    -- TABLE 1: users
    -- Stores master accounts. role column enables RBAC.
    -- ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS users (
        id              INTEGER  PRIMARY KEY AUTOINCREMENT,
        username        TEXT     NOT NULL UNIQUE,
        master_password TEXT     NOT NULL,
        role            TEXT     NOT NULL DEFAULT 'user',
        created_at      DATETIME NOT NULL DEFAULT (datetime('now')),
        last_login      DATETIME
    );

    -- ─────────────────────────────────────────────────────────
    -- TABLE 2: categories
    -- Organizes passwords into named groups.
    -- Seeded with default categories below.
    -- ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS categories (
        id    INTEGER PRIMARY KEY AUTOINCREMENT,
        name  TEXT    NOT NULL UNIQUE,
        icon  TEXT,
        color TEXT
    );

    -- ─────────────────────────────────────────────────────────
    -- TABLE 3: passwords
    -- The main vault. All password values are AES-256 encrypted.
    -- REFERENCES creates a foreign key link to users and categories.
    -- ON DELETE CASCADE means: if a user is deleted, all their
    -- passwords are automatically deleted too.
    -- ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS passwords (
        id                INTEGER  PRIMARY KEY AUTOINCREMENT,
        user_id           INTEGER  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        platform          TEXT     NOT NULL,
        site_url          TEXT,
        username_email    TEXT     NOT NULL,
        password          TEXT     NOT NULL,
        category_id       INTEGER  REFERENCES categories(id) ON DELETE SET NULL,
        notes             TEXT,
        is_favorite       INTEGER  NOT NULL DEFAULT 0,
        password_strength TEXT     NOT NULL DEFAULT 'weak',
        created_at        DATETIME NOT NULL DEFAULT (datetime('now')),
        updated_at        DATETIME NOT NULL DEFAULT (datetime('now'))
    );

    -- ─────────────────────────────────────────────────────────
    -- TABLE 4: sessions
    -- Tracks active login sessions via random tokens.
    -- ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS sessions (
        id         INTEGER  PRIMARY KEY AUTOINCREMENT,
        user_id    INTEGER  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token      TEXT     NOT NULL UNIQUE,
        created_at DATETIME NOT NULL DEFAULT (datetime('now')),
        expires_at DATETIME NOT NULL
    );

    -- ─────────────────────────────────────────────────────────
    -- TABLE 5: audit_log
    -- Every action in the system is recorded here permanently.
    -- This is the security diary of VaultX.
    -- ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS audit_log (
        id        INTEGER  PRIMARY KEY AUTOINCREMENT,
        user_id   INTEGER  REFERENCES users(id) ON DELETE SET NULL,
        action    TEXT     NOT NULL,
        details   TEXT,
        timestamp DATETIME NOT NULL DEFAULT (datetime('now'))
    );

    -- ─────────────────────────────────────────────────────────
    -- TABLE 6: pattern_flags  (Admin only visibility)
    -- Stores behavioral pattern analysis results per user.
    -- ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS pattern_flags (
        id           INTEGER  PRIMARY KEY AUTOINCREMENT,
        user_id      INTEGER  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        pattern_type TEXT     NOT NULL,
        severity     TEXT     NOT NULL DEFAULT 'low',
        detected_at  DATETIME NOT NULL DEFAULT (datetime('now'))
    );

    -- ─────────────────────────────────────────────────────────
    -- TABLE 7: admin_analytics
    -- Stores pre-calculated system-wide metrics for admin dashboard.
    -- ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS admin_analytics (
        id             INTEGER  PRIMARY KEY AUTOINCREMENT,
        metric_name    TEXT     NOT NULL UNIQUE,
        metric_value   TEXT     NOT NULL,
        calculated_at  DATETIME NOT NULL DEFAULT (datetime('now'))
    );

    `);

    // ============================================================
    // SEED DEFAULT CATEGORIES
    // ============================================================
    // Seeding = inserting initial data into a fresh database.
    // We check if categories already exist before inserting
    // to avoid duplicates on server restarts.
    // INSERT OR IGNORE = skip if a row with the same UNIQUE value exists.
    const seedCategories = db.prepare(`
    INSERT OR IGNORE INTO categories (name, icon, color) VALUES (?, ?, ?)
    `);

    const defaultCategories = [
    ['Social Media', '📱', '#4267B2'],
    ['Banking',      '🏦', '#1E7145'],
    ['Email',        '📧', '#D44638'],
    ['Shopping',     '🛒', '#FF9900'],
    ['Work',         '💼', '#0078D4'],
    ['Gaming',       '🎮', '#9B59B6'],
    ['Streaming',    '🎬', '#E50914'],
    ['Other',        '🔑', '#595959'],
    ];

    // Run all inserts in a transaction for performance
    // A transaction = all or nothing. If one fails, none are saved.
    const seedAll = db.transaction(() => {
    for (const [name, icon, color] of defaultCategories) {
        seedCategories.run(name, icon, color);
    }
    });

    seedAll();
    console.log('✅ Default categories seeded');

    // ============================================================
    // EXPORT THE DATABASE CONNECTION
    // ============================================================
    // We export the db object so any other file can import it
    // and run queries. This is a single shared connection —
    // the same database instance used everywhere in the app.
    module.exports = db;