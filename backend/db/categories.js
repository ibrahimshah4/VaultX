    // ============================================================
    // VaultX — backend/db/categories.js
    // Data Access Layer for the CATEGORIES table.
    // ============================================================

    const db = require('../database');

    // ============================================================
    // GET ALL CATEGORIES
    // ============================================================
    // Used to populate the category dropdown in the Add Password form.
    // ============================================================
    function getAllCategories() {
    const stmt = db.prepare(`
        SELECT * FROM categories ORDER BY name ASC
    `);
    return stmt.all();
    }

    // ============================================================
    // GET CATEGORY BY ID
    // ============================================================
    function getCategoryById(id) {
    const stmt = db.prepare(`
        SELECT * FROM categories WHERE id = ?
    `);
    return stmt.get(id);
    }

    // ============================================================
    // GET PASSWORD COUNT PER CATEGORY FOR A USER
    // ============================================================
    // Used on the dashboard to show how many passwords
    // are in each category.
    // GROUP BY groups rows with the same category together.
    // COUNT(*) counts how many rows are in each group.
    // ============================================================
    function getCategoryStats(userId) {
    const stmt = db.prepare(`
        SELECT
        c.id,
        c.name,
        c.icon,
        c.color,
        COUNT(p.id) AS password_count
        FROM categories c
        LEFT JOIN passwords p ON c.id = p.category_id AND p.user_id = ?
        GROUP BY c.id
        ORDER BY password_count DESC
    `);
    return stmt.all(userId);
    }

    module.exports = {
    getAllCategories,
    getCategoryById,
    getCategoryStats,
    };