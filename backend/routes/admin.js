    // ============================================================
    // VaultX — backend/routes/admin.js
    //
    // Admin-only API endpoints. Every route here is protected by
    // BOTH requireAuth AND requireAdmin middleware.
    //
    // Regular users get 403 Forbidden if they try to access these.
    //
    // Endpoints:
    //   GET /api/admin/users           → All users list
    //   GET /api/admin/analytics       → System-wide stats
    //   GET /api/admin/patterns        → Behavioral analysis (all users)
    //   GET /api/admin/audit-log       → Full system audit log
    //   GET /api/admin/platform-risk   → Platform risk map
    // ============================================================

    const express = require('express');
    const router  = express.Router();

    const { getAllUsers }                = require('../db/users');
    const { getPasswordsByUser }        = require('../db/passwords');
    const { getFullAuditLog, getAuditLogByAction } = require('../db/audit');
    const { getAllCategories }          = require('../db/categories');
    const { requireAuth, requireAdmin } = require('../middleware/auth');
    const { decrypt }                   = require('../utils/encryption');
    const { analyzeUserVault, generateSystemAnalytics } = require('../utils/analysis');

    const ok   = (res, data)    => res.status(200).json({ status: 'success', ...data });
    const fail = (res, msg, code = 400) => res.status(code).json({ status: 'error', message: msg });

    // ── Apply BOTH middlewares to ALL admin routes ─────────────
    // Every route below requires login AND admin role
    router.use(requireAuth, requireAdmin);

    // ============================================================
    // GET /api/admin/users
    // ============================================================
    // Returns list of all registered users.
    // Used on the User Management admin page.
    // ============================================================
    router.get('/users', (req, res) => {
    try {
        const users = getAllUsers();
        return ok(res, { total: users.length, users });
    } catch (err) {
        console.error('Admin users error:', err);
        return fail(res, 'Failed to fetch users.', 500);
    }
    });

    // ============================================================
    // GET /api/admin/analytics
    // ============================================================
    // System-wide statistics for the admin dashboard.
    // Runs analysis on every user's vault and aggregates results.
    // ============================================================
    router.get('/analytics', (req, res) => {
    try {
        const users = getAllUsers();

        // Run analysis for each user
        const allUsersAnalysis = users.map(user => {
        const entries = getPasswordsByUser(user.id).map(e => ({
            ...e,
            password: decrypt(e.password), // Decrypt for analysis
        }));
        return analyzeUserVault(entries);
        });

        // Generate system-wide aggregated analytics
        const systemAnalytics = generateSystemAnalytics(allUsersAnalysis);

        return ok(res, { analytics: systemAnalytics });

    } catch (err) {
        console.error('Admin analytics error:', err);
        return fail(res, 'Failed to generate analytics.', 500);
    }
    });

    // ============================================================
    // GET /api/admin/patterns
    // ============================================================
    // Detailed behavioral pattern analysis for all users.
    // This is the psychology engine results — admin eyes only.
    // ============================================================
    router.get('/patterns', (req, res) => {
    try {
        const users = getAllUsers();

        const userReports = users.map(user => {
        const entries = getPasswordsByUser(user.id).map(e => ({
            ...e,
            password: decrypt(e.password),
        }));

        const analysis = analyzeUserVault(entries);

        return {
            user_id     : user.id,
            username    : user.username,
            total       : analysis.total,
            score       : analysis.security_score,
            personality : analysis.personality,
            patterns    : analysis.patterns,
            reused      : analysis.reused_passwords.length,
            suggestions : analysis.suggestions,
        };
        });

        // Sort by security score ascending (most at-risk users first)
        userReports.sort((a, b) => a.score - b.score);

        return ok(res, {
        total_users: userReports.length,
        reports    : userReports,
        });

    } catch (err) {
        console.error('Admin patterns error:', err);
        return fail(res, 'Failed to analyze patterns.', 500);
    }
    });

    // ============================================================
    // GET /api/admin/audit-log
    // ============================================================
    // Full system audit log — every action from every user.
    // Optional filter: ?action=LOGIN to filter by action type.
    // ============================================================
    router.get('/audit-log', (req, res) => {
    try {
        const { action, limit } = req.query;
        const maxLimit = parseInt(limit) || 500;

        const logs = action
        ? getAuditLogByAction(action.toUpperCase(), maxLimit)
        : getFullAuditLog(maxLimit);

        return ok(res, { total: logs.length, logs });

    } catch (err) {
        console.error('Admin audit log error:', err);
        return fail(res, 'Failed to fetch audit log.', 500);
    }
    });

    // ============================================================
    // GET /api/admin/platform-risk
    // ============================================================
    // Shows which platforms have the weakest passwords on average.
    // Useful for understanding where users are most vulnerable.
    // ============================================================
    router.get('/platform-risk', (req, res) => {
    try {
        const users = getAllUsers();

        // Collect all password entries across all users
        const allEntries = [];
        users.forEach(user => {
        const entries = getPasswordsByUser(user.id);
        entries.forEach(e => allEntries.push(e));
        });

        // Group by platform and calculate average strength
        const platformMap = {};
        allEntries.forEach(entry => {
        const platform = entry.platform.toLowerCase();
        if (!platformMap[platform]) {
            platformMap[platform] = { platform: entry.platform, weak: 0, medium: 0, strong: 0, total: 0 };
        }
        platformMap[platform].total++;
        platformMap[platform][entry.password_strength]++;
        });

        // Calculate risk score per platform
        const platformRisk = Object.values(platformMap).map(p => ({
        platform  : p.platform,
        total     : p.total,
        weak      : p.weak,
        medium    : p.medium,
        strong    : p.strong,
        risk_score: Math.round((p.weak * 100 + p.medium * 50) / p.total),
        }));

        // Sort by risk score descending (most risky first)
        platformRisk.sort((a, b) => b.risk_score - a.risk_score);

        return ok(res, {
        total_platforms: platformRisk.length,
        platforms      : platformRisk,
        });

    } catch (err) {
        console.error('Platform risk error:', err);
        return fail(res, 'Failed to generate platform risk map.', 500);
    }
    });

    module.exports = router;