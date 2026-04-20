    // ============================================================
    // VaultX — backend/routes/analysis.js
    //
    // User-facing analysis endpoints.
    // Returns PERSONAL analysis only — no other user data.
    //
    // Endpoints:
    //   GET /api/analysis/my-report    → Full personal security report
    //   GET /api/analysis/suggestions  → Smart improvement suggestions
    //   GET /api/analysis/personality  → Password personality profile
    // ============================================================

    const express = require('express');
    const router  = express.Router();

    const { getPasswordsByUser }  = require('../db/passwords');
    const { requireAuth }         = require('../middleware/auth');
    const { decrypt }             = require('../utils/encryption');
    const { analyzeUserVault }    = require('../utils/analysis');

    const ok   = (res, data) => res.status(200).json({ status: 'success', ...data });
    const fail = (res, msg, code = 400) => res.status(code).json({ status: 'error', message: msg });

    router.use(requireAuth);

    // ============================================================
    // GET /api/analysis/my-report
    // ============================================================
    // Returns the full security analysis for the logged-in user.
    // This is shown on the Security Analysis page.
    // ============================================================
    router.get('/my-report', (req, res) => {
    try {
        // Get all passwords and decrypt them for analysis
        const entries = getPasswordsByUser(req.user.id).map(e => ({
        ...e,
        password: decrypt(e.password),
        }));

        const report = analyzeUserVault(entries);

        // Remove raw entry_analysis from user response
        // Users don't need to see the raw technical breakdown
        const { entry_analysis, ...userReport } = report;

        return ok(res, { report: userReport });

    } catch (err) {
        console.error('Analysis report error:', err);
        return fail(res, 'Failed to generate report.', 500);
    }
    });

    // ============================================================
    // GET /api/analysis/suggestions
    // ============================================================
    // Returns only the suggestions list — used for dashboard alerts.
    // ============================================================
    router.get('/suggestions', (req, res) => {
    try {
        const entries = getPasswordsByUser(req.user.id).map(e => ({
        ...e,
        password: decrypt(e.password),
        }));

        const report = analyzeUserVault(entries);

        return ok(res, {
        score      : report.security_score,
        suggestions: report.suggestions,
        });

    } catch (err) {
        console.error('Suggestions error:', err);
        return fail(res, 'Failed to generate suggestions.', 500);
    }
    });

    // ============================================================
    // GET /api/analysis/personality
    // ============================================================
    // Returns the user's password personality profile.
    // Shown on the Security Analysis page as a friendly card.
    // ============================================================
    router.get('/personality', (req, res) => {
    try {
        const entries = getPasswordsByUser(req.user.id).map(e => ({
        ...e,
        password: decrypt(e.password),
        }));

        const report = analyzeUserVault(entries);

        return ok(res, { personality: report.personality });

    } catch (err) {
        console.error('Personality error:', err);
        return fail(res, 'Failed to generate personality profile.', 500);
    }
    });

    module.exports = router;