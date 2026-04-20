    // ============================================================
    // VaultX — backend/routes/categories.js
    // Returns all categories for dropdown menus in the frontend
    // ============================================================
    const express          = require('express');
    const router           = express.Router();
    const { getAllCategories, getCategoryStats } = require('../db/categories');
    const { requireAuth }  = require('../middleware/auth');

    router.use(requireAuth);

    router.get('/', (req, res) => {
    try {
        const categories = getAllCategories();
        res.json({ status: 'success', categories });
    } catch (err) {
        res.status(500).json({ status: 'error', message: 'Failed to fetch categories.' });
    }
    });

    router.get('/stats', (req, res) => {
    try {
        const stats = getCategoryStats(req.user.id);
        res.json({ status: 'success', stats });
    } catch (err) {
        res.status(500).json({ status: 'error', message: 'Failed to fetch category stats.' });
    }
    });

    module.exports = router;