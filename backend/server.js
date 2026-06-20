    // ============================================================
    // VaultX — server.js
    // This is the ENTRY POINT of the entire backend application.
    // When you run "npm run dev", Node.js starts HERE.
    // ============================================================

    // --- Load environment variables from .env file ---
    // This must be the FIRST thing we do, before anything else.
    // After this line, we can access .env values via process.env.VARIABLE_NAME
    require('dotenv').config();

    // --- Import required packages ---
    const express = require('express'); // The web framework
    const cors    = require('cors');    // Allows frontend to talk to backend
    const path    = require('path');    // Built-in Node.js module for file paths
const fs      = require('fs');      // Used to check for existing static files

    // --- Import session cleanup utility ---
    const { cleanExpiredSessions } = require('./db/sessions');

    const categoriesRoutes = require('./routes/categories');    //ADDED IN PHASE 5

    // --- Import route files ---
    const authRoutes = require('./routes/auth');
    const passwordRoutes = require('./routes/passwords'); //phase 4
    const analysisRoutes = require('./routes/analysis'); //phase 5
    const adminRoutes    = require('./routes/admin'); //Phase 5

    // ============================================================
    // CREATE THE EXPRESS APPLICATION
    // ============================================================
    const app = express();

    // ============================================================
    // MIDDLEWARE SETUP
    // ============================================================

    // 1. CORS Middleware
    app.use(cors({
    origin     : 'http://localhost:3000',
    credentials: true
    }));

    // 2. JSON Body Parser
    app.use(express.json());

    // 3. URL-Encoded Body Parser
    app.use(express.urlencoded({ extended: true }));

    // 4. Static File Serving
    app.use(express.static(path.join(__dirname, '../frontend')));

    // Serve login page at root URL
    app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '../frontend/pages/index.html'));
    });

    // Serve login page when an old login URL is requested
    app.get('/pages/login.html', (req, res) => {
    res.sendFile(path.join(__dirname, '../frontend/pages/index.html'));
    });

    // Serve existing frontend pages, or fallback to the login page for unknown page routes
    app.get('/pages/:page', (req, res, next) => {
    const requestedPath = path.join(__dirname, '../frontend', req.path);
    if (fs.existsSync(requestedPath)) {
        return res.sendFile(requestedPath);
    }
    res.sendFile(path.join(__dirname, '../frontend/pages/index.html'));
    });

    // ============================================================
    // ROUTES
    // ============================================================

    // --- Auth Routes (Phase 3) ---
    app.use('/api/auth', authRoutes);

    // --- Password Routes (Phase 4) ---
    app.use('/api/passwords', passwordRoutes);
    // --- Admin Routes (Phase 5) ---
    app.use('/api/analysis',  analysisRoutes);
    app.use('/api/admin', adminRoutes);

    // --- Health Check Route ---
    app.get('/api/health', (req, res) => {
    res.json({
        status : 'ok',
        message: 'VaultX server is running!',
        time   : new Date().toISOString()
    });
    });

    app.use('/api/categories', categoriesRoutes);  //ADDED IN PHASE 5


    // ============================================================
    // 404 HANDLER
    // ============================================================
    app.use((req, res) => {
    res.status(404).json({
        status : 'error',
        message: `Route ${req.originalUrl} not found on this server`
    });
    });

    // ============================================================
    // GLOBAL ERROR HANDLER
    // ============================================================
    // eslint-disable-next-line no-unused-vars
    app.use((err, req, res, next) => {
    console.error('❌ Server Error:', err.message);
    res.status(err.status || 500).json({
        status : 'error',
        message: err.message || 'Internal Server Error'
    });
    });

    // ============================================================
    // START THE SERVER
    // ============================================================
    const PORT = process.env.PORT || 3000;

    app.listen(PORT, () => {
    console.log('');
    console.log('🔐 ================================');
    console.log(`🔐  VaultX Server Started!`);
    console.log(`🔐  Running on: http://localhost:${PORT}`);
    console.log(`🔐  Health check: http://localhost:${PORT}/api/health`);
    console.log(`🔐  Environment: ${process.env.NODE_ENV || 'development'}`);
    console.log('🔐 ================================');
    console.log('');
    });

    // ============================================================
    // AUTO CLEANUP EXPIRED SESSIONS
    // ============================================================
    // Runs every 15 minutes to delete expired sessions from DB.
    setInterval(() => {
    const deleted = cleanExpiredSessions();
    if (deleted > 0) console.log(`🧹 Cleaned ${deleted} expired session(s)`);
    }, 15 * 60 * 1000);