    // ============================================================
    // VaultX — backend/middleware/auth.js
    //
    // WHAT IS MIDDLEWARE?
    // Middleware is a function that runs BETWEEN receiving a request
    // and executing the route handler. It has access to req, res,
    // and next(). Calling next() passes control to the next function.
    //
    // THIS FILE contains two middleware functions:
    //   1. requireAuth   → verifies user is logged in (any user)
    //   2. requireAdmin  → verifies user is logged in AND is admin
    //
    // HOW IT GETS USED:
    //   app.get('/api/passwords', requireAuth, (req, res) => { ... })
    //   app.get('/api/admin',   requireAdmin, (req, res) => { ... })
    //
    // The middleware runs first. If it calls next(), the route
    // handler runs. If it calls res.json(), the route is blocked.
    // ============================================================

    const { getSession, refreshSession } = require('../db/sessions');

    // ============================================================
    // requireAuth — Protect any route from unauthenticated access
    // ============================================================
    // How the frontend sends the token:
    //   Header: Authorization: Bearer 550e8400-e29b-41d4-a716-...
    //
    // We extract the token, look it up in the database,
    // and if valid we attach the user object to req.user
    // so the route handler can use it.
    // ============================================================
    function requireAuth(req, res, next) {

    // 1. Get the Authorization header from the request
    const authHeader = req.headers['authorization'];

    // 2. Check if header exists and starts with "Bearer "
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({
        status : 'error',
        message: 'No authentication token provided. Please log in.'
        });
        // 401 = Unauthorized — you have not identified yourself
    }

    // 3. Extract just the token part (remove "Bearer " prefix)
    // "Bearer 550e8400-e29b-..." → "550e8400-e29b-..."
    const token = authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({
        status : 'error',
        message: 'Invalid token format.'
        });
    }

    // 4. Look up the token in the sessions database
    // getSession() also checks that expires_at > NOW()
    const session = getSession(token);

    if (!session) {
        return res.status(401).json({
        status : 'error',
        message: 'Session expired or invalid. Please log in again.'
        });
    }

    // 5. Token is valid! Refresh the expiry (sliding session)
    // This keeps the user logged in as long as they are active
    refreshSession(token);

    // 6. Attach user info to the request object
    // Now any route handler can access req.user to know who is calling
    req.user  = {
        id      : session.userId,
        username: session.username,
        role    : session.role,
    };
    req.token = token; // Also attach token for logout use

    // 7. Call next() to pass control to the actual route handler
    next();
    }

    // ============================================================
    // requireAdmin — Protect admin-only routes
    // ============================================================
    // This runs AFTER requireAuth (they are chained together).
    // By the time this runs, req.user is already populated.
    // We just check if the role is 'admin'.
    //
    // Usage:
    //   app.get('/api/admin/users', requireAuth, requireAdmin, handler)
    // ============================================================
    function requireAdmin(req, res, next) {

    // requireAuth must run first — req.user must exist
    if (!req.user) {
        return res.status(401).json({
        status : 'error',
        message: 'Authentication required.'
        });
    }

    // Check role
    if (req.user.role !== 'admin') {
        return res.status(403).json({
        status : 'error',
        message: 'Access forbidden. Admin privileges required.'
        // 403 = Forbidden — you ARE identified, but NOT allowed here
        // This is different from 401 (not identified at all)
        });
    }

    // User is admin — allow through
    next();
    }

    module.exports = { requireAuth, requireAdmin };