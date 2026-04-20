    // ============================================================
    // VaultX — backend/routes/auth.js
    //
    // This file defines all authentication API endpoints:
    //   POST /api/auth/register  → Create new account
    //   POST /api/auth/login     → Login and get session token
    //   POST /api/auth/logout    → Invalidate session token
    //   GET  /api/auth/me        → Get current user info
    //
    // HOW ROUTES WORK:
    //   router.post('/register', handler) defines an endpoint.
    //   When the frontend calls POST /api/auth/register,
    //   Express matches it here and runs the handler function.
    //
    //   req = the incoming request (headers, body, params)
    //   res = our response back to the frontend
    // ============================================================

    const express  = require('express');
    const bcrypt   = require('bcryptjs');
    const router   = express.Router();

    // Import our DAL functions from Phase 2
    const { createUser, getUserByUsername, updateLastLogin, usernameExists } = require('../db/users');
    const { createSession, deleteSession, deleteAllUserSessions }            = require('../db/sessions');
    const { logAction, ACTIONS }                                              = require('../db/audit');
    const { requireAuth }                                                     = require('../middleware/auth');

    // ============================================================
    // HELPER: Send consistent responses
    // ============================================================
    // Instead of typing res.status(200).json({...}) every time,
    // we use these helpers for clean, consistent API responses.
    const ok   = (res, data, code = 200) => res.status(code).json({ status: 'success', ...data });
    const fail = (res, message, code = 400) => res.status(code).json({ status: 'error', message });

    // ============================================================
    // POST /api/auth/register
    // ============================================================
    // Creates a new user account.
    //
    // Expected request body:
    //   { "username": "ibrahim", "password": "myMasterPass123!" }
    //
    // Steps:
    //   1. Validate input (not empty, password strong enough)
    //   2. Check username is not already taken
    //   3. Hash the password with bcrypt
    //   4. Save user to database
    //   5. Log the registration action
    //   6. Return success
    // ============================================================
    router.post('/register', async (req, res) => {
    try {
        const { username, password } = req.body;

        // ── Step 1: Input Validation ──────────────────────────
        // Never trust data from the frontend — always validate server-side
        if (!username || !password) {
        return fail(res, 'Username and password are required.');
        }

        if (username.trim().length < 3) {
        return fail(res, 'Username must be at least 3 characters long.');
        }

        if (password.length < 8) {
        return fail(res, 'Master password must be at least 8 characters long.');
        }

        // ── Step 2: Check for duplicate username ─────────────
        if (usernameExists(username.trim())) {
        return fail(res, 'This username is already taken. Please choose another.');
        }

        // ── Step 3: Hash the password ─────────────────────────
        // bcrypt.hash() is ASYNC — it takes time to compute (by design).
        // saltRounds=12 means 2^12 = 4096 iterations — strong but not too slow.
        // We use await because this is an async operation.
        const saltRounds   = 12;
        const hashedPassword = await bcrypt.hash(password, saltRounds);
        // hashedPassword looks like: "$2b$12$eW3r5TKoQz..."
        // The original password is now gone — we only store this hash

        // ── Step 4: Save to database ──────────────────────────
        const userId = createUser(username.trim(), hashedPassword);

        // ── Step 5: Log the action ────────────────────────────
        logAction(userId, ACTIONS.REGISTER, `New account: ${username}`);

        // ── Step 6: Return success ────────────────────────────
        return ok(res, {
        message: 'Account created successfully! You can now log in.',
        userId,
        }, 201); // 201 = Created (not just 200 OK)

    } catch (err) {
        console.error('Register error:', err);
        return fail(res, 'Registration failed. Please try again.', 500);
    }
    });

    // ============================================================
    // POST /api/auth/login
    // ============================================================
    // Authenticates a user and returns a session token.
    //
    // Expected request body:
    //   { "username": "ibrahim", "password": "myMasterPass123!" }
    //
    // Steps:
    //   1. Validate input
    //   2. Find user by username
    //   3. Compare password with stored hash using bcrypt
    //   4. Create session token
    //   5. Update last login timestamp
    //   6. Log the action
    //   7. Return token + user info
    // ============================================================
    router.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        // ── Step 1: Validate input ────────────────────────────
        if (!username || !password) {
        return fail(res, 'Username and password are required.');
        }

        // ── Step 2: Find user ─────────────────────────────────
        const user = getUserByUsername(username.trim());

        if (!user) {
        // SECURITY NOTE: We say "invalid credentials" NOT "user not found"
        // Telling attackers which part is wrong helps them narrow attacks
        logAction(null, ACTIONS.LOGIN_FAILED, `Unknown username: ${username}`);
        return fail(res, 'Invalid username or password.', 401);
        }

        // ── Step 3: Compare password with hash ───────────────
        // bcrypt.compare() hashes the typed password the same way
        // and compares the results. Returns true or false.
        const passwordMatch = await bcrypt.compare(password, user.master_password);

        if (!passwordMatch) {
        logAction(user.id, ACTIONS.LOGIN_FAILED, 'Wrong password');
        return fail(res, 'Invalid username or password.', 401);
        }

        // ── Step 4: Create session token ─────────────────────
        // uuidv4() generates a random unique string
        // Stored in sessions table with 30-minute expiry
        const token = createSession(user.id);

        // ── Step 5: Update last login ─────────────────────────
        updateLastLogin(user.id);

        // ── Step 6: Log the action ────────────────────────────
        logAction(user.id, ACTIONS.LOGIN, `Logged in successfully`);

        // ── Step 7: Return token ──────────────────────────────
        return ok(res, {
        message: 'Login successful!',
        token,                    // Frontend stores this and sends it with every request
        user: {
            id      : user.id,
            username: user.username,
            role    : user.role,
        }
        });

    } catch (err) {
        console.error('Login error:', err);
        return fail(res, 'Login failed. Please try again.', 500);
    }
    });

    // ============================================================
    // POST /api/auth/logout
    // ============================================================
    // Invalidates the current session token.
    // requireAuth middleware runs first to verify the token exists.
    //
    // After this, the token is deleted from the database.
    // Even if someone intercepted the token, it now does nothing.
    // ============================================================
    router.post('/logout', requireAuth, (req, res) => {
    try {
        // req.token was set by requireAuth middleware
        deleteSession(req.token);

        logAction(req.user.id, ACTIONS.LOGOUT, 'Logged out');

        return ok(res, { message: 'Logged out successfully.' });

    } catch (err) {
        console.error('Logout error:', err);
        return fail(res, 'Logout failed.', 500);
    }
    });

    // ============================================================
    // GET /api/auth/me
    // ============================================================
    // Returns the currently logged-in user's information.
    // Used by the frontend to show the username in the header,
    // check the user's role, and verify the session is still valid.
    //
    // requireAuth runs first — if no valid token, this never runs.
    // ============================================================
    router.get('/me', requireAuth, (req, res) => {
    // req.user was populated by requireAuth middleware
    return ok(res, { user: req.user });
    });

    module.exports = router;