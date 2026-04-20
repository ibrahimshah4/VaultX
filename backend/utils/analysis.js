    // ============================================================
    // VaultX — backend/utils/analysis.js
    //
    // The Behavioral Psychology & Pattern Analysis Engine.
    //
    // This module analyzes password habits and patterns.
    // It is the most academically unique feature of VaultX.
    //
    // VISIBILITY RULES:
    //   - Raw pattern data    → Admin only
    //   - Personal score      → User sees their own
    //   - Personality profile → User sees their own (friendly version)
    //   - System-wide stats   → Admin only
    //
    // This file contains PURE functions — they take data as input
    // and return analysis results. No database calls here.
    // Database calls happen in the routes that use these functions.
    // ============================================================

    // ============================================================
    // PATTERN 1 — BIRTH YEAR DETECTION
    // ============================================================
    // Checks if a password contains a year between 1950 and 2010.
    // This is the most common weak password pattern globally.
    // Example: "john1998", "ali2001!", "sara1995@"
    // ============================================================
    function hasBirthYear(password) {
    const birthYearPattern = /19[5-9]\d|200[0-9]|201[0-0]/;
    return birthYearPattern.test(password);
    }

    // ============================================================
    // PATTERN 2 — KEYBOARD WALK DETECTION
    // ============================================================
    // Detects sequential keyboard patterns.
    // These are extremely easy to crack with dictionary attacks.
    // Examples: qwerty, asdf, zxcv, 1234, 4321
    // ============================================================
    function hasKeyboardWalk(password) {
    const walks = [
        'qwerty', 'qwert', 'werty',
        'asdfgh', 'asdf', 'sdfg',
        'zxcvbn', 'zxcv',
        '123456', '12345', '1234', '123',
        '654321', '54321', '4321',
        'abcdef', 'abcd',
    ];
    const lower = password.toLowerCase();
    return walks.some(walk => lower.includes(walk));
    }

    // ============================================================
    // PATTERN 3 — DICTIONARY WORD DETECTION
    // ============================================================
    // Checks if the password contains common dictionary words.
    // Dictionary attacks try these words first — they are very weak.
    // ============================================================
    function hasDictionaryWord(password) {
    const commonWords = [
        'password', 'pass', 'admin', 'login', 'welcome',
        'monkey', 'dragon', 'master', 'sunshine', 'princess',
        'football', 'shadow', 'superman', 'batman', 'letmein',
        'iloveyou', 'trustno', 'hello', 'charlie', 'donald',
        'access', 'secret', 'cookie', 'killer', 'soccer',
    ];
    const lower = password.toLowerCase();
    return commonWords.some(word => lower.includes(word));
    }

    // ============================================================
    // PATTERN 4 — PLATFORM NAME IN PASSWORD
    // ============================================================
    // Detects if the user used the platform name as part of password.
    // Example: platform="Facebook" password="facebook123"
    // This is extremely common and extremely weak.
    // ============================================================
    function hasPlatformName(password, platform) {
    if (!platform) return false;
    const lower         = password.toLowerCase();
    const platformLower = platform.toLowerCase();
    return lower.includes(platformLower);
    }

    // ============================================================
    // PATTERN 5 — PASSWORD AGE CHECK
    // ============================================================
    // Checks if a password hasn't been changed in 90+ days.
    // Security best practice = change passwords regularly.
    // ============================================================
    function isPasswordOld(updatedAt, daysThreshold = 90) {
    if (!updatedAt) return false;
    const updated  = new Date(updatedAt);
    const now      = new Date();
    const diffDays = Math.floor((now - updated) / (1000 * 60 * 60 * 24));
    return diffDays >= daysThreshold;
    }

    // ============================================================
    // PATTERN 6 — BASE WORD VARIATION DETECTION
    // ============================================================
    // Detects if user uses same base word with minor changes.
    // Example: pass1, pass2, pass3 or password! and password@
    // We look for entries where first 4+ chars are identical.
    // ============================================================
    function findBaseWordVariations(passwords) {
    // Group passwords by their first 4 characters
    const groups = {};
    passwords.forEach(p => {
        if (p.length >= 4) {
        const base = p.substring(0, 4).toLowerCase();
        if (!groups[base]) groups[base] = 0;
        groups[base]++;
        }
    });
    // Return true if any base word appears 2+ times
    return Object.values(groups).some(count => count >= 2);
    }

    // ============================================================
    // PATTERN 7 — REUSE DETECTION
    // ============================================================
    // Checks if the same password is used on multiple platforms.
    // This is the most dangerous pattern — one breach = all breached.
    // Note: We compare encrypted values (same password = same plain text)
    // ============================================================
    function findReusedPasswords(entries) {
    // Group entries by their decrypted password value
    const passwordGroups = {};
    entries.forEach(entry => {
        const pwd = entry.password; // Already decrypted at this point
        if (!pwd) return;
        if (!passwordGroups[pwd]) passwordGroups[pwd] = [];
        passwordGroups[pwd].push(entry.platform);
    });

    // Find any password used more than once
    const reused = [];
    Object.entries(passwordGroups).forEach(([pwd, platforms]) => {
        if (platforms.length > 1) {
        reused.push({
            platforms,
            count: platforms.length,
        });
        }
    });

    return reused; // Array of reused password groups
    }

    // ============================================================
    // ANALYZE A SINGLE PASSWORD ENTRY
    // ============================================================
    // Runs all pattern checks on one password entry.
    // Returns a detailed risk report for that entry.
    // ============================================================
    function analyzeEntry(entry) {
    const password = entry.password || '';
    const platform = entry.platform || '';

    const patterns = {
        birth_year    : hasBirthYear(password),
        keyboard_walk : hasKeyboardWalk(password),
        dictionary    : hasDictionaryWord(password),
        platform_name : hasPlatformName(password, platform),
        old_password  : isPasswordOld(entry.updated_at),
    };

    // Calculate how many bad patterns were found
    const patternCount = Object.values(patterns).filter(Boolean).length;

    // Risk level based on pattern count
    let risk = 'low';
    if (patternCount >= 1) risk = 'medium';
    if (patternCount >= 2) risk = 'high';
    if (entry.password_strength === 'weak') risk = 'high';

    return {
        entry_id : entry.id,
        platform,
        patterns,
        risk,
        strength : entry.password_strength,
    };
    }

    // ============================================================
    // ANALYZE ALL ENTRIES FOR A USER
    // ============================================================
    // Full analysis of a user's entire vault.
    // Returns a comprehensive security report.
    // ============================================================
    function analyzeUserVault(entries) {
    if (!entries || entries.length === 0) {
        return {
        total           : 0,
        security_score  : 0,
        personality     : 'No Data',
        patterns        : {},
        reused_passwords: [],
        entry_analysis  : [],
        suggestions     : ['Start by adding your first password to get a security analysis.'],
        };
    }

    // Run individual analysis on each entry
    const entryAnalysis = entries.map(analyzeEntry);

    // Count pattern occurrences across all entries
    const patternCounts = {
        birth_year    : entryAnalysis.filter(e => e.patterns.birth_year).length,
        keyboard_walk : entryAnalysis.filter(e => e.patterns.keyboard_walk).length,
        dictionary    : entryAnalysis.filter(e => e.patterns.dictionary).length,
        platform_name : entryAnalysis.filter(e => e.patterns.platform_name).length,
        old_password  : entryAnalysis.filter(e => e.patterns.old_password).length,
    };

    // Find reused passwords
    const reusedPasswords = findReusedPasswords(entries);

    // Check base word variations
    const passwords       = entries.map(e => e.password || '');
    const hasVariations   = findBaseWordVariations(passwords);

    // Strength counts
    const total  = entries.length;
    const weak   = entries.filter(e => e.password_strength === 'weak').length;
    const medium = entries.filter(e => e.password_strength === 'medium').length;
    const strong = entries.filter(e => e.password_strength === 'strong').length;

    // ── Security Score Calculation ───────────────────────────
    // Start at 100, deduct points for each problem found
    let score = 100;

    // Deduct for weak passwords
    score -= (weak * 15);

    // Deduct for medium passwords
    score -= (medium * 5);

    // Deduct for patterns
    score -= (patternCounts.birth_year    * 8);
    score -= (patternCounts.keyboard_walk * 10);
    score -= (patternCounts.dictionary    * 8);
    score -= (patternCounts.platform_name * 6);
    score -= (patternCounts.old_password  * 5);

    // Deduct for reused passwords
    score -= (reusedPasswords.length * 20);

    // Deduct for base word variations
    if (hasVariations) score -= 10;

    // Clamp score between 0 and 100
    score = Math.max(0, Math.min(100, Math.round(score)));

    // ── Personality Profile ──────────────────────────────────
    const personality = determinePersonality({
        weak, medium, strong, total,
        patternCounts,
        reusedPasswords,
        hasVariations,
    });

    // ── Smart Suggestions ────────────────────────────────────
    const suggestions = generateSuggestions({
        weak, patternCounts,
        reusedPasswords, hasVariations,
        score,
    });

    return {
        total,
        weak,
        medium,
        strong,
        security_score  : score,
        personality,
        patterns        : patternCounts,
        reused_passwords: reusedPasswords,
        has_variations  : hasVariations,
        entry_analysis  : entryAnalysis,
        suggestions,
    };
    }

    // ============================================================
    // PERSONALITY PROFILER
    // ============================================================
    // Determines the user's "password personality" based on their
    // overall patterns. Used for friendly feedback on the frontend.
    // ============================================================
    function determinePersonality({ weak, medium, strong, total, patternCounts, reusedPasswords, hasVariations }) {
    const weakRatio   = weak / total;
    const strongRatio = strong / total;

    // Security Conscious — mostly strong, few patterns
    if (strongRatio >= 0.7 && reusedPasswords.length === 0) {
        return {
        type       : 'Security Conscious',
        emoji      : '🛡️',
        description: 'You take security seriously. Most of your passwords are strong and unique.',
        advice     : 'Keep it up! Consider updating any passwords older than 90 days.',
        };
    }

    // Pattern Builder — uses variations of same base word
    if (hasVariations || patternCounts.birth_year > 1) {
        return {
        type       : 'Pattern Builder',
        emoji      : '🔄',
        description: 'You tend to use variations of the same base word or pattern across passwords.',
        advice     : 'Try using the VaultX password generator for truly random passwords.',
        };
    }

    // Personal Attachment — uses personal info
    if (patternCounts.birth_year > 0 || patternCounts.platform_name > 1) {
        return {
        type       : 'Personal Attachment',
        emoji      : '👤',
        description: 'You use personal information like years or names in your passwords.',
        advice     : 'Personal info is the first thing hackers try. Use random passwords instead.',
        };
    }

    // Convenience Seeker — mostly weak, lots of reuse
    if (weakRatio >= 0.5 || reusedPasswords.length >= 2) {
        return {
        type       : 'Convenience Seeker',
        emoji      : '⚡',
        description: 'You prioritize easy-to-remember passwords over security.',
        advice     : 'Let VaultX remember your passwords — use strong unique ones for each platform.',
        };
    }

    // Average User
    return {
        type       : 'Average User',
        emoji      : '👍',
        description: 'Your password security is average — some strong, some weak.',
        advice     : 'Focus on fixing your weak passwords first, starting with banking and email.',
    };
    }

    // ============================================================
    // SMART SUGGESTIONS GENERATOR
    // ============================================================
    // Generates actionable, prioritized suggestions based on analysis.
    // Shown to users on their Security Analysis page.
    // ============================================================
    function generateSuggestions({ weak, patternCounts, reusedPasswords, hasVariations, score }) {
    const suggestions = [];

    if (reusedPasswords.length > 0) {
        const platforms = reusedPasswords[0].platforms.join(', ');
        suggestions.push(`🚨 Critical: You are reusing the same password on ${platforms}. Change these immediately — one breach compromises all.`);
    }

    if (weak > 0) {
        suggestions.push(`⚠️ You have ${weak} weak password(s). Use the VaultX generator to create strong replacements.`);
    }

    if (patternCounts.keyboard_walk > 0) {
        suggestions.push(`⌨️ ${patternCounts.keyboard_walk} password(s) contain keyboard patterns like "qwerty" or "12345" — these are cracked in seconds.`);
    }

    if (patternCounts.birth_year > 0) {
        suggestions.push(`📅 ${patternCounts.birth_year} password(s) contain what appears to be a birth year — hackers always try these.`);
    }

    if (patternCounts.dictionary > 0) {
        suggestions.push(`📖 ${patternCounts.dictionary} password(s) contain common dictionary words — vulnerable to dictionary attacks.`);
    }

    if (patternCounts.platform_name > 0) {
        suggestions.push(`🏷️ ${patternCounts.platform_name} password(s) include the platform name — this is the first thing attackers try.`);
    }

    if (patternCounts.old_password > 0) {
        suggestions.push(`🕐 ${patternCounts.old_password} password(s) haven't been updated in 90+ days. Regular rotation improves security.`);
    }

    if (hasVariations) {
        suggestions.push(`🔄 You appear to use variations of the same base password. Each platform should have a completely unique password.`);
    }

    if (score === 100) {
        suggestions.push(`🏆 Perfect score! Your vault is excellently secured. Keep maintaining these habits.`);
    }

    if (suggestions.length === 0) {
        suggestions.push(`✅ No major issues detected. Keep using strong, unique passwords for each platform.`);
    }

    return suggestions;
    }

    // ============================================================
    // ADMIN SYSTEM ANALYTICS
    // ============================================================
    // Aggregates analysis across ALL users for admin dashboard.
    // This is what the admin sees — never exposed to regular users.
    // ============================================================
    function generateSystemAnalytics(allUsersData) {
    const totalUsers     = allUsersData.length;
    if (totalUsers === 0) return { totalUsers: 0 };

    const totalPasswords = allUsersData.reduce((sum, u) => sum + u.total, 0);
    const avgScore       = Math.round(
        allUsersData.reduce((sum, u) => sum + u.security_score, 0) / totalUsers
    );

    // Personality distribution
    const personalities = {};
    allUsersData.forEach(u => {
        const type = u.personality?.type || 'Unknown';
        personalities[type] = (personalities[type] || 0) + 1;
    });

    // Risk distribution
    const highRisk   = allUsersData.filter(u => u.security_score < 40).length;
    const mediumRisk = allUsersData.filter(u => u.security_score >= 40 && u.security_score < 70).length;
    const lowRisk    = allUsersData.filter(u => u.security_score >= 70).length;

    // Pattern prevalence across all users
    const patternPrevalence = {
        birth_year    : allUsersData.filter(u => u.patterns?.birth_year > 0).length,
        keyboard_walk : allUsersData.filter(u => u.patterns?.keyboard_walk > 0).length,
        dictionary    : allUsersData.filter(u => u.patterns?.dictionary > 0).length,
        platform_name : allUsersData.filter(u => u.patterns?.platform_name > 0).length,
        reused        : allUsersData.filter(u => u.reused_passwords?.length > 0).length,
    };

    return {
        totalUsers,
        totalPasswords,
        avgScore,
        personalities,
        riskDistribution: { highRisk, mediumRisk, lowRisk },
        patternPrevalence,
    };
    }



    //Phase 7
    // ============================================================
    // BREACH PATTERN CHECKER
    // ============================================================
    // Checks if a password matches patterns from known data breaches.
    // We cannot connect to real breach APIs (requires paid services)
    // so we simulate this with the most commonly breached passwords
    // and patterns. In production, you would use the HaveIBeenPwned API.
    //
    // The top 100 most commonly found passwords in data breaches.
    // These appear in millions of leaked credential databases.
    // ============================================================
    const BREACHED_PASSWORDS = [
    '123456', 'password', '123456789', '12345678', '12345',
    '1234567', 'password1', 'iloveyou', 'admin', 'letmein',
    'monkey', '1234567890', 'qwerty', 'abc123', '111111',
    'dragon', 'master', 'sunshine', 'princess', 'welcome',
    'shadow', 'superman', 'michael', 'qwerty123', 'superman1',
    'batman', '696969', '123123', 'football', 'baseball',
    'soccer', 'pass@123', 'pass123', 'trustno1', 'default',
    'passw0rd', 'password123', 'qwertyuiop', 'login', 'hello',
    'charlie', 'donald', 'password2', '1111111', '666666',
    'love123', 'sunshine1', 'testing', 'test1234', 'mypass',
    ];

    function checkBreachPatterns(password) {
    if (!password) return { breached: false, reason: null };

    const lower = password.toLowerCase();

    // Check exact match against known breached passwords
    if (BREACHED_PASSWORDS.includes(lower)) {
        return {
        breached: true,
        reason  : 'This exact password appears in known data breach databases.',
        };
    }

    // Check if password is purely sequential numbers
    if (/^[0-9]+$/.test(password) && password.length <= 8) {
        return {
        breached: true,
        reason  : 'All-numeric short passwords are among the first tried in attacks.',
        };
    }

    // Check for repeated characters (aaaa, 1111)
    if (/^(.)\1+$/.test(password)) {
        return {
        breached: true,
        reason  : 'Passwords made of a single repeated character are extremely weak.',
        };
    }

    return { breached: false, reason: null };
    }

// Also add checkBreachPatterns to module.exports

    module.exports = {
    analyzeUserVault,
    analyzeEntry,
    generateSystemAnalytics,
    findReusedPasswords,
    hasBirthYear,
    hasKeyboardWalk,
    hasDictionaryWord,
    hasPlatformName,
    isPasswordOld,
    checkBreachPatterns,
    };