    // ============================================================
    // VaultX — frontend/js/api.js
    //
    // This file is the ONLY place that talks to the backend API.
    // All other frontend JS files import functions from here.
    //
    // This is the frontend equivalent of the DAL pattern —
    // centralized API communication, clean and reusable.
    // ============================================================

    const API_BASE = 'http://localhost:3000/api';

    // ============================================================
    // TOKEN MANAGEMENT
    // ============================================================
    // We store the session token in localStorage.
    // localStorage persists between page refreshes.
    // sessionStorage would clear when browser tab closes.
    // ============================================================
    const Auth = {
        getToken : ()          => localStorage.getItem('vaultx_token'),
        setToken : (token)     => localStorage.setItem('vaultx_token', token),
        removeToken: ()        => localStorage.removeItem('vaultx_token'),
        getUser  : ()          => JSON.parse(localStorage.getItem('vaultx_user') || 'null'),
        setUser  : (user)      => localStorage.setItem('vaultx_user', JSON.stringify(user)),
        removeUser: ()         => localStorage.removeItem('vaultx_user'),
        isLoggedIn: ()         => !!localStorage.getItem('vaultx_token'),
        isAdmin  : ()          => Auth.getUser()?.role === 'admin',
    };

    // ============================================================
    // BASE FETCH FUNCTION
    // ============================================================
    // All API calls go through this function.
    // It automatically adds the Authorization header,
    // handles errors, and returns parsed JSON.
    // ============================================================
    async function apiFetch(endpoint, options = {}) {
    const token = Auth.getToken();

    const config = {
        headers: {
        'Content-Type': 'application/json',
        ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
        ...options.headers,
        },
        ...options,
    };

    if (options.body && typeof options.body === 'object') {
        config.body = JSON.stringify(options.body);
    }

    try {
        const response = await fetch(`${API_BASE}${endpoint}`, config);
        const data     = await response.json();

        // If 401 — session expired, redirect to login
        if (response.status === 401) {
        Auth.removeToken();
        Auth.removeUser();
        if (!window.location.pathname.includes('login')) {
            window.location.href = '/pages/index.html';
        }
        return { error: true, message: data.message };
        }

        return { ok: response.ok, status: response.status, ...data };

    } catch (err) {
        console.error('API Error:', err);
        return { error: true, message: 'Cannot connect to server. Is it running?' };
    }
    }

    // ============================================================
    // AUTH API
    // ============================================================
    const AuthAPI = {
    register : (username, password) =>
        apiFetch('/auth/register', { method: 'POST', body: { username, password } }),

    login    : async (username, password) => {
        const res = await apiFetch('/auth/login', { method: 'POST', body: { username, password } });
        if (res.ok) {
        Auth.setToken(res.token);
        Auth.setUser(res.user);
        }
        return res;
    },

    logout   : async () => {
        await apiFetch('/auth/logout', { method: 'POST' });
        Auth.removeToken();
        Auth.removeUser();
        window.location.href = '/pages/index.html';
    },

    me       : () => apiFetch('/auth/me'),
    };

    // ============================================================
    // PASSWORDS API
    // ============================================================
    const PasswordsAPI = {
    getAll   : ()         => apiFetch('/passwords'),
    getOne   : (id)       => apiFetch(`/passwords/${id}`),
    create   : (data)     => apiFetch('/passwords', { method: 'POST', body: data }),
    update   : (id, data) => apiFetch(`/passwords/${id}`, { method: 'PUT', body: data }),
    delete   : (id)       => apiFetch(`/passwords/${id}`, { method: 'DELETE' }),
    search   : (q)        => apiFetch(`/passwords/search?q=${encodeURIComponent(q)}`),
    favorite : (id)       => apiFetch(`/passwords/${id}/favorite`, { method: 'PATCH' }),
    stats    : ()         => apiFetch('/passwords/stats/summary'),
    };

    // ============================================================
    // ANALYSIS API
    // ============================================================
    const AnalysisAPI = {
    myReport    : () => apiFetch('/analysis/my-report'),
    suggestions : () => apiFetch('/analysis/suggestions'),
    personality : () => apiFetch('/analysis/personality'),
    };

    // ============================================================
    // ADMIN API
    // ============================================================
    const AdminAPI = {
    users       : ()       => apiFetch('/admin/users'),
    analytics   : ()       => apiFetch('/admin/analytics'),
    patterns    : ()       => apiFetch('/admin/patterns'),
    auditLog    : (action) => apiFetch(`/admin/audit-log${action ? `?action=${action}` : ''}`),
    platformRisk: ()       => apiFetch('/admin/platform-risk'),
    };

    // ============================================================
    // UTILITY FUNCTIONS
    // ============================================================

    // Show toast notification
    function showToast(message, type = 'info', duration = 3500) {
    const container = document.getElementById('toast-container') ||
        (() => {
        const el = document.createElement('div');
        el.id = 'toast-container';
        el.className = 'toast-container';
        document.body.appendChild(el);
        return el;
        })();

    const icons = { success: 'fa-check-circle', error: 'fa-times-circle', warning: 'fa-exclamation-triangle', info: 'fa-info-circle' };

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `
        <i class="fas ${icons[type] || icons.info}" style="color: var(--${type === 'info' ? 'blue' : type === 'success' ? 'success' : type === 'error' ? 'danger' : 'warning'})"></i>
        <span class="toast-message">${message}</span>
    `;
    container.appendChild(toast);
    setTimeout(() => { toast.style.opacity = '0'; setTimeout(() => toast.remove(), 300); }, duration);
    }

    // Copy text to clipboard
    async function copyToClipboard(text, label = 'Password') {
    try {
        await navigator.clipboard.writeText(text);
        showToast(`${label} copied to clipboard!`, 'success');
        return true;
    } catch {
        showToast('Copy failed. Please copy manually.', 'error');
        return false;
    }
    }

    // Format date nicely
    function formatDate(dateStr) {
    if (!dateStr) return 'Never';
    return new Date(dateStr).toLocaleDateString('en-US', {
        year: 'numeric', month: 'short', day: 'numeric',
    });
    }

    // Get platform initial for icon
    function getPlatformInitial(platform) {
    return platform ? platform.charAt(0).toUpperCase() : '?';
    }

    // Get platform color
    function getPlatformColor(platform) {
    const colors = ['#2E75B6','#1E7145','#C55A11','#5B2C6F','#C00000','#006666','#B8860B'];
    let hash = 0;
    for (let i = 0; i < platform.length; i++) hash = platform.charCodeAt(i) + ((hash << 5) - hash);
    return colors[Math.abs(hash) % colors.length];
    }

    // Guard: redirect to login if not authenticated
    function requireLogin() {
    if (!Auth.isLoggedIn()) {
        window.location.href = '/pages/index.html';
        return false;
    }
    return true;
    }

    // Guard: redirect if not admin
    function requireAdmin() {
    if (!Auth.isAdmin()) {
        window.location.href = '/pages/dashboard.html';
        return false;
    }
    return true;
    }

    // Set active nav item
    function setActiveNav(page) {
    document.querySelectorAll('.nav-item').forEach(item => {
        item.classList.toggle('active', item.dataset.page === page);
    });
    }

    function toggleMobileSidebar() {
    const sidebar = document.querySelector('.sidebar');
    if (!sidebar) return;
    const backdrop = document.getElementById('sidebar-backdrop');
    sidebar.classList.toggle('open');
    if (sidebar.classList.contains('open')) {
        if (!backdrop) {
        const overlay = document.createElement('div');
        overlay.id = 'sidebar-backdrop';
        overlay.className = 'sidebar-backdrop visible';
        overlay.onclick = toggleMobileSidebar;
        document.body.appendChild(overlay);
        } else {
        backdrop.classList.add('visible');
        }
    } else {
        if (backdrop) backdrop.classList.remove('visible');
    }
    }

    function initMobileSidebarButton() {
    const topbarRight = document.querySelector('.topbar .topbar-right');
    if (!topbarRight) return;
    if (document.getElementById('mobile-sidebar-btn')) return;

    const button = document.createElement('button');
    button.id = 'mobile-sidebar-btn';
    button.className = 'topbar-btn';
    button.type = 'button';
    button.title = 'Open menu';
    button.innerHTML = '<i class="fas fa-bars"></i>';
    button.onclick = toggleMobileSidebar;
    topbarRight.prepend(button);
    }

    window.addEventListener('load', initMobileSidebarButton);

    // Load user info into sidebar
    function loadUserInfo() {
    const user = Auth.getUser();
    if (!user) return;
    const nameEl   = document.getElementById('sidebar-username');
    const roleEl   = document.getElementById('sidebar-role');
    const avatarEl = document.getElementById('sidebar-avatar');
    if (nameEl)   nameEl.textContent   = user.username;
    if (roleEl)   roleEl.textContent   = user.role;
    if (avatarEl) avatarEl.textContent = user.username.charAt(0).toUpperCase();
    }

    // Dark mode toggle
    function initTheme() {
    const saved = localStorage.getItem('vaultx_theme') || 'light';
    document.documentElement.setAttribute('data-theme', saved);
    }

    function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme');
    const next    = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('vaultx_theme', next);
    }

    // Initialize theme on load
    initTheme();