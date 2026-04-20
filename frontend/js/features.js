    // ============================================================
    // VaultX — frontend/js/features.js
    //
    // Advanced feature functions used across the app.
    // Import this file in any page that needs these features.
    //
    // Features:
    //   - Export vault to JSON file
    //   - Import from JSON file
    //   - Breach check display
    //   - Smart password suggestions
    // ============================================================

    // ============================================================
    // EXPORT VAULT
    // ============================================================
    // Fetches all passwords, gets decrypted export from backend,
    // and triggers a JSON file download in the browser.
    // ============================================================
    async function exportVault() {
    showToast('Preparing export...', 'info');

    const res = await apiFetch('/features/export');

    if (!res.ok) {
        showToast('Export failed: ' + res.message, 'error');
        return;
    }

    // Convert to JSON string with pretty formatting
    const jsonStr  = JSON.stringify(res.export, null, 2);

    // Create a downloadable blob
    // Blob = Binary Large Object — a file-like object in memory
    const blob     = new Blob([jsonStr], { type: 'application/json' });

    // Create a temporary download link and click it programmatically
    const url      = URL.createObjectURL(blob);
    const link     = document.createElement('a');
    link.href      = url;
    link.download  = `vaultx-export-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);

    // Release the blob URL from memory
    URL.revokeObjectURL(url);

    showToast(`Exported ${res.export.total_entries} passwords successfully!`, 'success');
    }

    // ============================================================
    // IMPORT VAULT
    // ============================================================
    // Opens a file picker, reads the JSON file,
    // sends it to the backend for import.
    // ============================================================
    async function importVault() {
    // Create a hidden file input and click it
    const input    = document.createElement('input');
    input.type     = 'file';
    input.accept   = '.json';

    input.onchange = async (e) => {
        const file = e.target.files[0];
        if (!file) return;

        // FileReader reads the file content as text
        const reader = new FileReader();

        reader.onload = async (event) => {
        try {
            const parsed = JSON.parse(event.target.result);

            // Support both direct array and our export format
            const entries = parsed.entries || parsed;

            if (!Array.isArray(entries)) {
            showToast('Invalid file format. Expected a JSON array or VaultX export.', 'error');
            return;
            }

            showToast(`Importing ${entries.length} entries...`, 'info');

            const res = await apiFetch('/features/import', {
            method: 'POST',
            body  : { entries },
            });

            if (res.ok) {
            showToast(res.message, 'success');
            // Reload the vault if we're on that page
            if (typeof loadVault === 'function') loadVault();
            } else {
            showToast(res.message || 'Import failed.', 'error');
            }

        } catch (parseErr) {
            showToast('Could not parse file. Make sure it is valid JSON.', 'error');
        }
        };

        reader.readAsText(file);
    };

    input.click();
    }

    // ============================================================
    // BREACH CHECK
    // ============================================================
    // Checks passwords against known breach database patterns.
    // Displays a modal with the results.
    // ============================================================
    async function runBreachCheck() {
    showToast('Checking passwords against breach database...', 'info');

    const res = await apiFetch('/features/breach-check');

    if (!res.ok) {
        showToast('Breach check failed.', 'error');
        return;
    }

    // Build result modal content
    const { total_checked, breached_count, breached_entries, safe_count } = res;

    const modalHTML = `
        <div style="text-align:center; margin-bottom:24px">
        <div style="font-size:48px; margin-bottom:12px">${breached_count === 0 ? '✅' : '⚠️'}</div>
        <div style="font-size:20px; font-weight:800; color:var(--text-primary)">
            ${breached_count === 0 ? 'All Clear!' : `${breached_count} Password${breached_count > 1 ? 's' : ''} Found in Breaches`}
        </div>
        <div style="font-size:13px; color:var(--text-muted); margin-top:6px">
            Checked ${total_checked} passwords — ${safe_count} safe, ${breached_count} at risk
        </div>
        </div>

        ${breached_entries.length > 0 ? `
        <div style="margin-bottom:16px">
            ${breached_entries.map(e => `
            <div style="display:flex; align-items:center; justify-content:space-between;
                padding:12px 16px; background:var(--danger-light); border-radius:8px;
                margin-bottom:8px; border-left:4px solid var(--danger)">
                <div>
                <div style="font-weight:700; color:var(--danger)">${e.platform}</div>
                <div style="font-size:12px; color:var(--text-muted)">Password found in known breach data</div>
                </div>
                <span style="font-size:11px; background:var(--danger); color:white;
                padding:3px 8px; border-radius:4px; font-weight:700">CHANGE NOW</span>
            </div>`).join('')}
        </div>
        ` : `
        <div style="background:var(--success-light); border-radius:8px; padding:16px;
            text-align:center; color:var(--success); font-weight:600; margin-bottom:16px">
            None of your passwords match known breach databases. Great work!
        </div>
        `}
        <button class="btn btn-primary btn-full" onclick="closeBreachModal()">
        <i class="fas fa-check"></i> Got it
        </button>
    `;

    // Show in a modal
    let modal = document.getElementById('breach-modal');
    if (!modal) {
        modal = document.createElement('div');
        modal.id = 'breach-modal';
        modal.style.cssText = `
        position:fixed; inset:0; background:rgba(0,0,0,0.6);
        backdrop-filter:blur(4px); z-index:300;
        display:flex; align-items:center; justify-content:center;
        `;
        document.body.appendChild(modal);
    }

    modal.innerHTML = `
        <div style="background:var(--bg-card); border-radius:20px; padding:32px;
        max-width:480px; width:90%; box-shadow:var(--shadow-lg)">
        ${modalHTML}
        </div>
    `;
    modal.style.display = 'flex';
    }

    function closeBreachModal() {
    const modal = document.getElementById('breach-modal');
    if (modal) modal.style.display = 'none';
    }

    // ============================================================
    // SMART SUGGESTIONS
    // ============================================================
    // Gets AI-style password suggestions for a specific platform.
    // Called when user starts typing platform name in the add form.
    // ============================================================
    async function getSmartSuggestions(platform) {
    if (!platform || platform.length < 3) return [];

    const res = await apiFetch(`/features/suggestions/${encodeURIComponent(platform)}`);
    if (!res.ok) return [];

    return res.suggestions || [];
    }

    // ============================================================
    // PASSWORD GENERATOR (client-side, no API needed)
    // ============================================================
    // Generates a strong password using Web Crypto API.
    // More secure than Math.random() which is not cryptographic.
    // ============================================================
    function generateStrongPassword(length = 16, options = {}) {
    const {
        upper   = true,
        lower   = true,
        numbers = true,
        special = true,
    } = options;

    let chars = '';
    if (upper)   chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (lower)   chars += 'abcdefghijklmnopqrstuvwxyz';
    if (numbers) chars += '0123456789';
    if (special) chars += '!@#$%^&*()_+-=[]{}|;:,.<>?';

    if (!chars) return '';

    // Use cryptographically secure random number generation
    const array = new Uint32Array(length);
    crypto.getRandomValues(array);

    return Array.from(array, n => chars[n % chars.length]).join('');
    }

    // ============================================================
    // DUPLICATE PASSWORD DETECTOR (client-side)
    // ============================================================
    // Warns user when they try to save a password that matches
    // an existing one. Runs in the add/edit modal.
    // ============================================================
    function checkForDuplicates(newPassword, existingEntries, currentId = null) {
    const matches = existingEntries.filter(e =>
        e.password === newPassword &&
        e.id !== parseInt(currentId)
    );

    if (matches.length > 0) {
        const platforms = matches.map(e => e.platform).join(', ');
        return {
        isDuplicate: true,
        message    : `⚠️ This password is already used on: ${platforms}. Consider using a unique password.`,
        };
    }

    return { isDuplicate: false };
    }