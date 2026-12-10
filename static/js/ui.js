(function () {
    // --- Theme management (dark by default for cyber aesthetic) ---
    const THEME_KEY = 'bprx_theme';

    function applyTheme(theme) {
        document.documentElement.setAttribute('data-bs-theme', theme);
        localStorage.setItem(THEME_KEY, theme);
        document.querySelectorAll('[data-theme-toggle-icon]').forEach(icon => {
            icon.className = theme === 'dark' ? 'bi bi-sun-fill' : 'bi bi-moon-stars-fill';
        });
        document.querySelectorAll('[data-theme-toggle-label]').forEach(label => {
            label.textContent = theme === 'dark' ? 'Mode Clair' : 'Mode Sombre';
        });
    }

    const savedTheme = localStorage.getItem(THEME_KEY) || 'dark';
    applyTheme(savedTheme);

    document.addEventListener('DOMContentLoaded', () => {
        applyTheme(localStorage.getItem(THEME_KEY) || 'dark');

        document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
            btn.addEventListener('click', () => {
                const current = document.documentElement.getAttribute('data-bs-theme') || 'dark';
                applyTheme(current === 'dark' ? 'light' : 'dark');
            });
        });

        // Mobile sidebar toggle
        const sidebar = document.getElementById('app-sidebar');
        const backdrop = document.getElementById('sidebar-backdrop');
        const openBtn = document.getElementById('mobile-menu-toggle');

        function closeSidebar() {
            if (sidebar) sidebar.classList.remove('show');
            if (backdrop) backdrop.classList.remove('show');
        }

        if (openBtn && sidebar) {
            openBtn.addEventListener('click', () => {
                sidebar.classList.toggle('show');
                if (backdrop) backdrop.classList.toggle('show');
            });
        }
        if (backdrop) {
            backdrop.addEventListener('click', closeSidebar);
        }
    });

    // --- Bootstrap Toast helper ---
    window.showToast = function (message, type = 'info') {
        const container = document.getElementById('toast-container');
        if (!container || typeof bootstrap === 'undefined') {
            console.log(`[${type}] ${message}`);
            return;
        }
        const colorMap = {
            success: 'text-bg-success',
            danger: 'text-bg-danger',
            error: 'text-bg-danger',
            warning: 'text-bg-warning',
            info: 'text-bg-primary',
        };
        const cls = colorMap[type] || 'text-bg-primary';
        const toastEl = document.createElement('div');
        toastEl.className = `toast align-items-center ${cls} border-0`;
        toastEl.setAttribute('role', 'alert');
        toastEl.setAttribute('aria-live', 'assertive');
        toastEl.setAttribute('aria-atomic', 'true');

        const inner = document.createElement('div');
        inner.className = 'd-flex';

        const body = document.createElement('div');
        body.className = 'toast-body';
        body.textContent = message;

        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'btn-close btn-close-white me-2 m-auto';
        closeBtn.setAttribute('data-bs-dismiss', 'toast');
        closeBtn.setAttribute('aria-label', 'Fermer');

        inner.appendChild(body);
        inner.appendChild(closeBtn);
        toastEl.appendChild(inner);
        container.appendChild(toastEl);

        const toast = new bootstrap.Toast(toastEl, { delay: 4000 });
        toast.show();
        toastEl.addEventListener('hidden.bs.toast', () => toastEl.remove());
    };

    // --- Safe syntax-highlighted console renderer (XSS-safe via textContent) ---
    window.renderConsoleOutput = function (container, text) {
        if (!container) return;
        container.innerHTML = '';
        const lines = (text || '').split('\n');
        const frag = document.createDocumentFragment();
        lines.forEach((line, idx) => {
            const span = document.createElement('span');
            if (/Potentiel (XSS|LFI|SQLi)|Erreur|\[-\]/i.test(line)) {
                span.className = 'console-line-danger';
            } else if (/\[!\]|Manquant/i.test(line)) {
                span.className = 'console-line-warn';
            } else if (/OUVERT|\[\+\]|Présent|Succès/i.test(line)) {
                span.className = 'console-line-success';
            } else if (/^---.*---$|^\[\*\]/.test(line.trim())) {
                span.className = 'console-line-info';
            }
            span.textContent = line + (idx < lines.length - 1 ? '\n' : '');
            frag.appendChild(span);
        });
        container.appendChild(frag);
    };

    // --- Copy text helper ---
    window.copyToClipboard = async function (text) {
        try {
            await navigator.clipboard.writeText(text || '');
            window.showToast('Résultats copiés dans le presse-papiers.', 'success');
        } catch {
            window.showToast('Impossible de copier dans le presse-papiers.', 'danger');
        }
    };

    // --- Async job runner with progress callback ---
    window.runAsyncScanJob = async function (moduleName, target, onProgress, options = {}) {
        const payload = { module: moduleName, target: target };
        if (typeof options.use_tor === 'boolean') {
            payload.use_tor = options.use_tor;
        }
        const startResp = await fetch('/api/jobs/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });
        const startData = await startResp.json();
        if (!startResp.ok) {
            throw new Error(startData.error || 'Erreur au démarrage de la tâche.');
        }

        const jobId = startData.job_id;
        while (true) {
            await new Promise(r => setTimeout(r, 800));
            const statusResp = await fetch(`/api/jobs/${jobId}`);
            const job = await statusResp.json();
            if (!statusResp.ok) {
                throw new Error(job.error || 'Erreur lors du suivi de la tâche.');
            }
            if (typeof onProgress === 'function') {
                onProgress(job);
            }
            if (job.status === 'completed') {
                return job;
            }
            if (job.status === 'failed') {
                throw new Error(job.error || 'La tâche a échoué.');
            }
        }
    };

    // --- Format file size helper ---
    window.formatBytes = function (bytes) {
        if (!bytes || bytes < 1024) return `${bytes || 0} o`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} Ko`;
        return `${(bytes / (1024 * 1024)).toFixed(2)} Mo`;
    };
})();
