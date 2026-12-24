/**
 * Reversecore MCP Dashboard JavaScript
 */

document.addEventListener('DOMContentLoaded', function () {
    console.log('Reversecore MCP Dashboard loaded');

    // Auto-refresh stats every 30 seconds on overview page
    if (window.location.pathname === '/dashboard/') {
        setInterval(function () {
            // Could implement AJAX refresh here
        }, 30000);
    }

    // Handle function list clicks
    const functionItems = document.querySelectorAll('.function-list li');
    functionItems.forEach(item => {
        item.addEventListener('click', function () {
            // Could implement function-specific disassembly here
            const funcName = this.querySelector('.func-name').textContent;
            console.log('Selected function:', funcName);
        });
    });
});

// Dialogs, dropdown menus and confirmations. They are wired here because the
// Content-Security-Policy ("default-src 'self'") blocks inline handlers.
document.addEventListener('click', function (event) {
    const opener = event.target.closest('[data-modal-open]');
    if (opener) {
        document.getElementById(opener.dataset.modalOpen).classList.add('is-open');
    }
    const closer = event.target.closest('[data-modal-close]');
    if (closer) {
        document.getElementById(closer.dataset.modalClose).classList.remove('is-open');
    }

    // A click anywhere else closes the open menus
    const toggle = event.target.closest('[data-dropdown]');
    const menu = toggle && document.getElementById(toggle.dataset.dropdown);
    document.querySelectorAll('.dropdown-content').forEach(other => {
        if (other !== menu) {
            other.classList.remove('is-open');
        }
    });
    if (menu) {
        menu.classList.toggle('is-open');
    }
});

document.addEventListener('submit', function (event) {
    const message = event.target.dataset.confirm;
    if (message && !window.confirm(message)) {
        event.preventDefault();
    }
});
