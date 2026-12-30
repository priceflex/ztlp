// Level 4 YubiKey Status & Tap-Your-YubiKey Prompt Component (HW-13)
// Loaded as a classic script from desktop/src/index.html and exposed on window.YubiKeyUxComponent.
(function (global) {
function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderYubiKeyStatus(container, statusView, { onEnrollYubiKey } = {}) {
  if (!container || !statusView) return;

  const badgeClass =
    statusView.badge === "hardware_attested"
      ? "badge-pass"
      : statusView.badge === "unplugged"
      ? "badge-warn"
      : "badge-muted";

  const errorHtml = statusView.error_message
    ? `<div class="yubikey-error" role="alert">${escapeHtml(statusView.error_message)}</div>`
    : "";

  const backupHtml = statusView.backup_recovery_warning
    ? `<div class="yubikey-backup-warning" role="status">${escapeHtml(
        statusView.backup_recovery_warning
      )}</div>`
    : "";

  const enrollBtnHtml =
    statusView.enrollment_option === "ready_to_bind_level4"
      ? `<button type="button" class="yubikey-enroll-btn">Bind YubiKey for Level 4</button>`
      : "";

  container.innerHTML = `
    <section class="yubikey-status-panel">
      <div class="yubikey-header">
        <h4>Hardware Security Key (Level 4)</h4>
        <span class="yubikey-badge ${badgeClass}">${escapeHtml(statusView.status_label)}</span>
      </div>
      ${errorHtml}
      ${backupHtml}
      ${enrollBtnHtml}
    </section>
  `;

  const btn = container.querySelector(".yubikey-enroll-btn");
  if (btn && typeof onEnrollYubiKey === "function") {
    btn.addEventListener("click", () => onEnrollYubiKey());
  }
}

function renderTouchPromptModal(container, instruction, { onCancel } = {}) {
  if (!container) return;
  container.innerHTML = `
    <div class="yubikey-touch-modal" role="dialog" aria-modal="true">
      <h3>Hardware Presence Required</h3>
      <p>${escapeHtml(instruction)}</p>
      <button type="button" class="yubikey-cancel-btn">Cancel</button>
    </div>
  `;
  const cancelBtn = container.querySelector(".yubikey-cancel-btn");
  if (cancelBtn && typeof onCancel === "function") {
    cancelBtn.addEventListener("click", () => onCancel());
  }
}

global.YubiKeyUxComponent = {
  renderYubiKeyStatus,
  renderTouchPromptModal,
};
})(window);
