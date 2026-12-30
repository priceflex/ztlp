// Device Security Checklist component (POS-3)
// Renders each posture check with Pass / Action Needed / Unavailable badges,
// OS-specific fix instructions, settings deep-links, non-blocking policy banner,
// and a Recheck Now button.

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function badgeMeta(badge) {
  switch (badge) {
    case "pass":
      return { label: "Pass", cls: "badge-pass" };
    case "action_needed":
      return { label: "Action Needed", cls: "badge-warn" };
    default:
      return { label: "Unavailable", cls: "badge-muted" };
  }
}

export function renderPostureChecklist(container, view, { onRecheck, onOpenSettings } = {}) {
  if (!container) return;
  if (!view || !Array.isArray(view.items)) {
    container.innerHTML = `<div class="posture-empty">No device posture data yet.</div>`;
    return;
  }

  const summary = badgeMeta(view.summary_badge);
  const checkedAt = view.checked_at
    ? new Date(view.checked_at * 1000).toLocaleString()
    : "Never";

  const bannerHtml = view.policy_warning_banner
    ? `<div class="posture-policy-banner" role="status">${escapeHtml(view.policy_warning_banner)}</div>`
    : "";

  const rowsHtml = view.items
    .map((item) => {
      const b = badgeMeta(item.badge);
      const reqTag = item.policy_required
        ? `<span class="posture-required-tag">Required</span>`
        : "";
      const stepsHtml =
        Array.isArray(item.fix_steps) && item.fix_steps.length > 0
          ? `<ol class="posture-fix-steps">${item.fix_steps
              .map((s) => `<li>${escapeHtml(s)}</li>`)
              .join("")}</ol>`
          : "";
      const deepLinkHtml = item.settings_deep_link
        ? `<button type="button" class="posture-settings-btn" data-deep-link="${escapeHtml(
            item.settings_deep_link
          )}">Open Settings</button>`
        : "";
      return `
        <li class="posture-item" data-check-id="${escapeHtml(item.id)}">
          <div class="posture-item-header">
            <span class="posture-item-title">${escapeHtml(item.title)}</span>
            ${reqTag}
            <span class="posture-badge ${b.cls}">${b.label}</span>
          </div>
          ${stepsHtml}
          ${deepLinkHtml}
        </li>
      `;
    })
    .join("");

  container.innerHTML = `
    <section class="posture-checklist-panel">
      <div class="posture-header">
        <div>
          <h3>Device Security Checklist</h3>
          <div class="posture-checked-at">Last checked: ${escapeHtml(checkedAt)}</div>
        </div>
        <div class="posture-header-actions">
          <span class="posture-badge ${summary.cls}">${summary.label}</span>
          <button type="button" class="posture-recheck-btn">Recheck Now</button>
        </div>
      </div>
      ${bannerHtml}
      <ul class="posture-items">${rowsHtml}</ul>
    </section>
  `;

  const recheckBtn = container.querySelector(".posture-recheck-btn");
  if (recheckBtn && typeof onRecheck === "function") {
    recheckBtn.addEventListener("click", () => onRecheck());
  }
  if (typeof onOpenSettings === "function") {
    container.querySelectorAll(".posture-settings-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const uri = btn.getAttribute("data-deep-link");
        if (uri) onOpenSettings(uri);
      });
    });
  }
}
