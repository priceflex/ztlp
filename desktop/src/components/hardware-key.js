// ── Hardware Key — assurance badge + enrollment + user-presence prompt ─
//
// HW-2: shows how strongly this device's ZTLP identity key is protected
// (software file vs TPM vs Secure Enclave vs YubiKey/FIDO2), offers a
// one-click hardware enrollment trigger, and raises a user-presence banner
// when a key operation is waiting on the user.
//
// Data comes from three Tauri commands (see src-tauri/src/hardware_key.rs):
//   • hardware_key_status()  -> { assurance, assurance_level, summary,
//       hardware_backed, devices[], enrolled, user_presence_required,
//       presence_state, detail }
//   • enroll_hardware_key()  -> { success, key_source, message, command }
//   • request_user_presence() -> { state, message }
//
// The component is deliberately defensive: a failing invoke (older agent,
// probe error) renders an honest "unknown" state instead of throwing, and
// every daemon/CLI-supplied string is escaped before it touches innerHTML.
//
// Interactive elements are bound with addEventListener (NOT inline
// attributes) — inline handlers do not reliably fire in the WebView2
// Runtime this app targets (see setup.js header).

const HardwareKeyComponent = (() => {
  // Badge presentation per assurance value. Keys are the exact serde tags
  // the Rust backend emits (snake_case).
  const ASSURANCE_META = {
    software: { label: 'Software', cls: 'badge-blue', icon: '💾' },
    tpm: { label: 'TPM 2.0', cls: 'badge-green', icon: '🛡️' },
    secure_enclave: { label: 'Secure Enclave', cls: 'badge-green', icon: '🔒' },
    yubikey: { label: 'YubiKey', cls: 'badge-green', icon: '🔑' },
    fido2: { label: 'FIDO2', cls: 'badge-green', icon: '🔑' },
    unknown: { label: 'Hardware (unknown)', cls: 'badge-blue', icon: '❓' },
  };

  const PRESENCE_TEXT = {
    idle: null,
    enrollment_pending:
      'Enrollment is waiting on your hardware key — touch it or enter its PIN to continue.',
    awaiting_user:
      'User presence required: touch your hardware key (or enter its PIN) to confirm.',
    satisfied: 'User presence confirmed for this session.',
    timed_out:
      'The user-presence prompt timed out. Trigger it again when you are ready.',
  };

  let status = null;
  let lastRendered = null;

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function metaFor(assurance) {
    return ASSURANCE_META[assurance] || ASSURANCE_META.unknown;
  }

  // ── rendering ────────────────────────────────────────────────────────

  function assuranceBadge(s) {
    const meta = metaFor(s.assurance);
    const title = s.hardware_backed
      ? `Hardware-backed identity key (ZTLP spec ${s.assurance_level})`
      : `Software identity key (ZTLP spec ${s.assurance_level})`;
    return `<span class="badge ${meta.cls}" title="${escapeHtml(title)}">${meta.icon} ${escapeHtml(meta.label)}</span>`;
  }

  function deviceList(s) {
    if (!s.devices || !s.devices.length) return '';
    const rows = s.devices
      .map((d) => {
        const serial = d.serial ? ` · serial ${escapeHtml(d.serial)}` : '';
        return `<li>${escapeHtml(d.description || d.source)}${serial}</li>`;
      })
      .join('');
    return `<ul class="hw-device-list">${rows}</ul>`;
  }

  function presenceBanner(s) {
    const text = PRESENCE_TEXT[s.presence_state];
    if (!text) return '';
    return `
      <div class="hw-presence-banner" role="status">
        <span class="hw-presence-icon" aria-hidden="true">👆</span>
        <span class="hw-presence-text">${escapeHtml(text)}</span>
      </div>`;
  }

  function render(target) {
    const el = typeof target === 'string' ? document.getElementById(target) : target;
    if (!el) return;

    if (!status) {
      el.innerHTML = `
        <div class="hw-card">
          <div class="hw-row">
            <span class="hw-label">Key assurance</span>
            <span class="badge badge-blue">…</span>
          </div>
          <p class="hw-detail">Checking hardware keys…</p>
        </div>`;
      return;
    }

    const s = status;
    const enrollBtn = (s.devices?.length > 0) && !s.enrolled
      ? `<button class="btn btn-secondary btn-sm" id="hw-enroll-btn">🔑 Enroll hardware key</button>`
      : '';
    const presenceBtn = s.hardware_backed
      ? `<button class="btn btn-secondary btn-sm" id="hw-presence-btn">👆 Require presence</button>`
      : '';

    el.innerHTML = `
      <div class="hw-card" id="hw-card">
        <div class="hw-row">
          <span class="hw-label">Key assurance</span>
          ${assuranceBadge(s)}
        </div>
        <div class="hw-row">
          <span class="hw-label">Enrollment</span>
          ${s.enrolled
            ? '<span class="badge badge-green">✓ Hardware-bound</span>'
            : '<span class="badge badge-blue">Not hardware-bound</span>'}
        </div>
        <p class="hw-detail">${escapeHtml(s.summary)}</p>
        ${deviceList(s)}
        ${presenceBanner(s)}
        <div class="hw-actions">${enrollBtn}${presenceBtn}</div>
        <div class="hw-message" id="hw-message"></div>
      </div>`;

    const enroll = el.querySelector('#hw-enroll-btn');
    if (enroll) enroll.addEventListener('click', enrollHardwareKey);
    const presence = el.querySelector('#hw-presence-btn');
    if (presence) presence.addEventListener('click', requestPresence);
  }

  // ── data ─────────────────────────────────────────────────────────────

  async function load(target) {
    try {
      status = await invoke('hardware_key_status');
    } catch (e) {
      // An older backend without the command, or a probe failure: render an
      // honest unknown state rather than leaving the card blank.
      status = {
        assurance: 'unknown',
        assurance_level: '—',
        summary: 'Hardware key status unavailable.',
        hardware_backed: false,
        devices: [],
        enrolled: false,
        user_presence_required: false,
        presence_state: 'idle',
        detail: String(e),
      };
    }
    lastRendered = JSON.stringify(status);
    render(target);
  }

  function setMessage(text, ok) {
    const el = document.getElementById('hw-message');
    if (el) {
      el.textContent = text;
      el.className = `hw-message ${ok ? 'hw-ok' : 'hw-err'}`;
    }
    if (typeof LiveLog !== 'undefined' && LiveLog) {
      if (ok) LiveLog.success(text);
      else LiveLog.log('warn', text);
    }
  }

  async function enrollHardwareKey() {
    try {
      const result = await invoke('enroll_hardware_key');
      setMessage(result.message, result.success);
      if (result.command) {
        setMessage(`${result.message} Finish with: ${result.command}`, true);
      }
      await load();
    } catch (e) {
      setMessage(`Hardware enrollment failed: ${e}`, false);
    }
  }

  async function requestPresence() {
    try {
      const result = await invoke('request_user_presence');
      setMessage(result.message, result.state !== 'idle');
      // Refresh so the banner/state reflects the new prompt state.
      await load();
    } catch (e) {
      setMessage(`User-presence check failed: ${e}`, false);
    }
  }

  // Repaint only when the status actually changed (the caller may poll).
  function update(target) {
    const snapshot = status ? JSON.stringify(status) : null;
    if (snapshot !== lastRendered) {
      lastRendered = snapshot;
      render(target);
    }
  }

  return { render, load, update, escapeHtml, ASSURANCE_META, PRESENCE_TEXT };
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { HardwareKeyComponent };
}
if (typeof window !== 'undefined') {
  window.HardwareKeyComponent = HardwareKeyComponent;
}