// HW-2: hardware-key component tests (pure logic + DOM rendering).
// Run with: node desktop/scripts/test_hardware_key.js   (needs `npm i jsdom@24`)
//
// Mirrors the style of test_home_readiness.js / test_home_xss.js: no Tauri
// runtime required — `invoke` is stubbed, and the component's escaping and
// state mapping are exercised directly.

const assert = require('assert');
const fs = require('fs');
const path = require('path');

let passed = 0;
let failed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ok - ${name}`);
  } catch (e) {
    failed++;
    console.log(`  FAIL - ${name}`);
    console.log(`    ${e.message}`);
  }
}

// ── Part 1: pure escaping (no DOM) ─────────────────────────────────────
const src = path.join(__dirname, '..', 'src', 'components');

// The component file expects `window` + `invoke` globals; load it in a bare
// sandbox first so we can unit-test escapeHtml without jsdom.
const vm = require('vm');
const sandbox = { window: {}, module: undefined, invoke: null, document: undefined };
sandbox.window = sandbox; // the dual-export guard checks `typeof window`
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(src, 'hardware-key.js'), 'utf8'), sandbox);
const HK = sandbox.window.HardwareKeyComponent;

test('escapeHtml neutralizes markup in daemon/CLI-supplied strings', () => {
  assert.strictEqual(
    HK.escapeHtml('<img src=x onerror="window.__pwned=1">evil'),
    '&lt;img src=x onerror=&quot;window.__pwned=1&quot;&gt;evil'
  );
  assert.strictEqual(HK.escapeHtml(null), '');
  assert.strictEqual(HK.escapeHtml(undefined), '');
  assert.strictEqual(HK.escapeHtml("O'Brien & \"co\""), 'O&#39;Brien &amp; &quot;co&quot;');
});

test('every assurance value has badge metadata', () => {
  for (const a of ['software', 'tpm', 'secure_enclave', 'yubikey', 'fido2', 'unknown']) {
    assert.ok(HK.ASSURANCE_META[a], `missing metadata for ${a}`);
    assert.ok(HK.ASSURANCE_META[a].label);
    assert.ok(HK.ASSURANCE_META[a].cls);
  }
});

test('every presence state has banner text or is explicitly silent', () => {
  for (const [state, text] of Object.entries(HK.PRESENCE_TEXT)) {
    if (state === 'idle') assert.strictEqual(text, null);
    else assert.ok(typeof text === 'string' && text.length > 0, `empty banner for ${state}`);
  }
});

// ── Part 2: DOM rendering (jsdom) ──────────────────────────────────────
let JSDOM;
try {
  ({ JSDOM } = require('jsdom'));
} catch {
  console.log('  (jsdom not installed — skipping DOM rendering tests)');
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

const dom = new JSDOM('<!doctype html><div id="hw-target"></div>', {
  runScripts: 'outside-only',
});
const w = dom.window;
const logged = [];
w.LiveLog = {
  success(m) { logged.push(['ok', m]); },
  log(l, m) { logged.push([l, m]); },
  fail(m) { logged.push(['fail', m]); },
};

let invokeCalls = [];
w.invoke = (cmd, args) => {
  invokeCalls.push({ cmd, args });
  if (cmd === 'hardware_key_status') {
    return Promise.resolve({
      assurance: 'software',
      assurance_level: 'A0',
      summary: 'Software key (file-based)',
      hardware_backed: false,
      devices: [{ source: 'yubikey', description: 'YubiKey 5', serial: '12345' }],
      enrolled: false,
      user_presence_required: false,
      presence_state: 'idle',
      detail: 'Hardware device(s) available: yubikey. Active identity key is not hardware-bound.',
    });
  }
  if (cmd === 'enroll_hardware_key') {
    return Promise.resolve({
      success: true,
      key_source: 'yubikey',
      message: 'Hardware enrollment prepared for yubikey. The binding preference is saved to ~/.ztlp/hardware_key.json; run the command below to re-bind this identity (the daemon does not consume the hardware binding yet).',
      command: 'ztlp setup --force --bind-user',
    });
  }
  if (cmd === 'request_user_presence') {
    return Promise.resolve({ state: 'awaiting_user', message: 'Touch your hardware key.' });
  }
  return Promise.reject(new Error(`unexpected invoke: ${cmd}`));
};

w.eval(fs.readFileSync(path.join(src, 'hardware-key.js'), 'utf8'));
const HKDom = w.window.HardwareKeyComponent;

(async () => {
  // Render with a loaded status.
  await HKDom.load('hw-target');
  const el = w.document.getElementById('hw-target');

  test('software identity with detected YubiKey remains A0', () => {
    assert.ok(el.textContent.includes('Software'), el.textContent);
    assert.ok(el.querySelector('.badge-blue'), 'software badge should be blue');
    assert.ok(el.textContent.includes('YubiKey 5'), 'device list should render');
  });

  test('enroll button appears from detected candidates even when active key is software-backed', () => {
    assert.ok(el.querySelector('#hw-enroll-btn'), 'enroll button missing');
    assert.strictEqual(el.querySelector('#hw-presence-btn'), null, 'presence requires a verified bound key');
  });

  test('enroll click invokes enroll_hardware_key and shows the command', async () => {
    el.querySelector('#hw-enroll-btn').dispatchEvent(new w.Event('click'));
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(
      invokeCalls.some((c) => c.cmd === 'enroll_hardware_key'),
      'enroll_hardware_key was not invoked'
    );
    const msg = w.document.getElementById('hw-message');
    assert.ok(msg && msg.textContent.includes('ztlp setup --force --bind-user'), msg && msg.textContent);
    // The command must not contain the nonexistent --hardware-key flag.
    assert.ok(!msg.textContent.includes('--hardware-key'), msg && msg.textContent);
  });

  test('presence click invokes request_user_presence for a verified bound key', async () => {
    invokeCalls = [];
    const fake = {
      assurance: 'yubikey',
      assurance_level: 'A1',
      summary: 'YubiKey hardware key',
      hardware_backed: true,
      devices: [{ source: 'yubikey', description: 'YubiKey 5' }],
      enrolled: true,
      user_presence_required: false,
      presence_state: 'idle',
      detail: 'Active identity key is bound to Yubikey hardware.',
    };
    const origInvoke = w.invoke;
    w.invoke = (cmd) => (cmd === 'hardware_key_status' ? Promise.resolve(fake) : origInvoke(cmd));
    await HKDom.load('hw-target');
    w.document.getElementById('hw-presence-btn').dispatchEvent(new w.Event('click'));
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(
      invokeCalls.some((c) => c.cmd === 'request_user_presence'),
      'request_user_presence was not invoked'
    );
    w.invoke = origInvoke;
  });

  test('presence banner renders when presence_state is awaiting_user', () => {
    HKDom.update; // exists
    // Simulate a status with a pending prompt directly through render().
    const fake = {
      assurance: 'tpm',
      assurance_level: 'A1',
      summary: 'TPM 2.0 hardware key',
      hardware_backed: true,
      devices: [],
      enrolled: true,
      user_presence_required: true,
      presence_state: 'awaiting_user',
      detail: '',
    };
    // Drive render through the module's own path by faking load's status.
    const origInvoke = w.invoke;
    w.invoke = (cmd) => (cmd === 'hardware_key_status' ? Promise.resolve(fake) : origInvoke(cmd));
    return HKDom.load('hw-target').then(() => {
      const banner = w.document.querySelector('.hw-presence-banner');
      assert.ok(banner, 'presence banner missing');
      assert.ok(banner.textContent.includes('touch your hardware key'), banner.textContent);
      w.invoke = origInvoke;
    });
  });

  test('daemon-supplied strings never become markup (XSS)', async () => {
    const evil = '<img src=x onerror="window.__pwned=1">';
    const fake = {
      assurance: 'unknown',
      assurance_level: 'A1',
      summary: evil,
      hardware_backed: true,
      devices: [{ source: 'unknown', description: evil }],
      enrolled: false,
      user_presence_required: false,
      presence_state: 'idle',
      detail: evil,
    };
    const origInvoke = w.invoke;
    w.invoke = (cmd) => (cmd === 'hardware_key_status' ? Promise.resolve(fake) : origInvoke(cmd));
    await HKDom.load('hw-target');
    const target = w.document.getElementById('hw-target');
    assert.strictEqual(target.querySelectorAll('img').length, 0, 'markup must not create elements');
    assert.ok(target.textContent.includes(evil), 'evil string must render as literal text');
    assert.strictEqual(w.__pwned, undefined);
    w.invoke = origInvoke;
  });

  test('a failing invoke degrades to an honest unavailable state', async () => {
    const origInvoke = w.invoke;
    w.invoke = () => Promise.reject(new Error('backend too old'));
    await HKDom.load('hw-target');
    const target = w.document.getElementById('hw-target');
    assert.ok(target.textContent.includes('unavailable'), target.textContent);
    assert.strictEqual(target.querySelector('#hw-enroll-btn'), null, 'no enroll button when unknown');
    w.invoke = origInvoke;
  });

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});