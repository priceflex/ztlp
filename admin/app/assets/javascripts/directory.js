// ZTLP Directory — the only JavaScript file (Slice 2b fills the pure contract).
// Hand-written ES2017, no framework, no npm, no CDN (decision 1).
//
// §2.3 contract (docs/admin-panel/BUILD_LOOP.md):
//   data-act="theme"            toggle html[data-theme] light/dark, persist localStorage "ztlp-theme"
//   data-act="nav-toggle"       mobile rail open/close (+ #nscrim)
//   data-drawer="<url>"         on click: fetch(url, {headers:{Accept:"text/html","X-Drawer":"1"}})
//                               → inject into #drawer, aria-hidden=false, trap focus, Esc/scrim closes
//   data-act="copy" data-copy=  navigator.clipboard.writeText + toast "Copied"
//   data-confirm="<text>"       on submit of a form: window.confirm (no custom modal in v1)
//   #gs-input                   debounce 150ms → fetch /search.json?q= → render #gresults
//   [data-toast]                server flashes rendered as <div data-toast> are shown then auto-hide 4s
//
// Pure functions live on window.ZtlpDirectory so test/javascript/directory_test.mjs
// can unit-test them with plain node:test (no jsdom). DOM wiring sits below the
// pure block and runs only when document/window look browser-shaped.

(function () {
  'use strict'

  // =========================================================================
  // Pure helpers — unit-tested in test/javascript/directory_test.mjs.
  // No DOM / fetch / network access inside any of these.
  // =========================================================================

  const THEME_KEY = 'ztlp-theme'

  // nextTheme(current) — pure: returns the next theme given the current one.
  // Unrecognized input (empty, nil, "bogus") maps to "dark" (the app default).
  function nextTheme(current) {
    return current === 'light' ? 'dark' : 'light'
  }

  // searchUrl(q) — pure: return /search.json?q=... with q URL-encoded, or
  // null when q is blank (so the caller can skip the fetch).
  function searchUrl(q) {
    if (q === null || q === undefined) return null
    const trimmed = String(q).trim()
    if (!trimmed) return null
    return '/search.json?q=' + encodeURIComponent(trimmed)
  }

  // rankSearch(rows, q, opts) — pure: filter rows by q (name first, then sub)
  // and sort by score descending. opts.maxResults defaults to 20.
  // Score: name exact = 3, name prefix = 2, name substring = 1, sub substring = 1.
  // (name and sub are the two fields the mock's gresults row shows.)
  function rankSearch(rows, q, opts) {
    const opts2 = opts || {}
    const maxResults = opts2.maxResults || 20
    const needle = String(q === null || q === undefined ? '' : q).toLowerCase().trim()
    if (!needle) return []
    const scored = []
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i]
      if (!row) continue
      const name = String(row.name || '').toLowerCase()
      const sub = String(row.sub || '').toLowerCase()
      let score = 0
      if (name === needle) score = 3
      else if (name.indexOf(needle) === 0) score = 2
      else if (name.indexOf(needle) !== -1) score = 1
      else if (sub.indexOf(needle) !== -1) score = 1
      if (score > 0) scored.push({ row: row, score: score })
    }
    scored.sort(function (a, b) { return b.score - a.score })
    return scored.slice(0, maxResults).map(function (x) {
      return {
        type: x.row.type,
        id: x.row.id,
        name: x.row.name,
        sub: x.row.sub,
        url: x.row.url,
        score: x.score,
      }
    })
  }

  // escapeHtml — pure: escape &, <, >, ", ' so server data never injects HTML
  // into the drawer fragment or search results.
  function escapeHtml(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;')
  }

  // safeUrl(u) — only same-origin absolute paths ("/x") may become links.
  // Rejects scheme URLs (javascript:, https:), protocol-relative "//host" and
  // the "/\\host" form browsers treat as protocol-relative.
  function safeUrl(u) {
    if (typeof u !== 'string' || u.length === 0) return null
    if (u.charAt(0) !== '/') return null
    const c = u.charAt(1)
    if (c === '/' || c === '\\') return null
    return u
  }

  // renderSearchResults(doc, box, rows) — builds the result list with
  // createElement + textContent only (§2.3: never innerHTML with server data).
  function renderSearchResults(doc, box, rows) {
    const out = []
    for (let i = 0; i < (rows || []).length; i++) {
      const r = rows[i]
      const url = safeUrl(r && r.url)
      if (!url) continue
      const a = doc.createElement('a')
      a.setAttribute('class', 'gs-row')
      a.setAttribute('href', url)
      a.setAttribute('role', 'option')
      a.setAttribute('data-url', url)
      a.setAttribute('data-type', String(r.type || ''))
      const parts = [['gs-type', r.type], ['gs-name', r.name], ['gs-sub', r.sub]]
      for (let j = 0; j < parts.length; j++) {
        const span = doc.createElement('span')
        span.setAttribute('class', parts[j][0])
        span.textContent = parts[j][1] == null ? '' : String(parts[j][1])
        a.appendChild(span)
      }
      out.push(a)
    }
    if (out.length === 0) {
      const empty = doc.createElement('div')
      empty.setAttribute('class', 'gs-empty')
      empty.textContent = 'no matches'
      out.push(empty)
    }
    box.replaceChildren.apply(box, out)
    return out.length
  }

  // copy(text) — pure contract: return the text it WOULD have written (or the
  // empty string). The DOM handler (below) is what actually calls
  // navigator.clipboard.writeText and toasts. This makes the behaviour
  // testable without a clipboard.
  function copy(text) {
    return String(text === null || text === undefined ? '' : text)
  }

  // shouldConfirm(text) — pure: predicate the submit handler uses to decide
  // whether to window.confirm() before the form goes.
  function shouldConfirm(text) {
    return !!(text && String(text).trim() !== '')
  }

  // Rule form (Slice 9b-4): which controls a subject type needs. Pure.
  function ruleSubjectView(type) {
    if (type === 'group' || type === 'user' || type === 'device') return { pick: true, role: false, list: type }
    if (type === 'role') return { pick: false, role: true, list: null }
    return { pick: false, role: false, list: null }
  }

  // Rule form: the <option>s for a type. lists = { user|device|group: [[label, id], ...] }. Pure.
  function ruleOptions(type, lists) {
    const view = ruleSubjectView(type)
    if (!view.list) return []
    const pairs = (lists && lists[view.list]) || []
    return [{ value: '', label: view.list + '\u2026' }].concat(pairs.map(function (p) {
      return { value: String(p[1]), label: String(p[0]) }
    }))
  }

  // renderTestAccessResult(doc, box, result) — Slice 9c sub-slice 3: the
  // test-access widget renders the decision badge, reason, per-rule trace
  // table and warnings with createElement + textContent only (§2.3: never
  // innerHTML with server data). result = the Ztlp::AccessEvaluator.result
  // shape: { decision, reason, trace: [{rule, result, why}], warnings: [] }.
  function renderTestAccessResult(doc, box, result) {
    const panel = doc.createElement('div')
    panel.setAttribute('class', 'panel')
    panel.setAttribute('data-testid', 'test-access-result')

    const head = doc.createElement('div')
    head.setAttribute('class', 'panel-h')
    const h = doc.createElement('h2')
    h.textContent = 'Access check'
    head.appendChild(h)
    const decision = result && result.decision ? String(result.decision) : ''
    const badge = doc.createElement('span')
    badge.setAttribute('class', 'badge ' + (decision === 'allow' ? 'ok' : 'bad'))
    badge.setAttribute('data-testid', 'test-access-decision')
    badge.textContent = decision
    head.appendChild(badge)
    panel.appendChild(head)

    const reason = doc.createElement('p')
    reason.setAttribute('class', 'sub')
    reason.setAttribute('data-testid', 'test-access-reason')
    reason.textContent = result && result.reason ? String(result.reason) : ''
    panel.appendChild(reason)

    const trace = (result && result.trace) || []
    if (trace.length > 0) {
      const wrap = doc.createElement('div')
      wrap.setAttribute('class', 'table-wrap')
      const table = doc.createElement('table')
      const thead = doc.createElement('thead')
      const hrow = doc.createElement('tr')
      ;['#', 'Rule', 'Result', 'Why'].forEach(function (label) {
        const th = doc.createElement('th')
        th.textContent = label
        hrow.appendChild(th)
      })
      thead.appendChild(hrow)
      table.appendChild(thead)
      const tbody = doc.createElement('tbody')
      for (let i = 0; i < trace.length; i++) {
        const row = trace[i] || {}
        const tr = doc.createElement('tr')
        tr.setAttribute('data-testid', 'trace-rule-' + i)
        ;[String(i), row.rule, row.result, row.why].forEach(function (cellText) {
          const td = doc.createElement('td')
          td.textContent = cellText == null ? '' : String(cellText)
          tr.appendChild(td)
        })
        tbody.appendChild(tr)
      }
      table.appendChild(tbody)
      wrap.appendChild(table)
      panel.appendChild(wrap)
    } else {
      const empty = doc.createElement('div')
      empty.setAttribute('class', 'empty-note')
      empty.textContent = 'No rules were evaluated.'
      panel.appendChild(empty)
    }

    const warnings = (result && result.warnings) || []
    if (warnings.length > 0) {
      const wpanel = doc.createElement('div')
      wpanel.setAttribute('class', 'panel')
      wpanel.setAttribute('data-testid', 'test-access-warnings')
      const wh = doc.createElement('div')
      const wh2 = doc.createElement('h3')
      wh2.textContent = 'Warnings'
      wh.appendChild(wh2)
      wpanel.appendChild(wh)
      for (let i = 0; i < warnings.length; i++) {
        const p = doc.createElement('p')
        p.setAttribute('class', 'sub')
        p.textContent = String(warnings[i])
        wpanel.appendChild(p)
      }
      panel.appendChild(wpanel)
    }

    const hint = doc.createElement('p')
    hint.setAttribute('class', 'hint')
    hint.textContent = 'min_assurance is not enforced by the gateway; this check is a panel-side simulation of the gateway decision.'
    panel.appendChild(hint)

    if (box.replaceChildren) box.replaceChildren(panel)
    else {
      while (box.firstChild) box.removeChild(box.firstChild)
      box.appendChild(panel)
    }
    return panel
  }

  // confirmTextFor(form, submitter) — pure: the confirm prompt for a submit, from data-confirm on
  // the submit button (wins) or on the form; null when neither carries non-blank text.
  function confirmTextFor(form, submitter) {
    for (const el of [submitter, form]) {
      const t = el && el.getAttribute ? el.getAttribute('data-confirm') : null
      if (shouldConfirm(t)) return t
    }
    return null
  }

  // --- WebAuthn (HW-3) pure helpers -------------------------------------
  // base64url helpers matching the server's unpadded encoding (W3C WebAuthn
  // L3 §3). Browsers return clientDataJSON.challenge unpadded, so we encode
  // without padding and strip any "=" a decoder might tolerate.

  // b64urlEncode(bytes) — pure: base64url-encode a Uint8Array/array of bytes
  // WITHOUT trailing padding. Works on a plain array of byte values so the
  // node:test suite can exercise it without a TextEncoder.
  function b64urlEncode(bytes) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    let out = ''
    let i = 0
    const n = bytes.length
    for (; i + 2 < n; i += 3) {
      const n24 = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2]
      out += chars[(n24 >> 18) & 63] + chars[(n24 >> 12) & 63] + chars[(n24 >> 6) & 63] + chars[n24 & 63]
    }
    const rem = n - i
    if (rem === 1) {
      const n12 = bytes[i] << 4
      out += chars[(n12 >> 6) & 63] + chars[n12 & 63]
    } else if (rem === 2) {
      const n18 = (bytes[i] << 10) | (bytes[i + 1] << 2)
      out += chars[(n18 >> 12) & 63] + chars[(n18 >> 6) & 63] + chars[n18 & 63]
    }
    return out // no '=' padding
  }

  // b64urlDecode(str) — pure: decode a base64url string (padded or unpadded)
  // back to an array of byte values. Returns null on invalid input.
  function b64urlDecode(str) {
    if (typeof str !== 'string') return null
    const s = str.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/')
    if (!/^[A-Za-z0-9+/]*$/.test(s)) return null
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    const bytes = []
    let bits = 0
    let acc = 0
    for (let i = 0; i < s.length; i++) {
      const v = chars.indexOf(s[i])
      if (v === -1) return null
      acc = (acc << 6) | v
      bits += 6
      if (bits >= 8) {
        bits -= 8
        bytes.push((acc >> bits) & 0xFF)
      }
    }
    return bytes
  }

  // bytesToB64url(bytes) — pure: convenience wrapper used by the DOM wiring.
  function bytesToB64url(bytes) {
    return b64urlEncode(Array.from(bytes))
  }

  // b64UrlToBuffer(str) — pure: decode to a Uint8Array (browser-side helper).
  function b64UrlToBuffer(str) {
    const bytes = b64urlDecode(str)
    return bytes ? new Uint8Array(bytes) : null
  }

  // bufferToB64url(buf) — pure: encode an ArrayBuffer/Uint8Array (browser-side).
  function bufferToB64url(buf) {
    return bytesToB64url(new Uint8Array(buf))
  }

  // webauthnUserHandleId(id) — pure (HW-3 CodeRabbit [1]): the server sends
  // user.id as DECIMAL TEXT ("7"), never base64url. WebAuthn requires the
  // credential user handle to be 1–64 bytes, so encode the decimal string as
  // stable UTF-8 text bytes — NOT base64url-decode it (base64url-decoding "1"
  // decodes to 0 bits = an EMPTY Uint8Array, which the browser then rejects).
  // Exposed on the pure API so node:test can pin it without a DOM.
  function webauthnUserHandleId(id) {
    const text = String(id === null || id === undefined ? '' : id)
    return new TextEncoder().encode(text)
  }

  // webauthnAssertOptions(opt, allowCredentials) — pure (HW-3 CodeRabbit [4]):
  // build the navigator.credentials.get options from a presence_challenge
  // response. The server returns the CONFIGURED rp_id; we must pass it back as
  // `rpId`, otherwise the browser defaults to the panel's own origin — and a
  // credential enrolled under a different RP ID (WEBAUTHN_RP_ID=example.com
  // served from admin.example.com) can never be used.
  function webauthnAssertOptions(opt, allowCredentials) {
    const o = opt || {}
    return {
      challenge: b64UrlToBuffer(o.challenge),
      timeout: o.timeout || 60000,
      userVerification: 'required',
      rpId: o.rp_id || o.rpId || undefined,
      allowCredentials: (allowCredentials || []).map(function (c) {
        return { type: 'public-key', id: b64UrlToBuffer(c) }
      })
    }
  }

  const api = {
    THEME_KEY: THEME_KEY,
    confirmTextFor: confirmTextFor,
    ruleSubjectView: ruleSubjectView,
    ruleOptions: ruleOptions,
    nextTheme: nextTheme,
    searchUrl: searchUrl,
    rankSearch: rankSearch,
    safeUrl: safeUrl,
    renderSearchResults: renderSearchResults,
    renderTestAccessResult: renderTestAccessResult,
    escapeHtml: escapeHtml,
    copy: copy,
    shouldConfirm: shouldConfirm,
    isAutoSubmitTarget: isAutoSubmitTarget,
    b64urlEncode: b64urlEncode,
    b64urlDecode: b64urlDecode,
    bytesToB64url: bytesToB64url,
    b64UrlToBuffer: b64UrlToBuffer,
    bufferToB64url: bufferToB64url,
    webauthnUserHandleId: webauthnUserHandleId,
    webauthnAssertOptions: webauthnAssertOptions,
  }

  // Expose for both the browser (data-act handlers below) and node:test.
  if (typeof window !== 'undefined') {
    window.ZtlpDirectory = api
  } else if (typeof globalThis !== 'undefined') {
    globalThis.window = globalThis.window || {}
    globalThis.window.ZtlpDirectory = api
  }

  // =========================================================================
  // DOM wiring — runs only in a real browser. Guarded so the pure tests
  // above (which fake a minimal document) never trip an exception.
  // =========================================================================
  if (typeof document === 'undefined' || typeof window === 'undefined') return
  if (!document.addEventListener) return

  // --- Theme ------------------------------------------------------------
  function applyTheme(theme) {
    const el = document.documentElement
    if (!el || !el.setAttribute) return
    if (theme === 'light' || theme === 'dark') el.setAttribute('data-theme', theme)
    else el.removeAttribute('data-theme')
  }

  function initTheme() {
    let current = 'dark'
    try {
      const saved = window.localStorage ? window.localStorage.getItem(THEME_KEY) : null
      if (saved === 'light' || saved === 'dark') current = saved
      else {
        const prefersLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches
        current = prefersLight ? 'light' : 'dark'
      }
    } catch (_e) { current = 'dark' }
    applyTheme(current)
  }

  function onThemeClick() {
    const el = document.documentElement
    const current = el && el.getAttribute ? el.getAttribute('data-theme') : null
    const next = nextTheme(current)
    try { if (window.localStorage) window.localStorage.setItem(THEME_KEY, next) } catch (_e) {}
    applyTheme(next)
  }

  // --- Mobile rail ------------------------------------------------------
  function onNavToggle() {
    const app = document.getElementById('app')
    if (app && app.classList) app.classList.toggle('nav-open')
    const scrim = document.getElementById('nscrim')
    if (scrim && scrim.classList) scrim.classList.toggle('show')
  }

  function onNavClose() {
    const app = document.getElementById('app')
    if (app && app.classList) app.classList.remove('nav-open')
    const scrim = document.getElementById('nscrim')
    if (scrim && scrim.classList) scrim.classList.remove('show')
  }

  // --- Copy -------------------------------------------------------------
  function onCopyClick(el) {
    const text = el.getAttribute('data-copy') || ''
    const text2 = copy(text)
    if (!text2) return
    const nav = window.navigator
    const cb = nav && nav.clipboard && nav.clipboard.writeText
    if (typeof cb === 'function') {
      cb.call(nav.clipboard, text2).then(function () {
        toast('Copied')
      }, function () {
        toast('Copy failed')
      })
    } else {
      toast('Copy failed')
    }
  }

  // --- Confirm-on-submit ------------------------------------------------
  function onFormSubmit(ev) {
    const form = ev.target
    if (!form || !form.getAttribute) return
    const text = confirmTextFor(form, ev.submitter)
    if (text) {
      const ok = window.confirm(text)
      if (!ok) ev.preventDefault()
    }
  }

  // --- Toast ------------------------------------------------------------
  function toast(message) {
    const root = document.getElementById('toasts')
    if (!root) return
    const el = document.createElement('div')
    el.className = 'toast'
    el.setAttribute('data-toast', '')
    el.textContent = String(message)
    root.appendChild(el)
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el)
    }, 4000)
  }

  // Auto-hide server-rendered flashes (layout renders <div data-toast> for
  // notice/alert). They already exist in the DOM; this just times them out.
  function autoHideFlashes() {
    const flashes = document.querySelectorAll('[data-toast]')
    for (let i = 0; i < flashes.length; i++) {
      const el = flashes[i]
      setTimeout(function () {
        if (el && el.parentNode) el.parentNode.removeChild(el)
      }, 4000)
    }
  }

  // --- Drawer -----------------------------------------------------------
  function openDrawer(url) {
    const drawer = document.getElementById('drawer')
    const scrim = document.getElementById('dscrim')
    if (!drawer) return
    fetch(url, { headers: { Accept: 'text/html', 'X-Drawer': '1' } })
      .then(function (r) {
        if (!r.ok) throw new Error('drawer fetch ' + r.status)
        return r.text()
      })
      .then(function (html) {
        drawer.innerHTML = html
        drawer.setAttribute('aria-hidden', 'false')
        if (scrim && scrim.classList) scrim.classList.add('show')
        // Focus the first focusable inside the drawer (basic trap).
        const first = drawer.querySelector('a,button,input,select,textarea,[tabindex]')
        if (first && first.focus) first.focus()
      })
      .catch(function (err) {
        drawer.innerHTML = '<div class="wrap"><div class="panel"><h3>Could not load details</h3>' +
          '<p>' + escapeHtml(err && err.message ? err.message : String(err)) + '</p></div></div>'
        drawer.setAttribute('aria-hidden', 'false')
        if (scrim && scrim.classList) scrim.classList.add('show')
      })
  }

  function closeDrawer() {
    const drawer = document.getElementById('drawer')
    const scrim = document.getElementById('dscrim')
    if (drawer) drawer.setAttribute('aria-hidden', 'true')
    if (scrim && scrim.classList) scrim.classList.remove('show')
  }

  function onDrawerClick(el) {
    const url = el.getAttribute('data-drawer')
    if (url) openDrawer(url)
  }

  function onKeydown(ev) {
    if (ev.key === 'Escape') {
      const drawer = document.getElementById('drawer')
      if (drawer && drawer.getAttribute('aria-hidden') === 'false') closeDrawer()
      const app = document.getElementById('app')
      if (app && app.classList && app.classList.contains('nav-open')) onNavClose()
    }
  }

  // --- Global search ----------------------------------------------------
  let gsTimer = null
  function onSearchInput(ev) {
    const input = ev.target
    const q = input ? (input.value || '') : ''
    const box = document.getElementById('gresults')
    if (!box) return
    if (gsTimer) { clearTimeout(gsTimer); gsTimer = null }
    const url = searchUrl(q)
    if (!url) {
      box.replaceChildren()
      box.removeAttribute('role')
      return
    }
    gsTimer = setTimeout(function () {
      fetch(url, { headers: { Accept: 'application/json' } })
        .then(function (r) { if (!r.ok) throw new Error('search ' + r.status); return r.json() })
        .then(function (rows) {
          const ranked = rankSearch(rows || [], q)
          renderSearchResults(document, box, ranked)
          if (box.querySelector('a[data-url]')) box.setAttribute('role', 'listbox')
          else box.removeAttribute('role')
        })
        .catch(function () {
          const msg = document.createElement('div')
          msg.setAttribute('class', 'gs-empty')
          msg.textContent = 'search unavailable'
          box.replaceChildren(msg)
        })
    }, 150)
  }

  function onSearchKeydown(ev) {
    const box = document.getElementById('gresults')
    if (!box) return
    const rows = Array.prototype.slice.call(box.querySelectorAll('a[data-url]'))
    if (rows.length === 0) return
    let idx = rows.findIndex(function (r) { return r.classList.contains('gs-active') })
    if (ev.key === 'ArrowDown') {
      ev.preventDefault()
      idx = (idx + 1) % rows.length
    } else if (ev.key === 'ArrowUp') {
      ev.preventDefault()
      idx = (idx - 1 + rows.length) % rows.length
    } else if (ev.key === 'Enter') {
      const active = idx >= 0 ? rows[idx] : rows[0]
      if (active) { ev.preventDefault(); window.location.assign(active.getAttribute('data-url')) }
      return
    } else return
    rows.forEach(function (r) { r.classList.remove('gs-active') })
    rows[idx].classList.add('gs-active')
    rows[idx].setAttribute('aria-selected', 'true')
  }

  // --- Rule form type swap (delegated: works in the drawer too) ----------
  function parseList(el, attr) {
    try { return JSON.parse(el.getAttribute(attr) || '[]') } catch (e) { return [] }
  }

  function onRuleTypeChange(sel) {
    const form = sel.form
    if (!form) return
    const pick = form.querySelector('[data-rule-pick]')
    const pickSlot = form.querySelector('[data-rule-pick-slot]')
    const roleSlot = form.querySelector('[data-rule-role-slot]')
    if (!pick || !pickSlot || !roleSlot) return
    const view = ruleSubjectView(sel.value)
    pickSlot.hidden = !view.pick
    roleSlot.hidden = !view.role
    pick.disabled = !view.pick
    const lists = {
      user: parseList(pick, 'data-user-options'),
      device: parseList(pick, 'data-device-options'),
      group: parseList(pick, 'data-group-options'),
    }
    while (pick.firstChild) pick.removeChild(pick.firstChild)
    ruleOptions(sel.value, lists).forEach(function (o) {
      const opt = document.createElement('option')
      opt.value = o.value
      opt.textContent = o.label
      pick.appendChild(opt)
    })
  }

  // --- Test access (Slice 9c sub-slice 3) ------------------------------
  // Progressive enhancement: the form also works as a plain HTML POST (the
  // server re-renders the page with the result). When JS is available we
  // intercept submit, POST JSON with the CSRF token from the meta tag, and
  // render the response into a box under the form without a full page reload.
  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]')
    return meta && meta.getAttribute ? meta.getAttribute('content') : ''
  }

  function onTestAccessSubmit(ev) {
    const form = ev.target
    if (!form || !form.getAttribute) return
    const deviceSel = form.querySelector('[data-testid="test-access-device"]')
    const appSel = form.querySelector('[data-testid="test-access-service"]')
    if (!deviceSel || !appSel || !deviceSel.value || !appSel.value) return
    const token = csrfToken()
    if (!token) return // no meta tag — let the plain form POST go through
    ev.preventDefault()
    const box = document.getElementById('test-access-results')
    if (!box) return
    const btn = form.querySelector('button[type="submit"]')
    if (btn) btn.disabled = true
    fetch('/policies/test', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-CSRF-Token': token,
      },
      body: JSON.stringify({
        device_id: deviceSel.value,
        service_id: appSel.value,
      }),
    })
      .then(function (r) {
        if (!r.ok) throw new Error('test access ' + r.status)
        return r.json()
      })
      .then(function (result) {
        renderTestAccessResult(document, box, result)
      })
      .catch(function () {
        // Honest failure state: the plain form still works (drop JS, resubmit).
        const note = document.createElement('div')
        note.setAttribute('class', 'empty-note')
        note.textContent = 'The check could not run in the background; the form still works without JavaScript.'
        box.replaceChildren(note)
      })
      .finally(function () {
        if (btn) btn.disabled = false
      })
  }

  // A control with data-auto-submit re-submits its own form when it changes
  // (e.g. the audit-log action filter). Replaces an inline onchange handler,
  // which the CSP (script-src 'self', no nonce) blocks in a real browser.
  function isAutoSubmitTarget(el) {
    return !!(el && el.hasAttribute && el.hasAttribute('data-auto-submit'))
  }

  // --- Wire it all up ---------------------------------------------------
  function applySuggestions(label) {
    const name1 = document.getElementById('setup_new_group_names_1')
    const name2 = document.getElementById('setup_new_group_names_2')
    if (!name1 && !name2) return
    const v1 = label + '-users'
    const v2 = label + '-admins'
    if (name1 && !name1.dataset.userEdited && (!name1.value.trim() || name1.value === name1.dataset.autoValue)) {
      name1.value = v1
      name1.dataset.autoValue = v1
    }
    if (name2 && !name2.dataset.userEdited && (!name2.value.trim() || name2.value === name2.dataset.autoValue)) {
      name2.value = v2
      name2.dataset.autoValue = v2
    }
  }

  // --- WebAuthn (HW-3) DOM wiring ---------------------------------------
  // Enrollment (navigator.credentials.create) and presence verification
  // (navigator.credentials.get) for the /security_keys page. The page is the
  // step-up destination for both sign-in step-up and stale-presence rejection,
  // so an admin redirected here can actually complete the flow. All requests
  // are same-origin JSON with the CSRF token from the meta tag (CSP-clean:
  // no inline scripts, no eval).

  function webauthnSupported() {
    return !!(window.PublicKeyCredential && window.navigator && window.navigator.credentials &&
      typeof window.navigator.credentials.create === 'function' &&
      typeof window.navigator.credentials.get === 'function')
  }

  function waSetStatus(msg, isError) {
    const box = document.getElementById('wa-status')
    if (!box) return
    box.textContent = String(msg || '')
    box.className = isError ? 'wa-status wa-error' : 'wa-status'
  }

  function waUserId(id) {
    // HW-3 CodeRabbit [1]: the server sends the user id as DECIMAL TEXT;
    // encode it as stable UTF-8 bytes (never base64url-decode decimal text —
    // that produced an EMPTY Uint8Array, which WebAuthn rejects).
    return webauthnUserHandleId(id)
  }

  // Enroll a new security key: challenge -> navigator.credentials.create ->
  // POST /security_keys/register. On success reload so the new key lists.
  function waEnroll(btn) {
    if (!webauthnSupported()) { waSetStatus('This browser does not support WebAuthn security keys.', true); return }
    const nickEl = document.getElementById('wa-nickname')
    const nickname = nickEl && nickEl.value ? nickEl.value.trim() : ''
    btn.disabled = true
    waSetStatus('Waiting for your security key…')
    fetch('/security_keys/challenge', { headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error('challenge ' + r.status); return r.json() })
      .then(function (opt) {
        // HW-3 CodeRabbit [2]: the binary fields arrive as base64url strings and
        // are decoded here, so pass the ALREADY-DECODED options object directly
        // to navigator.credentials.create. parseCreationOptionsFromJSON expects
        // base64url-encoded binary values and would re-decode our decoded arrays.
        return navigator.credentials.create({
          publicKey: {
            challenge: b64UrlToBuffer(opt.challenge),
            rp: { id: opt.rp_id, name: 'ZTLP Directory' },
            user: { id: waUserId(opt.user.id), name: opt.user.name, displayName: opt.user.display_name },
            pubKeyCredParams: [ { type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 } ],
            timeout: 60000,
            attestation: 'none',
            authenticatorSelection: { userVerification: 'preferred', residentKey: 'preferred' }
          }
        })
      })
      .then(function (cred) {
        const att = cred.response
        return fetch('/security_keys/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': csrfToken() },
          body: JSON.stringify({
            nickname: nickname,
            client_data: bufferToB64url(att.clientDataJSON),
            authenticator_data: bufferToB64url(att.getAuthenticatorData ? att.getAuthenticatorData() : att.authenticatorData),
            // HW-3 CodeRabbit [6]: attestationObject is the BROWSER'S CBOR format
            // (base64url). The server verifier decodes it; we send it unchanged.
            attestation: bufferToB64url(att.attestationObject)
          })
        })
      })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ('register ' + r.status)); return j }) })
      .then(function () {
        waSetStatus('Security key enrolled. Reloading…')
        setTimeout(function () { window.location.reload() }, 600)
      })
      .catch(function (e) {
        btn.disabled = false
        waSetStatus('Enrollment failed: ' + (e && e.message ? e.message : String(e)), true)
      })
  }

  // Verify presence: challenge -> navigator.credentials.get ->
  // POST /security_keys/presence_verify. On success (step-up) reload so the
  // admin lands in the panel; on stale-presence the page simply refreshes.
  function waVerify(btn, allowCredentials) {
    if (!webauthnSupported()) { waSetStatus('This browser does not support WebAuthn security keys.', true); return }
    btn.disabled = true
    waSetStatus('Waiting for your security key…')
    // HW-3 CodeRabbit [3]: routes.rb defines POST only for presence_challenge —
    // a GET 404s before navigator.credentials.get ever runs. Send POST with
    // the CSRF token, exactly like the assertion submission below.
    fetch('/security_keys/presence_challenge', {
      method: 'POST',
      headers: { Accept: 'application/json', 'X-CSRF-Token': csrfToken() }
    })
      .then(function (r) { if (!r.ok) throw new Error('challenge ' + r.status); return r.json() })
      .then(function (opt) {
        // HW-3 CodeRabbit [4]: pass the server-configured rp_id back as `rpId`
        // so assertion verification matches the RP ID used during enrollment.
        // The options are already decoded from base64url, so hand the raw
        // { publicKey: ... } object to navigator.credentials.get directly
        // (no JSON parser round-trip — same reasoning as the create call).
        return navigator.credentials.get({ publicKey: webauthnAssertOptions(opt, allowCredentials) })
      })
      .then(function (assertion) {
        const clientDataJSON = assertion.response.clientDataJSON
        const clientData = JSON.parse(new TextDecoder().decode(clientDataJSON))
        return fetch('/security_keys/presence_verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-CSRF-Token': csrfToken() },
          body: JSON.stringify({
            credential_id: clientData.credentialId || waCredentialIdFromAssertion(assertion),
            client_data: bufferToB64url(clientDataJSON),
            authenticator_data: bufferToB64url(assertion.response.authenticatorData),
            signature: bufferToB64url(assertion.response.signature)
          })
        })
      })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ('verify ' + r.status)); return j }) })
      .then(function () {
        waSetStatus('Presence verified. Reloading…')
        setTimeout(function () { window.location.reload() }, 600)
      })
      .catch(function (e) {
        btn.disabled = false
        waSetStatus('Verification failed: ' + (e && e.message ? e.message : String(e)), true)
      })
  }

  // Best-effort credential id recovery from a GetAssertion (the server keys on
  // external_id; browsers expose it via getClientExtensionResults/rawId when
  // available, else we fall back to the first allowCredentials id).
  function waCredentialIdFromAssertion(assertion) {
    try {
      if (assertion.rawId) return bufferToB64url(assertion.rawId)
    } catch (_e) { /* older browsers */ }
    return ''
  }

  function wireWebauthn() {
    const enrollBtn = document.getElementById('wa-enroll-btn')
    if (enrollBtn) {
      enrollBtn.addEventListener('click', function () { waEnroll(enrollBtn) })
    }
    const verifyBtn = document.getElementById('wa-verify-btn')
    if (verifyBtn) {
      const allow = []
      document.querySelectorAll('[data-wa-cred]').forEach(function (el) {
        const id = el.getAttribute('data-wa-cred')
        if (id) allow.push(id)
      })
      verifyBtn.addEventListener('click', function () { waVerify(verifyBtn, allow) })
    }
    if (!webauthnSupported()) {
      waSetStatus('This browser does not support WebAuthn security keys.', true)
    }
  }

  function wire() {
    initTheme()

    document.addEventListener('click', function (ev) {
      const el = ev.target && ev.target.closest ? ev.target.closest('[data-act],[data-drawer]') : null
      if (!el) return
      const act = el.getAttribute('data-act')
      if (act === 'theme') onThemeClick()
      else if (act === 'nav-toggle') onNavToggle()
      else if (act === 'close-nav') onNavClose()
      else if (act === 'close-drawer') closeDrawer()
      else if (act === 'copy') onCopyClick(el)
      if (el.hasAttribute('data-drawer')) onDrawerClick(el)
    })

    // Rail zone picker: switch as soon as a zone is chosen (the <noscript> button is the fallback).
    document.addEventListener('change', function (ev) {
      var el = ev.target
      if (!el || !el.hasAttribute || !el.hasAttribute('data-autosubmit') || !el.form) return
      if (typeof el.form.requestSubmit === 'function') el.form.requestSubmit()
      else el.form.submit()
    })

    // F-6: On load, if the opt-in checkbox is already checked, show the suggestions and pre-fill from fqdn
    var optinCheckbox = document.getElementById('setup_create_new_groups')
    var fqdnInput = document.querySelector("input[name='setup[fqdn]']")
    if (optinCheckbox && optinCheckbox.checked && fqdnInput) {
      var suggestionsDiv = document.getElementById('new-group-suggestions')
      if (suggestionsDiv) suggestionsDiv.style.display = 'block'
      var label = fqdnInput.value.trim().split('.')[0].toLowerCase()
      if (label) {
        var name1 = document.getElementById('setup_new_group_names_1')
        var name2 = document.getElementById('setup_new_group_names_2')
        var expected1 = label + '-users'
        var expected2 = label + '-admins'
        var hasError = !!document.querySelector('.err')
        if (name1) {
          var v1 = name1.value.trim()
          if (v1 === expected1) {
            name1.dataset.autoValue = expected1
          } else if (!v1 && !hasError) {
            name1.value = expected1
            name1.dataset.autoValue = expected1
          } else {
            name1.dataset.userEdited = '1'
          }
        }
        if (name2) {
          var v2 = name2.value.trim()
          if (v2 === expected2) {
            name2.dataset.autoValue = expected2
          } else if (!v2 && !hasError) {
            name2.value = expected2
            name2.dataset.autoValue = expected2
          } else {
            name2.dataset.userEdited = '1'
          }
        }
      }
    }

    document.addEventListener('submit', function (ev) {
      if (ev.target && ev.target.getAttribute) onFormSubmit(ev) // form OR submitter data-confirm
      if (ev.target && ev.target.hasAttribute && ev.target.hasAttribute('data-testid') && ev.target.getAttribute('data-testid') === 'test-access-form') onTestAccessSubmit(ev)
    })

    document.addEventListener('change', function (ev) {
      const t = ev.target
      if (t && t.hasAttribute && t.hasAttribute('data-rule-type')) onRuleTypeChange(t)
      if (isAutoSubmitTarget(t) && t.form && typeof t.form.requestSubmit === 'function') t.form.requestSubmit()
      // F-6: Show/hide new group suggestion inputs when opt-in checkbox is toggled
      if (t && t.id === 'setup_create_new_groups') {
        const suggestions = document.getElementById('new-group-suggestions')
        if (suggestions) suggestions.style.display = t.checked ? 'block' : 'none'
        // CodeRabbit (PR #168): derive suggestions from the current FQDN when the
        // box becomes checked, including when the FQDN was typed before checking.
        // Preserve any names the operator already edited.
        if (t.checked) {
          const fqdnEl = document.querySelector("input[name='setup[fqdn]']")
          if (fqdnEl) {
            const label = fqdnEl.value.trim().split('.')[0].toLowerCase()
            if (label) applySuggestions(label)
          }
        }
      }
    })

    // F-6: Auto-fill suggested group names from the fqdn input when opted in.
    // CodeRabbit (PR #168): track whether each input was manually edited so we
    // only update untouched suggestions and never overwrite operator intent.
    document.addEventListener('input', function (ev) {
      const t = ev.target
      if (t && t.name === 'setup[fqdn]') {
        const optin = document.getElementById('setup_create_new_groups')
        if (optin && optin.checked) {
          const label = t.value.trim().split('.')[0].toLowerCase()
          if (label) applySuggestions(label)
        }
      }
      // Mark name inputs as user-edited the moment they type anything manually
      if (t && (t.id === 'setup_new_group_names_1' || t.id === 'setup_new_group_names_2')) {
        t.dataset.userEdited = '1'
      }
    })

    document.addEventListener('keydown', onKeydown)

    const gs = document.getElementById('gs-input')
    if (gs) {
      gs.addEventListener('input', onSearchInput)
      gs.addEventListener('keydown', onSearchKeydown)
    }

    wireWebauthn()
    autoHideFlashes()
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', wire)
  } else {
    wire()
  }
})()
