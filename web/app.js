"use strict";

(() => {
  const $ = id => document.getElementById(id);
  const state = { csrf: null, user: null, expires: 0, clockOffset: 0, keys: new Map(), candidates: new Map(), switchLock: null, epoch: 0, revision: 0, nav: null, boot: null };
  const pending = new Map();
  const accountChannel = typeof BroadcastChannel === "function" ? new BroadcastChannel("attendance-account-events-v1") : null;
  let refreshPromise = null;
  let viewVersion = 0;
  const DB_NAME = "acoustic-attendance-v1";
  const STORE = "enrolled-browser";
  const KEY_ID = "credential";

  function node(tag, text, className) {
    const el = document.createElement(tag);
    if (text !== undefined && text !== null) el.textContent = String(text);
    if (className) el.className = className;
    return el;
  }
  function message(id, text, type = "") {
    const el = $(id);
    if (!el) return;
    el.textContent = text || "";
    el.className = `message ${type}`;
    el.setAttribute?.("role", type === "error" ? "alert" : "status");
    el.setAttribute?.("aria-live", type === "error" ? "assertive" : "polite");
    el.hidden = !text;
  }
  function base64(bytes) {
    let raw = "";
    for (const value of new Uint8Array(bytes)) raw += String.fromCharCode(value);
    return btoa(raw).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  }
  function unbase64(text) {
    const raw = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
    return Uint8Array.from(raw, value => value.charCodeAt(0));
  }
  function browserDB() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => req.result.createObjectStore(STORE);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(new Error("Could not open your saved sign-in details. Please try again."));
      req.onblocked = () => reject(new Error("Close other attendance tabs and try again."));
    });
  }
  async function storedCredentials(value) {
    const db = await browserDB();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, value === undefined ? "readonly" : "readwrite");
        const store = tx.objectStore(STORE);
        let legacy = null;
        let accounts = [];
        if (value === undefined) {
          // Keep the original non-extractable credential; account-specific
          // entries take precedence after an administrator-approved reset.
          const old = store.get(KEY_ID);
          const current = store.getAll(IDBKeyRange.bound("account:", "account:\uffff"));
          old.onsuccess = () => { legacy = old.result || null; };
          current.onsuccess = () => { accounts = current.result || []; };
        } else {
          store.put(value, `account:${value.loginName}`);
          store.delete(`pending:${value.loginName}`);
        }
        tx.oncomplete = () => {
          if (value !== undefined) { resolve(value); return; }
          const keys = new Map();
          for (const credential of [legacy, ...accounts]) {
            if (credential && typeof credential.loginName === "string" && credential.privateKey) keys.set(credential.loginName, credential);
          }
          resolve(keys);
        };
        tx.onerror = tx.onabort = () => reject(new Error("Could not save your sign-in details. Please try again."));
      });
    } finally { db.close(); }
  }
  async function sign(challenge, key) {
    const result = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, unbase64(challenge.payload_b64));
    if (result.byteLength !== 64) throw new Error("This browser could not complete secure sign-in.");
    return base64(result);
  }
  async function candidateCredentials(value) {
    const db = await browserDB();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, value === undefined ? "readonly" : "readwrite");
        const store = tx.objectStore(STORE);
        let entries = [];
        let winner = value;
        if (value === undefined) {
          const req = store.getAll(IDBKeyRange.bound("pending:", "pending:\uffff"));
          req.onsuccess = () => { entries = req.result || []; };
        } else {
          // One transaction chooses the same retained candidate for concurrent tabs.
          const req = store.get(`pending:${value.loginName}`);
          req.onsuccess = () => {
            if (req.result) winner = req.result;
            else store.put(value, `pending:${value.loginName}`);
          };
        }
        tx.oncomplete = () => resolve(value === undefined ? new Map(entries.map(key => [key.loginName, key])) : winner);
        tx.onerror = tx.onabort = () => reject(new Error("Access setup could not be saved. Please try again."));
      });
    } finally { db.close(); }
  }
  async function reloadCredentials() {
    if (!window.isSecureContext || !crypto?.subtle || !window.indexedDB) return;
    [state.keys, state.candidates] = await Promise.all([storedCredentials(), candidateCredentials()]);
    keyState();
  }
  async function keyFingerprint(key) {
    const jwk = await crypto.subtle.exportKey("jwk", key.publicKey);
    // These four public string fields have the same canonical order as the server.
    const normalized = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normalized));
    return [...new Uint8Array(hash)].map(value => value.toString(16).padStart(2, "0")).join("");
  }
  function notifyTabs(type) { accountChannel?.postMessage({ type }); }
  async function refreshContext(invalidate = false) {
    if (invalidate) clearSession("Checking your current sign-in…");
    if (refreshPromise) return invalidate ? refreshPromise.then(() => refreshContext()) : refreshPromise;
    refreshPromise = (async () => {
      try { await reloadCredentials(); await bootstrap(); }
      catch (error) { message(state.user ? "global-message" : "auth-message", error.message, "error"); }
    })().finally(() => { refreshPromise = null; });
    return refreshPromise;
  }
  function clearSession(text = "") {
    const previousAccount = state.user?.id, previousExpiry = state.expires;
    state.dispose?.("session-ended"); state.dispose = null;
    window.AttendanceRoundsV2?.clearAccount(previousAccount, previousExpiry).catch(() => {});
    state.epoch += 1;
    state.revision += 1;
    viewVersion += 1;
    for (const [controller, keepalive] of [...pending]) {
      if (!keepalive) {
        controller.abort();
        pending.delete(controller);
      }
    }
    state.user = null;
    state.expires = 0;
    state.nav = null;
    $("workspace").hidden = true;
    const workspaceContent = $("workspace-content");
    if (workspaceContent) {
      workspaceContent.inert = false;
      workspaceContent.replaceChildren();
    }
    $("role-navigation").replaceChildren();
    $("auth-view").hidden = true;
    $("renew-dialog").close();
    $("password-reset-dialog")?.close();
    window.AttendanceDraftTabs?.cancel();
    window.AttendanceDraftViews?.cancel();
    document.querySelectorAll("dialog.operation-dialog").forEach(el => { el.close(); el.remove(); });
    $("login-password").value = "";
    $("renew-password").value = "";
    message("auth-message", text, text ? "error" : "");
  }
  async function request(path, method = "GET", body, options = {}) {
    const epoch = state.epoch;
    const controller = new AbortController();
    const keepalive = options.keepalive === true;
    pending.set(controller, keepalive);
    const abort = () => controller.abort();
    options.signal?.addEventListener("abort", abort, { once: true });
    if (options.signal?.aborted) controller.abort();
    const timeout = Number.isFinite(options.timeoutMs) ? Math.max(1000, Math.min(50000, options.timeoutMs)) : 50000;
    const timer = setTimeout(abort, timeout);
    try {
      const response = await fetch(path, {
        method, credentials: "same-origin", cache: "no-store", signal: controller.signal, keepalive,
        headers: { ...(method === "GET" ? {} : { "Content-Type": options.raw ? options.contentType || "audio/wav" : "application/json", "X-CSRF-Token": state.csrf || "" }), ...(state.user ? { "X-Account-ID": state.user.id } : {}), ...options.headers },
        body: body === undefined ? undefined : options.raw ? body : JSON.stringify(body),
      });
      if (response.ok && options.binary) {
        const bytes = await response.arrayBuffer();
        if (bytes.byteLength > 1152044) throw new Error("The audio response exceeded its limit.");
        if (epoch !== state.epoch) throw new DOMException("Session changed", "AbortError");
        return bytes;
      }
      const text = await response.text();
      if (text.length > 512 * 1024) throw new Error("The server response was too large.");
      let data;
      try { data = JSON.parse(text); } catch { throw new Error("The server returned an unreadable response. Try again."); }
      if (epoch !== state.epoch) throw new DOMException("Session changed", "AbortError");
      if (path !== "/api/auth/bootstrap" && Object.hasOwn(data, "account_switch_lock")) {
        state.switchLock = data.account_switch_lock;
        if (Number.isFinite(data.server_time)) state.clockOffset = data.server_time - Date.now() / 1000;
        keyState();
      }
      if (!response.ok) {
        if (data.error?.code === "account_context_changed") {
          clearSession("The signed-in account changed. Refreshing your current account…");
          queueMicrotask(() => refreshContext());
        }
        if (response.status === 401 && state.user && data.error?.code === "authentication_required") {
          if (state.boot?.demo_lecturer_only) queueMicrotask(() => refreshContext());
          else clearSession("Your sign-in expired. Please sign in again.");
        }
        const error = new Error(data.error?.message || "This action could not be completed.");
        error.code = data.error?.code;
        error.status = response.status;
        const retryHeader = response.headers?.get?.("Retry-After");
        const retryNum = retryHeader !== null && retryHeader !== undefined ? Number(retryHeader) : NaN;
        if (Number.isFinite(retryNum) && retryNum >= 0) error.retryAfterSeconds = retryNum;
        throw error;
      }
      return data;
    } catch (error) {
      if (error.name === "AbortError") { const cancelled = new Error("The request was cancelled or timed out. Check your connection before trying again."); cancelled.name = "AbortError"; throw cancelled; }
      if (error instanceof TypeError) throw new Error("Cannot reach the attendance server. Check your connection.");
      throw error;
    } finally { clearTimeout(timer); options.signal?.removeEventListener("abort", abort); pending.delete(controller); }
  }
  function tabs(tab) {
    const motion = window.AttendanceDraftTabs?.before();
    const login = tab === "login";
    $("login-panel").hidden = !login;
    $("enroll-panel").hidden = login;
    $("login-tab").classList.toggle("selected", login);
    $("enroll-tab").classList.toggle("selected", !login);
    $("login-tab").setAttribute("aria-selected", String(login));
    $("enroll-tab").setAttribute("aria-selected", String(!login));
    message("auth-message", "");
    window.AttendanceDraftTabs?.after(motion, login ? $("login-panel") : $("enroll-panel"));
  }
  function keyState() {
    const supported = window.isSecureContext && Boolean(crypto?.subtle) && Boolean(window.indexedDB);
    const loginName = $("login-name").value.trim().toLowerCase();
    const credential = state.keys.get(loginName) || state.candidates.get(loginName);
    const el = $("key-state");
    el.classList.toggle("ok", Boolean(credential));
    el.textContent = supported ? "" : "Sign-in requires HTTPS and browser storage (IndexedDB).";
    el.hidden = supported;
    $("login-button").disabled = !supported || !state.csrf;
    $("enroll-button").disabled = !supported || !state.csrf;
    updateSwitchClock();
  }
  function switchRemaining() {
    return state.switchLock ? Math.max(0, Math.ceil(state.switchLock.locked_until - (Date.now() / 1000 + state.clockOffset))) : 0;
  }
  function updateSwitchClock() {
    const staff = Boolean(state.user && state.user.role !== "student");
    const clock = $("switch-countdown").closest(".session-clock");
    if (clock) clock.hidden = staff;
    const remaining = staff ? 0 : switchRemaining();
    const countdown = `${String(Math.floor(remaining / 60)).padStart(2, "0")}:${String(remaining % 60).padStart(2, "0")}`;
    const cdEl = $("switch-countdown");
    const nextCd = remaining ? countdown : "Available";
    if (cdEl.textContent !== nextCd) cdEl.textContent = nextCd;
    const swEl = $("switch-state");
    swEl.hidden = !remaining;
    const nextSw = remaining ? `You can switch accounts in ${countdown}. Current account: ${state.switchLock.login_name}.` : "";
    if (swEl.textContent !== nextSw) swEl.textContent = nextSw;
  }
  function setSession(data, authenticated = false) {
    if (authenticated) state.revision += 1;
    const changed = state.user?.id !== data.user.id;
    const expires = data.expires_at || data.session_expires_at;
    const renewed = state.user && !changed && state.expires !== expires;
    const previousNav = renewed ? state.nav : null;
    if (changed && state.user) clearSession();
    if (renewed) {
      state.dispose?.("session-renewal"); state.dispose = null;
      window.AttendanceDraftViews?.cancel();
      window.AttendanceRoundsV2?.clearAccount(state.user.id, state.expires).catch(() => {});
      document.querySelectorAll("dialog.operation-dialog").forEach(el => { el.close(); el.remove(); });
      state.epoch += 1; viewVersion += 1; state.nav = null;
      for (const [controller, keepalive] of pending) if (!keepalive) controller.abort();
    }
    state.user = data.user;
    state.expires = expires;
    state.clockOffset = data.server_time - Date.now() / 1000;
    state.switchLock = data.account_switch_lock || null;
    $("auth-view").hidden = true;
    $("workspace").hidden = false;
    const sessionTools = document.querySelector?.(".session-tools");
    if (sessionTools) sessionTools.hidden = Boolean(state.boot?.demo_lecturer_only);
    $("role-label").textContent = data.user.role.toUpperCase();
    $("welcome-title").textContent = `Hello, ${data.user.display_name}`;
    $("workspace-subtitle").textContent = data.user.role === "admin" ? "Accounts and classes." : data.user.role === "lecturer" ? "Classes, attendance and student lists." : "Your classes and attendance.";
    $("login-password").value = "";
    if (changed) message("global-message", "");
    updateClock();
    if (changed || renewed || !state.nav) navigation(previousNav);
  }
  async function bootstrap() {
    const revision = state.revision;
    try {
      const data = await request("/api/auth/bootstrap");
      if (revision !== state.revision) return;
      if (data.origin !== location.origin || data.key_namespace !== DB_NAME) throw new Error("Open the original portal link to sign in.");
      state.boot = data;
      state.csrf = data.csrf_token;
      state.clockOffset = data.server_time - Date.now() / 1000;
      state.switchLock = data.account_switch_lock || null;
      $("connection-dot").className = "dot ready";
      $("connection-text").textContent = "Connected";
      keyState();
      if (data.user) setSession(data);
      else if (state.user) clearSession("You signed out in another tab. Please sign in again.");
      const cleanupRevision = state.revision, cleanupAccount = state.user?.id, cleanupExpiry = state.expires;
      window.AttendanceRoundsV2?.cleanupSession(cleanupAccount, cleanupExpiry, data.server_time,
        () => state.revision === cleanupRevision && state.user?.id === cleanupAccount && state.expires === cleanupExpiry).catch(() => {});
      return true;
    } catch (error) {
      if (revision !== state.revision) return false;
      $("connection-dot").className = "dot error";
      $("connection-text").textContent = "Unavailable";
      if ($("auth-view").hidden) {
        $("workspace").hidden = false;
        message("global-message", error.message, "error");
      } else {
        message("auth-message", error.message, "error");
      }
      keyState();
      return false;
    }
  }
  async function credentialFor(binding) {
    const canonical = binding.canonical_login_name;
    const choices = [state.keys.get(canonical), state.candidates.get(canonical), ...state.keys.values(), ...state.candidates.values()].filter(Boolean);
    for (const key of new Set(choices)) if (await keyFingerprint(key) === binding.public_key_fingerprint) return key;
    return null;
  }
  async function retainCanonicalAlias(key, canonical) {
    if (!key || typeof canonical !== "string" || !canonical) return;
    const alias = { ...key, loginName: canonical };
    // Keep every legacy/pending entry. Alias persistence is optional because
    // fingerprint lookup still finds the original durable non-extractable key.
    try { await storedCredentials(alias); notifyTabs("credential"); } catch {}
    state.keys.set(canonical, alias);
  }
  async function authenticate(loginName, password, action = "login") {
    loginName = loginName.trim().toLowerCase();
    const revision = state.revision;
    if (!state.keys.size && !state.candidates.size) throw new Error("Access setup is required. Choose Set up access.");
    const challenge = await request("/api/auth/challenge", "POST", { action, login_name: loginName });
    const binding = JSON.parse(new TextDecoder().decode(unbase64(challenge.payload_b64)));
    const key = await credentialFor(binding);
    if (!key) throw new Error("This account needs an access reset before signing in.");
    const signature = await sign(challenge, key);
    if (revision !== state.revision) throw new Error("Your sign-in changed. Please try again.");
    const result = await request(action === "reauthenticate" ? "/api/auth/reauthenticate" : "/api/auth/login", "POST", {
      login_name: loginName, password, challenge_id: challenge.challenge_id, signature,
    });
    await retainCanonicalAlias(key, result.user.login_name);
    if (revision !== state.revision) throw new Error("Your sign-in changed. Please try again.");
    return result;
  }
  async function busy(form, action, errorID = "global-message") {
    const buttons = [...form.querySelectorAll("button")];
    buttons.forEach(button => { button.disabled = true; });
    try { await action(); }
    catch (error) {
      message(errorID, error.message, "error");
      if (errorID === "global-message") $(errorID)?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
    }
    finally { buttons.forEach(button => { button.disabled = false; }); }
  }
  async function signCapture(challenge) {
    if (!state.user) throw new Error("Sign in before sending a recording.");
    const binding = JSON.parse(new TextDecoder().decode(unbase64(challenge.payload_b64)));
    const key = await credentialFor(binding);
    if (key) return sign(challenge, key);
    throw new Error("Your account needs an access reset.");
  }
  function updateClock() {
    updateSwitchClock();
    if (!state.user) return;
    const remaining = Math.max(0, Math.ceil(state.expires - (Date.now() / 1000 + state.clockOffset)));
    $("session-countdown").textContent = `${String(Math.floor(remaining / 60)).padStart(2, "0")}:${String(remaining % 60).padStart(2, "0")}`;
    if (state.boot?.demo_lecturer_only) {
      if (remaining <= 60 && !refreshPromise) refreshContext();
      return;
    }
    if (!remaining) { clearSession("Your sign-in expired. Please sign in again."); bootstrap(); }
  }
  function heading(title, copy, refresh) {
    const wrapper = node("div", null, "section-heading");
    const text = node("div");
    text.append(node("h2", title));
    if (copy) text.append(node("p", copy));
    wrapper.append(text);
    if (refresh) { const button = node("button", "Refresh", "secondary"); button.type = "button"; button.addEventListener("click", refresh); wrapper.append(button); }
    return wrapper;
  }
  function empty(title, copy) { const el = node("div", null, "empty"); el.append(node("strong", title), node("span", copy)); return el; }
  function table(headers, rows, className = "") {
    const wrapper = node("div", null, `table-wrap ${className}`.trim()); const tableEl = node("table"); const head = node("thead"); const tr = node("tr");
    headers.forEach(value => tr.append(node("th", value))); head.append(tr); tableEl.append(head);
    const body = node("tbody"); rows.forEach(values => { const row = node("tr"); values.forEach(value => { const td = node("td"); if (value instanceof Node && value.classList?.contains("person-actions")) td.classList.add("person-actions-cell"); td.append(value instanceof Node ? value : node("span", value)); row.append(td); }); body.append(row); });
    if (className === "student-history-table") {
      tableEl.setAttribute("role", "table"); head.setAttribute("role", "rowgroup"); body.setAttribute("role", "rowgroup");
      tr.setAttribute("role", "row"); for (const th of tr.children) th.setAttribute("role", "columnheader");
      for (const row of body.children) {
        row.setAttribute("role", "row");
        for (const td of row.children) td.setAttribute("role", "cell");
      }
    }
    tableEl.append(body); wrapper.append(tableEl); return wrapper;
  }
  function button(label, action, className = "secondary") { const el = node("button", label, className); el.type = "button"; el.addEventListener("click", action); return el; }
  function field(form, label, name, type = "text", choices, initial = "") {
    const group = node("div"); const id = `field-${name}-${Math.random().toString(36).slice(2, 9)}`; const labelEl = node("label", label); labelEl.htmlFor = id;
    const input = node(type === "select" ? "select" : type === "textarea" ? "textarea" : "input");
    if (type !== "select" && type !== "textarea") input.type = type;
    input.name = name; input.id = id; input.required = name !== "reason"; input.maxLength = type === "password" ? 128 : name === "reason" ? 240 : name === "email" || name === "login_name" ? 254 : 100;
    if (type === "password") { input.autocomplete = "new-password"; input.minLength = 12; }
    if (type === "email") { input.inputMode = "email"; input.autocomplete = "email"; input.autocapitalize = "none"; input.spellcheck = false; input.placeholder = "you@example.com"; }
    if (choices) choices.forEach(value => { const option = node("option", value.label); option.value = value.value; input.append(option); });
    if (initial) input.value = initial;
    if (type === "textarea" && name === "reason") { input.rows = 1; input.classList.add("reason-autosize"); }
    group.append(labelEl, input); form.append(group); return input;
  }
  function formData(form) { return Object.fromEntries(new FormData(form).entries()); }
  function operation(title, specs, submit, onResult, infoNodes = []) {
    const trigger = document.activeElement;
    const dialog = node("dialog", null, "operation-dialog"), form = node("form"), error = node("div", null, "message error");
    const titleEl = node("h2", title);
    titleEl.id = `op-title-${Math.random().toString(36).slice(2, 9)}`;
    dialog.setAttribute("aria-labelledby", titleEl.id);
    dialog.setAttribute("aria-label", title);
    error.setAttribute("role", "alert"); error.setAttribute("aria-live", "assertive"); error.hidden = true;
    form.append(titleEl);
    const extra = Array.isArray(infoNodes) ? infoNodes : [infoNodes].filter(Boolean);
    if (extra.length) form.append(...extra);
    specs.forEach(spec => field(form, spec.label, spec.name, spec.type, spec.choices, spec.initial));
    const controls = node("div", null, "actions"), cancel = button("Cancel", () => dialog.close()), confirm = node("button", "Confirm", "primary");
    confirm.type = "submit"; controls.append(cancel, confirm);
    form.append(error, controls); dialog.append(form); document.body.append(dialog);
    dialog.addEventListener("close", () => { form.reset(); dialog.remove(); if (trigger?.isConnected && document.activeElement === document.body) trigger.focus?.(); });
    let submitting = false;
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (submitting || !dialog.open || !dialog.isConnected) return;
      const epoch = state.epoch; submitting = true; error.hidden = true; confirm.disabled = true;
      let failed = false;
      try {
        const result = await submit(formData(form));
        if (epoch !== state.epoch || !dialog.open) return;
        dialog.close();
        if (onResult) {
          try { await onResult(result); }
          catch (err) { message("global-message", err.message, "error"); $("global-message")?.scrollIntoView?.({ block: "nearest", behavior: "smooth" }); }
        }
      } catch (err) {
        if (epoch === state.epoch && dialog.open) { error.textContent = err.message; error.hidden = false; failed = true; }
      } finally {
        submitting = false;
        if (dialog.open) { confirm.disabled = false; if (failed) confirm.focus(); }
      }
    }); dialog.showModal();
  }
  function invitation(data) {
    if (!data?.invitation) return;
    const host = $("workspace-content");
    host.querySelectorAll(".token-box").forEach(el => el.remove());
    const box = node("div", null, "token-box"); const token = data.invitation;
    box.append(node("strong", `Access invitation for ${token.login_name}`), node("p", "Share this invitation with the account holder during access setup. It can be used once."), node("code", token.token));
    box.append(button("Copy invitation", async () => { try { await navigator.clipboard.writeText(token.token); message("global-message", "Invitation copied.", "success"); } catch { message("global-message", "Select the invitation above and copy it."); } }));
    host.prepend(box);
    box.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
  }
  const reason = { name: "reason", label: "Reason for this change", type: "textarea" };
  function navigation(preferredView = null) {
    const choices = state.user.role === "admin" ? [["people", "People", people], ["classes", "Classes", classes], ["audit", "Activity", audit], ["profile", "Your account", profile]] : state.user.role === "lecturer" ? [["sessions", "Class sessions", teacherSessions], ["roster", "Class roster", teacherRoster], ["profile", "Your account", profile]] : [["sessions", "My classes", studentSessions], ["profile", "Your account", profile]];
    $("role-navigation").replaceChildren();
    for (const [id, label, render] of choices) { const el = button(label, () => openView(id, render), ""); el.dataset.view = id; $("role-navigation").append(el); }
    const target = choices.find(([id]) => id === preferredView) || choices[0];
    openView(target[0], target[2]);
  }
  async function openView(id, render) {
    state.dispose?.("view-change"); state.dispose = null;
    state.nav = id; message("global-message", ""); const version = ++viewVersion;
    $("role-navigation").querySelectorAll("button").forEach(el => el.classList.toggle("active", el.dataset.view === id));
    const host = $("workspace-content");
    const movement = window.AttendanceDraftViews?.begin(host, version, () => current(version));
    if (!movement) host.replaceChildren();
    try {
      if (movement && !await movement.ready) return;
      if (!current(version)) return;
      await render(version);
      if (current(version)) await movement?.finish();
    } catch (error) {
      if (current(version)) { host.replaceChildren(); message("global-message", error.message, "error"); }
    } finally { movement?.cancel(); }
  }
  const current = version => version === viewVersion && Boolean(state.user);
  function roundContext(version, role, lesson) {
    const accountId = state.user.id, epoch = state.epoch, sessionExpiry = state.expires;
    const lessonId = lesson?.id, classId = lesson?.class_id;
    let openingSession = false;
    const valid = () => current(version) && state.user?.id === accountId && state.epoch === epoch && state.expires === sessionExpiry && state.expires > Date.now()/1000 + state.clockOffset;
    const assertCurrent = () => { if (!valid()) throw new Error("Open the class again to continue."); };
    return { host: $("workspace-content"), current: valid,
      request: (...args) => {
        const keepalive = args[3]?.keepalive === true;
        if (keepalive) {
          if (!(Boolean(state.user) && state.user.id === accountId && state.epoch === epoch && state.expires === sessionExpiry)) {
            throw new Error("Open the class again to continue.");
          }
        } else {
          assertCurrent();
        }
        return request(...args);
      },
      sign: async challenge => { assertCurrent(); const signature = await signCapture(challenge); assertCurrent(); return signature; },
      account: () => state.user, remaining: () => state.expires - (Date.now()/1000 + state.clockOffset),
      sessionExpiresAt: () => state.expires,
      dispose: callback => { if (valid()) state.dispose = callback; else callback("session-ended"); },
      backToSessions: () => {
        assertCurrent();
        return openView("sessions", role === "teacher" ? teacherSessions : studentSessions);
      },
      closeSession: role === "teacher" ? () => {
        assertCurrent();
        return operation(`Close ${lesson.class_name || lesson.title}`, [reason], body => {
          assertCurrent();
          return request(`/api/lecturer/lessons/${lessonId}/close`, "POST", body);
        }, () => openView("sessions", teacherSessions));
      } : undefined,
      openSession: async nextLesson => {
        assertCurrent();
        if (openingSession) return false;
        if (!["student", "teacher"].includes(role) || !classId || !lessonId || !nextLesson ||
            typeof nextLesson.id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(nextLesson.id) ||
            nextLesson.id === lessonId || nextLesson.class_id !== classId || nextLesson.state !== "open") {
          throw new Error("The new session could not be opened. Refresh your classes and try again.");
        }
        const next = { ...nextLesson };
        openingSession = true;
        try {
          if (role === "student") {
            await request(`/api/lessons/${encodeURIComponent(next.id)}/enter`, "POST", {});
            assertCurrent();
          }
          await openView("sessions", value => attendanceView(value, role, next));
          return true;
        } catch (error) { openingSession = false; throw error; }
      },
      review: (id,refresh) => { assertCurrent(); return operation("Review attendance", [
        {name:"present",label:"Attendance after lecturer review",type:"select",choices:[{value:"true",label:"Present"},{value:"false",label:"Absent"}]},reason],
        body => { assertCurrent(); return request(`/api/lecturer/captures/${id}/manual`,"POST",{present:body.present === "true",reason:body.reason}); },refresh); },
      reviewStudent: (lessonId, studentId, refresh, studentInfo, liveInfo) => {
        assertCurrent();
        const infoNodes = [];
        if (studentInfo) {
          const telemetry = node("div", null, "review-telemetry muted");
          const email = studentInfo.email || (studentInfo.login_name?.includes("@") ? studentInfo.login_name : "");
          const nameEmail = email && email !== studentInfo.display_name
            ? `${studentInfo.display_name} (${email})`
            : `${studentInfo.display_name}${studentInfo.login_name ? ` (${studentInfo.login_name})` : ""}`;
          telemetry.append(node("p", nameEmail));
          const captureStatus = studentInfo.latest_capture_status || liveInfo?.recording?.capture?.status || liveInfo?.capture?.status;
          const hasSubmitted = (Number(studentInfo.submitted_capture_count) > 0) || Boolean(captureStatus);
          const activity = hasSubmitted
            ? `Submitted recording (${captureStatus || (studentInfo.submitted_capture_count ? `${studentInfo.submitted_capture_count} submitted` : "submitted")})`
            : (liveInfo?.ready || liveInfo?.eligible || liveInfo?.recording)
              ? "Armed / attempted recording in this session"
              : "No recording attempt in this session";
          telemetry.append(node("p", activity));
          const captureReason = studentInfo.latest_capture_reason || liveInfo?.recording?.capture?.result?.geofence_reason || liveInfo?.capture?.result?.geofence_reason || "";
          if (captureReason) {
            telemetry.append(node("p", `Reason: ${captureReason}`));
          }
          const note = typeof studentInfo.review_reason === "string" ? studentInfo.review_reason.trim() : "";
          if (note && note !== "--" && note !== "—") {
            telemetry.append(node("p", `Student note: ${note}`));
          }
          infoNodes.push(telemetry);
        }
        return operation("Review lesson attendance", [
          { name: "present", label: "Attendance after lecturer review", type: "select", choices: [{ value: "true", label: "Present" }, { value: "false", label: "Absent" }] },
          reason
        ], body => {
          assertCurrent();
          return request(`/api/lecturer/lessons/${lessonId}/attendance/${studentId}/manual`, "POST", {
            present: body.present === "true",
            reason: body.reason
          });
        }, refresh, infoNodes);
      },
      notify: (text,type="") => { if (valid()) message("global-message",text,type); } };
  }
  async function attendanceView(version, role, lesson) {
    const ctx = roundContext(version, role, lesson);
    let info;
    try { info = await ctx.request("/api/v2/info"); }
    catch (error) { if (error.status !== 404) throw error; }
    if (!ctx.current()) return;
    if (info && typeof info.enabled !== "boolean") throw new Error("The server returned an unreadable capture configuration.");
    if (info?.enabled) {
      if (!window.AttendanceRoundsV2) throw new Error("Reload this page to load the whole-record capture interface.");
      return window.AttendanceRoundsV2[role](ctx, lesson, info);
    }
    return window.AttendanceRounds[role](ctx, lesson);
  }
  function confirmAccountState(user, version) {
    const actorId = state.user?.id, epoch = state.epoch, targetId = user.id;
    const activate = !user.active, verb = activate ? "Reactivate" : "Deactivate";
    const valid = () => current(version) && state.user?.id === actorId && state.epoch === epoch;
    if (!valid()) return;
    const trigger = document.activeElement;
    const dialog = node("dialog", null, "operation-dialog"), form = node("form"), error = node("div", null, "message error");
    const titleEl = node("h2", `${verb} account?`);
    titleEl.id = `confirm-acct-title-${Math.random().toString(36).slice(2, 9)}`;
    dialog.setAttribute("aria-labelledby", titleEl.id);
    dialog.setAttribute("aria-label", `${verb} account`); error.setAttribute("role", "alert"); error.hidden = true;
    const description = `${user.display_name} (${user.email || user.login_name})`;
    form.append(titleEl, node("p", activate ? `Reactivate ${description}?` : `${description} will be signed out and unable to sign in.`));
    const controls = node("div", null, "actions"), cancel = button("Cancel", () => dialog.close());
    const confirm = node("button", verb, activate ? "primary" : "secondary danger"); confirm.type = "submit";
    controls.append(cancel, confirm); form.append(error, controls); dialog.append(form); document.body.append(dialog);
    dialog.addEventListener("close", () => { form.reset(); dialog.remove(); if (trigger?.isConnected && document.activeElement === document.body) trigger.focus?.(); });
    let submitting = false;
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (submitting || !dialog.open || !dialog.isConnected) return;
      if (!valid()) { dialog.close(); return; }
      submitting = true; error.hidden = true; cancel.disabled = true; confirm.disabled = true;
      let failed = false;
      try {
        await request(`/api/admin/users/${targetId}/active`, "POST", {
          active: activate,
          reason: activate ? "Administrator confirmed account reactivation" : "Administrator confirmed account deactivation",
        });
        if (!valid() || !dialog.open) { dialog.close(); return; }
        dialog.close(); await openView("people", people);
      } catch (err) {
        if (valid() && dialog.open) { error.textContent = err.message; error.hidden = false; failed = true; }
      } finally {
        submitting = false;
        if (!valid()) dialog.close();
        else if (dialog.open) { cancel.disabled = false; confirm.disabled = false; if (failed) confirm.focus(); }
      }
    });
    dialog.showModal();
  }

  async function people(version) {
    const data = await request("/api/admin/users"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("People", "Accounts and access.", () => openView("people", people)));
    const rows = data.users.map(user => {
      const name = node("div"); name.append(node("strong", user.display_name), node("span", user.login_name, "subtle"));
      const actions = node("div", null, "person-actions");
      if (!user.credential_enrolled && user.active) actions.append(button("Invitation", () => operation("Create access invitation", [reason], body => request(`/api/admin/users/${user.id}/invitation`, "POST", body), invitation)));
      actions.append(button("Reset access", () => operation(`Reset access: ${user.login_name}`, [reason], body => request(`/api/admin/users/${user.id}/device-reset`, "POST", body), async result => {
        await openView("people", people);
        if (result.invitation) invitation(result);
        else message("global-message", "Access reset. Reactivate this account before creating a new invitation.", "success");
      })), button("Password", () => operation(`Reset password: ${user.login_name}`, [{ name: "password", label: "New password", type: "password" }, reason], body => request(`/api/admin/users/${user.id}/password-reset`, "POST", body), async result => { await openView("people", people); invitation(result); })));
      actions.append(button("Email", () => operation(`Change email: ${user.login_name}`, [{ name: "email", label: "Email", type: "email", initial: user.email || "" }, reason], body => request(`/api/admin/users/${user.id}/email`, "PUT", body), async result => {
        if (result.sign_in_required) { clearSession(); notifyTabs("authentication"); if (await bootstrap() !== false) message("auth-message", "Email changed. Sign in with your new email.", "success"); }
        else { await openView("people", people); invitation(result); message("global-message", "Email updated. The account holder must sign in again.", "success"); }
      })));
      actions.append(button(user.active ? "Deactivate" : "Reactivate", () => confirmAccountState(user, version), user.active ? "secondary danger" : "secondary"));
      return [name, user.role, user.credential_enrolled ? "Completed" : "Needs setup", user.active ? "Active" : "Inactive", actions];
    });
    content.append(rows.length ? table(["Person", "Role", "Access", "Account", "Actions"], rows) : empty("No accounts", "Create an account below."));
    const panel = node("div", null, "panel"); panel.style.marginTop = "24px"; panel.append(node("h3", "Create an account")); const form = node("form", null, "form-grid");
    field(form, "Email", "email", "email"); field(form, "Display name", "display_name"); field(form, "Role", "role", "select", ["student", "lecturer", "admin"].map(value => ({ value, label: value[0].toUpperCase() + value.slice(1) }))); field(form, "Initial password", "password", "password"); field(form, reason.label, "reason", "textarea"); const submit = node("button", "Create account", "primary"); submit.type = "submit"; form.append(submit); panel.append(form); content.append(panel);
    form.addEventListener("submit", event => { event.preventDefault(); busy(form, async () => { const result = await request("/api/admin/users", "POST", formData(form)); form.reset(); await openView("people", people); invitation(result); }); });
  }
  async function classes(version) {
    const [data, accounts] = await Promise.all([request("/api/admin/classes"), request("/api/admin/users")]); if (!current(version)) return;
    const lecturers = accounts.users.filter(user => user.role === "lecturer" && user.active);
    const content = $("workspace-content"); content.replaceChildren(heading("Classes", "Assign lecturers and manage student rosters.", () => openView("classes", classes)));
    const cards = node("div", null, "cards");
    const activeIds = new Set(lecturers.map(user => user.id));
    for (const item of data.classes) {
      const card = node("div", null, "class-card"), cardActions = node("div", null, "class-card-actions");
      card.append(node("span", "CLASS", "eyebrow"), node("h3", item.name), node("p", `Lecturer: ${item.lecturer_name}`));
      const lecturerChoices = lecturers.map(user => ({ value: user.id, label: user.display_name }));
      if (item.lecturer_id && !activeIds.has(item.lecturer_id)) {
        lecturerChoices.unshift({ value: item.lecturer_id, label: `${item.lecturer_name || "Current lecturer"} (inactive)` });
      }
      cardActions.append(
        button("Manage roster", () => openView("classes", value => adminRoster(value, item))),
        button("Change lecturer", () => operation(`Lecturer for ${item.name}`, [{ name: "lecturer_id", label: "Lecturer", type: "select", choices: lecturerChoices, initial: item.lecturer_id }, reason], body => request(`/api/admin/classes/${item.id}/lecturer`, "PUT", body), () => openView("classes", classes))),
        button("Delete class", () => operation(`Delete ${item.name}`, [reason], body => request(`/api/admin/classes/${item.id}`, "DELETE", body), async () => { await openView("classes", classes); message("global-message", "Class deleted.", "success"); }), "secondary danger")
      );
      card.append(cardActions);
      cards.append(card);
    }
    content.append(data.classes.length ? cards : empty("No classes yet", "Create a lecturer account, then add a class and its roster."));
    const panel = node("div", null, "panel"); panel.style.marginTop = "24px"; panel.append(node("h3", "Create a class"));
    if (!lecturers.length) panel.append(node("p", "Add an active lecturer account in People first.", "muted"));
    else { const form = node("form", null, "form-grid"); field(form, "Class name", "name"); field(form, "Lecturer", "lecturer_id", "select", lecturers.map(user => ({ value: user.id, label: user.display_name }))); field(form, reason.label, "reason", "textarea"); const submit = node("button", "Create class", "primary"); submit.type = "submit"; form.append(submit); panel.append(form); form.addEventListener("submit", event => { event.preventDefault(); busy(form, async () => { await request("/api/admin/classes", "POST", formData(form)); await openView("classes", classes); }); }); }
    content.append(panel);
  }
  async function adminRoster(version, item) {
    const [data, accounts] = await Promise.all([request(`/api/admin/classes/${item.id}/roster`), request("/api/admin/users")]); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading(item.name, "Manage the students enrolled in this class.", () => openView("classes", value => adminRoster(value, item))));
    const rows = data.students.map(user => [user.login_name, user.display_name, user.active ? "Active" : "Inactive", button("Remove", () => operation(`Remove ${user.login_name} from ${item.name}`, [reason], body => request(`/api/admin/classes/${item.id}/enrolments/${user.id}`, "DELETE", body), () => openView("classes", value => adminRoster(value, item))), "secondary danger")]);
    content.append(rows.length ? table(["Account ID", "Student", "Account", "Action"], rows) : empty("No students enrolled", "Add a student account below."));
    const enrolled = new Set(data.students.map(user => user.id)); const available = accounts.users.filter(user => user.role === "student" && user.active && !enrolled.has(user.id));
    const backBtn = button("Back to classes", () => openView("classes", classes), "secondary");
    if (available.length) {
      const panel = node("div", null, "panel"); panel.style.marginTop = "24px"; panel.append(node("h3", "Add a student"));
      const form = node("form", null, "form-grid");
      field(form, "Student", "student_id", "select", available.map(user => ({ value: user.id, label: `${user.display_name} (${user.login_name})` })));
      const reasonField = field(form, reason.label, "reason", "textarea");
      const formActions = node("div", null, "actions full roster-form-actions");
      const submit = node("button", "Add student", "primary"); submit.type = "submit";
      formActions.append(submit);
      if (available.length > 1) {
        const addAll = button(`Add all (${available.length})`, () => busy(form, async () => {
          await request(`/api/admin/classes/${item.id}/enrolments/bulk`, "POST", {
            student_ids: available.map(user => user.id),
            reason: reasonField.value || ""
          });
          await openView("classes", value => adminRoster(value, item));
        }), "secondary");
        formActions.append(addAll);
      }
      formActions.append(backBtn);
      form.append(formActions);
      panel.append(form); content.append(panel);
      form.addEventListener("submit", event => { event.preventDefault(); busy(form, async () => { await request(`/api/admin/classes/${item.id}/enrolments`, "POST", formData(form)); await openView("classes", value => adminRoster(value, item)); }); });
    } else {
      const backActions = node("div", null, "actions roster-back-actions");
      backActions.append(backBtn);
      content.append(backActions);
    }
  }
  function confirmAuditAction(version, eventIds, deleted, throughId = null) {
    const actorId = state.user?.id, epoch = state.epoch, ids = [...new Set(eventIds)];
    const valid = () => current(version) && state.user?.id === actorId && state.epoch === epoch;
    if (!valid() || (!ids.length && throughId === null)) return;
    const verb = deleted ? "Restore" : "Delete", label = ids.length === 1 ? "activity" : "activities";
    const trigger = document.activeElement;
    const dialog = node("dialog", null, "operation-dialog"), form = node("form"), error = node("div", null, "message error");
    dialog.setAttribute("aria-label", `${verb} ${label}`); error.setAttribute("role", "alert"); error.hidden = true;
    const title = throughId === null ? `${verb} ${ids.length} ${label}?` : "Delete all current activity?";
    const detail = throughId !== null ? "All activity recorded through this view will move to Deleted. You can restore it later."
      : deleted ? "The selected activity will return to Activity." : "The selected activity will move to Deleted. You can restore it later.";
    const titleEl = node("h2", title);
    titleEl.id = `confirm-audit-title-${Math.random().toString(36).slice(2, 9)}`;
    dialog.setAttribute("aria-labelledby", titleEl.id);
    form.append(titleEl, node("p", detail));
    const controls = node("div", null, "actions"), cancel = button("Cancel", () => dialog.close());
    const confirm = node("button", verb, deleted ? "primary" : "secondary danger"); confirm.type = "submit";
    controls.append(cancel, confirm); form.append(error, controls); dialog.append(form); document.body.append(dialog);
    dialog.addEventListener("close", () => { dialog.remove(); if (trigger?.isConnected && document.activeElement === document.body) trigger.focus?.(); });
    let submitting = false;
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (submitting || !dialog.open || !dialog.isConnected) return;
      if (!valid()) { dialog.close(); return; }
      submitting = true; error.hidden = true; cancel.disabled = true; confirm.disabled = true;
      let failed = false;
      try {
        const path = throughId === null ? deleted ? "restore" : "delete" : "delete-all";
        const body = throughId === null ? { event_ids: ids } : { through_id: throughId };
        const result = await request(`/api/admin/audit/${path}`, "POST", body);
        if (!valid() || !dialog.open) { dialog.close(); return; }
        dialog.close(); await openView("audit", value => audit(value, deleted));
        if (state.user?.id === actorId && state.epoch === epoch && state.nav === "audit") {
          const count = deleted ? result.restored_count : result.deleted_count;
          message("global-message", `${count} ${count === 1 ? "activity" : "activities"} ${deleted ? "restored" : "moved to Deleted"}.`, "success");
        }
      } catch (err) {
        if (valid() && dialog.open) { error.textContent = err.message; error.hidden = false; failed = true; }
      } finally {
        submitting = false;
        if (!valid()) dialog.close();
        else if (dialog.open) { cancel.disabled = false; confirm.disabled = false; if (failed) confirm.focus(); }
      }
    });
    dialog.showModal();
  }
  async function audit(version, deleted = false) {
    const data = await request(`/api/admin/audit?deleted=${deleted}&limit=100`); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("Activity", deleted ? "Deleted activity can be restored." : "Account, class and access changes.", () => openView("audit", value => audit(value, deleted))));
    const toolbar = node("div", null, "activity-toolbar"), views = node("div", null, "tabs activity-views");
    views.setAttribute("role", "group"); views.setAttribute("aria-label", "Activity view");
    for (const [isDeleted, label] of [[false, "Activity"], [true, "Deleted"]]) {
      const tab = button(label, () => openView("audit", value => audit(value, isDeleted)), isDeleted === deleted ? "selected" : "");
      tab.setAttribute("aria-pressed", String(isDeleted === deleted)); views.append(tab);
    }
    toolbar.append(views); content.append(toolbar);
    if (!data.events.length) { content.append(empty(deleted ? "No deleted activity" : "No recorded changes", deleted ? "Deleted activity will appear here until restored." : "Account and class changes will appear here.")); return; }
    const selected = new Set(), checks = new Map(), selectLabel = node("label", null, "activity-select-all");
    const all = node("input"); all.type = "checkbox"; all.setAttribute("aria-label", "Select all displayed activities");
    selectLabel.append(all, node("span", "Select all"));
    const summary = node("span", "0 selected", "activity-selection-count"); summary.setAttribute("role", "status");
    const bulk = button(deleted ? "Restore selected" : "Delete selected", () => confirmAuditAction(version, [...selected], deleted), deleted ? "secondary" : "secondary danger");
    bulk.disabled = true; toolbar.append(selectLabel, summary, bulk);
    if (!deleted) toolbar.append(button("Delete all", () => confirmAuditAction(version, [], false, data.events[0].id), "secondary danger"));
    const updateSelection = () => {
      all.checked = selected.size === checks.size; all.indeterminate = selected.size > 0 && selected.size < checks.size;
      summary.textContent = `${selected.size} selected`; bulk.disabled = !selected.size;
    };
    const rows = data.events.map(event => {
      const checkWrap = node("label", null, "activity-row-check");
      const check = node("input", null, "activity-checkbox"); check.type = "checkbox";
      check.setAttribute("aria-label", `Select ${event.action} at ${new Date(event.created_at * 1000).toLocaleString()}`);
      checkWrap.append(check);
      checks.set(event.id, check);
      check.addEventListener("change", () => { if (check.checked) selected.add(event.id); else selected.delete(event.id); updateSelection(); });
      return [checkWrap, new Date(event.created_at * 1000).toLocaleString(), event.action, event.actor_id || (event.action === "password_reset_requested" ? "Self-service recovery" : "Local operator"), event.reason || "—", button(deleted ? "Restore" : "Delete", () => confirmAuditAction(version, [event.id], deleted), deleted ? "secondary" : "secondary danger")];
    });
    all.addEventListener("change", () => { for (const [id, check] of checks) { check.checked = all.checked; if (all.checked) selected.add(id); else selected.delete(id); } updateSelection(); });
    content.append(table(["Select", "Time", "Action", "Actor", "Reason", "Actions"], rows));
  }
  const sessionDate = new Intl.DateTimeFormat("en-SG", { timeZone: "Asia/Singapore", dateStyle: "medium" });
  const sessionTime = new Intl.DateTimeFormat("en-SG", { timeZone: "Asia/Singapore", timeStyle: "short" });
  const distinctTitle = lesson => Boolean(lesson?.title && lesson?.class_name && lesson.title.trim().toLowerCase() !== lesson.class_name.trim().toLowerCase());
  async function teacherSessions(version) {
    const [classesData, lessons] = await Promise.all([request("/api/lecturer/classes"), request("/api/lecturer/lessons")]); if (!current(version)) return;
    const content = $("workspace-content");
    content.replaceChildren(heading("Class sessions", null, () => openView("sessions", teacherSessions)));
    const cards = node("div", null, "cards");
    const reviewCounts = new Map(), closed = [];
    const setReviewCount = (badge, count) => {
      badge.hidden = !count;
      const label = count ? `${count} review request${count === 1 ? "" : "s"}` : "";
      if (badge.textContent !== label) badge.textContent = label;
    };
    for (const lesson of lessons.lessons) {
      const badge = node("span", "", "status attendance-review-badge");
      badge.setAttribute("role", "status");
      reviewCounts.set(lesson.id, badge); setReviewCount(badge, lesson.pending_review_count);
      const open = () => openView("sessions", value => attendanceView(value, "teacher", lesson));
      const hasTime = Number.isFinite(lesson.created_at);
      const day = hasTime ? sessionDate.format(lesson.created_at * 1000) : "";
      const clock = hasTime ? sessionTime.format(lesson.created_at * 1000) : "";
      if (lesson.state === "closed") {
        const flags = node("div", null, "session-history-flags");
        flags.append(node("span", "Closed", "status capture-closed"), badge);
        const sessionLabel = distinctTitle(lesson) ? lesson.title : (clock || lesson.class_name || "");
        closed.push({ lesson, row: [day, sessionLabel, lesson.class_name, flags, button("View", open)] });
        continue;
      }
      const card = node("div", null, "class-card"), cardActions = node("div", null, "class-card-actions");
      const cardTitle = distinctTitle(lesson) ? lesson.title : (lesson.class_name || lesson.title);
      const cardMeta = distinctTitle(lesson) ? [lesson.class_name, day].filter(Boolean).join(" · ") : [day, clock].filter(Boolean).join(" · ");
      card.append(node("span", "Open", "status capture-open"), node("h3", cardTitle), node("p", cardMeta), badge);
      cardActions.append(button("Attendance sound", open), button("Close session", () => operation(`Close ${lesson.class_name || lesson.title}`, [reason],
        body => request(`/api/lecturer/lessons/${lesson.id}/close`, "POST", body), () => openView("sessions", teacherSessions)), "secondary danger"));
      card.append(cardActions);
      cards.append(card);
    }
    if (reviewCounts.size) {
      let checking = false;
      const timer = setInterval(async () => {
        if (!current(version) || document.hidden || checking) return;
        checking = true;
        try {
          const fresh = await request("/api/lecturer/lessons");
          if (!current(version)) return;
          for (const lesson of fresh.lessons) {
            const badge = reviewCounts.get(lesson.id);
            if (badge) setReviewCount(badge, lesson.pending_review_count);
          }
        } catch { /* The Refresh button can retry and show errors. */ }
        finally { checking = false; }
      }, 15000);
      state.dispose = () => clearInterval(timer);
    }
    if (cards.childElementCount) content.append(cards);
    const panel = node("div", null, "panel attendance-history");
    panel.append(node("h3", "Open a session"));
    if (!classesData.classes.length) panel.append(node("p", "No assigned classes.", "muted"));
    else {
      const form = node("form", null, "form-grid");
      const classSelect = field(form, "Class", "class_id", "select", classesData.classes.map(item => ({ value: item.id, label: item.name })), classesData.classes[0].id);
      const submit = node("button", "Open session", "primary"); submit.type = "submit"; form.append(submit);
      panel.append(form);
      form.addEventListener("submit", event => {
        event.preventDefault();
        busy(form, async () => {
          const matched = classesData.classes.find(item => item.id === classSelect.value);
          if (!matched) { classSelect.reportValidity?.(); return; }
          await request("/api/lecturer/lessons", "POST", { class_id: matched.id, class_name: matched.name });
          if (current(version)) await openView("sessions", teacherSessions);
        });
      });
    }
    content.append(panel);
    if (closed.length) {
      const history = node("section", null, "panel attendance-history");
      const filter = node("div", null, "session-date-filter"), results = node("div");
      const date = field(filter, "Filter by date", "session_date", "date"); date.required = false;
      const render = () => {
        const rows = closed.filter(({ lesson }) => !date.value ||
          (Number.isFinite(lesson.created_at) && new Date((lesson.created_at + 28800) * 1000).toISOString().slice(0, 10) === date.value)).map(item => item.row);
        results.replaceChildren(rows.length ? table(["Date", "Session", "Class", "Status", "Action"], rows)
          : empty("No sessions on this date", ""));
      };
      filter.append(button("Clear", () => { date.value = ""; render(); }, "ghost"));
      date.addEventListener("change", render);
      const header = node("div", null, "session-history-heading");
      header.append(node("h3", "Session history"), filter);
      history.append(header, results); content.append(history); render();
    }
  }
  async function teacherRoster(version) {
    const data = await request("/api/lecturer/classes"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("Class roster", "Students enrolled in your assigned classes."));
    if (!data.classes.length) { content.append(empty("No assigned classes", "No classes are assigned yet.")); return; }
    const select = node("select"); select.setAttribute("aria-label", "Select class roster"); data.classes.forEach(item => { const option = node("option", item.name); option.value = item.id; select.append(option); }); const holder = node("div"); holder.style.marginTop = "20px"; content.append(select, holder);
    let rosterVersion = 0;
    const load = async () => { const token = ++rosterVersion; try { const roster = await request(`/api/lecturer/classes/${select.value}/roster`); if (!current(version) || token !== rosterVersion) return; holder.replaceChildren(roster.students.length ? table(["Account ID", "Student", "Access", "Account"], roster.students.map(user => [user.login_name, user.display_name, user.credential_enrolled ? "Completed" : "Needs setup", user.active ? "Active" : "Inactive"])) : empty("No students enrolled", "Students will appear here once added to the class.")); } catch (error) { if (current(version) && token === rosterVersion) message("global-message", error.message, "error"); } };
    select.addEventListener("change", load); await load();
  }
  async function studentSessions(version) {
    const data = await request("/api/me/lessons");
    if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("My classes", null, () => openView("sessions", studentSessions)));
    const cards = node("div", null, "cards");
    for (const lesson of data.lessons) {
      const card = node("div", null, "class-card");
      const join = button("Open session", async () => {
        join.disabled = true;
        try {
          await request(`/api/lessons/${lesson.id}/enter`, "POST", {});
          if (current(version)) await openView("sessions", value => attendanceView(value, "student", lesson));
        } catch (error) { if (current(version)) message("global-message", error.message, "error"); }
        finally { join.disabled = false; }
      });
      const hasTime = Number.isFinite(lesson.created_at);
      const day = hasTime ? sessionDate.format(lesson.created_at * 1000) : "";
      const clock = hasTime ? sessionTime.format(lesson.created_at * 1000) : "";
      const cardTitle = distinctTitle(lesson) ? lesson.title : (lesson.class_name || lesson.title);
      const cardMeta = distinctTitle(lesson) ? [lesson.class_name, day].filter(Boolean).join(" · ") : ([day, clock].filter(Boolean).join(" · ") || lesson.class_name);
      card.append(node("span", "Open", "status capture-open"), node("h3", cardTitle), node("p", cardMeta), join);
      cards.append(card);
    }
    content.append(data.lessons.length ? cards : empty("No open sessions", "Open sessions from your lecturers will appear here."));

    const panel = node("section", null, "panel attendance-history"), filters = node("form", null, "form-grid");
    const from = field(filters, "From date", "start_date", "date"), to = field(filters, "To date", "end_date", "date");
    from.required = to.required = false;
    const filter = node("button", "Filter", "primary"); filter.type = "submit";
    const reset = button("Clear dates", () => { filters.reset(); loadHistory(); }, "ghost");
    const results = node("div"), status = node("p", "", "muted");
    status.setAttribute("role", "status"); status.hidden = true;
    const actions = node("div", null, "actions"); actions.append(filter, reset); filters.append(actions);
    panel.append(node("h3", "Session history"), filters, status, results); content.append(panel);
    const labels = { present: "Present", absent: "Absent", review_required: "Needs review", pending: "Pending", not_submitted: "Unchecked" };
    let revision = 0;
    const reviewState = (cell, lesson, attendance) => {
      cell.replaceChildren();
      if (attendance.review_resolved_at != null) cell.textContent = "Reviewed";
      else if (attendance.review_requested_at != null) cell.textContent = "Review requested";
      else if (attendance.can_request_review) {
        const applyResult = async result => {
          if (current(version)) {
            status.hidden = false; status.className = "message success"; status.textContent = "Review requested.";
            if (cell.isConnected) reviewState(cell, lesson, result.attendance);
            if (filter.disabled || !cell.isConnected) await loadHistory();
          }
        };
        const ask = button("Request review", async () => {
          if (typeof operation === "function") {
            operation("Request attendance review", [
              { name: "reason", label: "Note for lecturer (optional)", type: "textarea" }
            ], body => request(`/api/lessons/${lesson.id}/attendance/review`, "POST", { reason: body.reason || "" }), applyResult);
            return;
          }
          ask.disabled = true;
          try {
            const result = await request(`/api/lessons/${lesson.id}/attendance/review`, "POST", {});
            await applyResult(result);
          } catch (error) { if (current(version)) message("global-message", error.message, "error"); }
          finally { ask.disabled = false; }
        });
        cell.append(ask);
      } else cell.textContent = "—";
    };
    const renderHistory = entries => {
      const rows = entries.map(({ lesson, attendance }) => {
        const review = node("div", null, "attendance-history-review");
        reviewState(review, lesson, attendance);
        const label = labels[attendance.attendance] || "Unchecked";
        const hasTime = Number.isFinite(lesson.created_at);
        const sessionLabel = distinctTitle(lesson) ? lesson.title : (hasTime ? sessionTime.format(lesson.created_at * 1000) : (lesson.title || lesson.class_name));
        const pill = node("span", label, `status attendance-state-${attendance.attendance}`);
        let statusCell = pill;
        if (attendance.attendance === "review_required" && attendance.latest_capture_reason) {
          statusCell = node("div", null, "student-history-status");
          statusCell.append(pill, node("div", attendance.latest_capture_reason, "small-note capture-flag-note"));
        }
        return [lesson.class_name, sessionLabel, hasTime ? sessionDate.format(lesson.created_at * 1000) : "",
          statusCell, review];
      });
      results.replaceChildren(rows.length ? table(["Class", "Session", "Date", "Attendance", "Review"], rows, "student-history-table") : empty("No attendance records", ""));
    };
    async function loadHistory() {
      const token = ++revision;
      if (from.value && to.value && from.value > to.value) {
        filter.disabled = false; status.hidden = false; status.className = "message error"; status.textContent = "Choose an end date on or after the start date."; return;
      }
      const query = new URLSearchParams();
      if (from.value) query.set("start_date", from.value);
      if (to.value) query.set("end_date", to.value);
      filter.disabled = true; status.hidden = false; status.className = "muted"; status.textContent = "Loading attendance…";
      try {
        const fresh = await request(query.size ? `/api/me/attendance-history?${query}` : "/api/me/attendance-history");
        if (current(version) && token === revision) {
          renderHistory(fresh.entries);
          status.className = "muted";
          status.hidden = !fresh.truncated;
          status.textContent = fresh.truncated ? "Showing the most recent sessions. Choose a date range to see older sessions." : "";
        }
      } catch (error) {
        if (current(version) && token === revision) { status.className = "message error"; status.textContent = error.message; }
      } finally { if (current(version) && token === revision) filter.disabled = false; }
    }
    filters.addEventListener("submit", event => { event.preventDefault(); loadHistory(); });
    loadHistory();
  }
  async function profile(version) {
    const data = await request("/api/me"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("Your account", "Account details."));
    const panel = node("div", null, "panel"), grid = node("div", null, "info-grid");
    [[data.user.email ? "Email" : "Account ID", data.user.email || data.user.login_name], ["Role", data.user.role], ["Access setup", data.user.credential_enrolled ? "Completed" : "Not set up"]].forEach(([name, value]) => {
      const item = node("div", null, "info-item"); item.append(node("span", name), node("strong", value)); grid.append(item);
    });
    panel.append(grid); content.append(panel);
    const emailPanel = node("div", null, "panel account-email-panel"); emailPanel.append(node("h3", "Change email"));
    const emailForm = node("form", null, "form-grid");
    const newEmail = field(emailForm, "New email", "email", "email", undefined, data.user.email || "");
    const emailPassword = field(emailForm, "Current password", "current_password", "password");
    emailPassword.autocomplete = "current-password"; emailPassword.removeAttribute("minlength");
    const emailSubmit = node("button", "Change email", "primary"); emailSubmit.type = "submit"; emailForm.append(emailSubmit); emailPanel.append(emailForm);
    const emailEnabled = state.boot?.email_change_enabled === true;
    for (const input of emailForm.querySelectorAll("input,button")) input.disabled = !emailEnabled;
    if (!emailEnabled) emailPanel.append(node("p", "Email changes are unavailable right now.", "muted"));
    content.append(emailPanel);
    let changingEmail = false;
    emailForm.addEventListener("submit", async event => {
      event.preventDefault();
      const actorId = state.user?.id, epoch = state.epoch;
      const sameAccount = () => state.user?.id === actorId && state.epoch === epoch;
      const valid = () => current(version) && sameAccount();
      if (!emailEnabled || changingEmail || !valid()) return;
      changingEmail = true; emailSubmit.disabled = true;
      try {
        if (await window.AttendanceRoundsV2?.hasPendingWork(actorId)) throw new Error("Send or cancel your saved recording before changing your email.");
        if (!valid()) return;
        const result = await request("/api/me/email", "POST", { email: newEmail.value.trim(), current_password: emailPassword.value });
        if (!sameAccount()) return;
        if (result.sign_in_required) {
          const canonicalEmail = result.user.login_name;
          emailForm.reset(); clearSession(); $("login-name").value = canonicalEmail; notifyTabs("authentication");
          if (await bootstrap() !== false) message("auth-message", "Email changed. Sign in with your new email.", "success");
        } else if (valid()) { emailPassword.value = ""; message("global-message", "Your email is unchanged.", "success"); }
      } catch (error) { if (valid()) { message("global-message", error.message, "error"); $("global-message")?.scrollIntoView?.({ block: "nearest", behavior: "smooth" }); } }
      finally { changingEmail = false; if (valid() && emailForm.isConnected) emailSubmit.disabled = !emailEnabled; }
    });
    const passwordPanel = node("div", null, "panel account-password-panel"); passwordPanel.append(node("h3", "Change password"));
    const form = node("form", null, "form-grid");
    const oldPassword = field(form, "Current password", "current_password", "password");
    oldPassword.autocomplete = "current-password"; oldPassword.removeAttribute("minlength");
    const newPassword = field(form, "New password", "new_password", "password");
    const confirmation = field(form, "Confirm new password", "confirm_password", "password");
    const submit = node("button", "Change password", "primary"); submit.type = "submit"; form.append(submit); passwordPanel.append(form);
    const enabled = state.boot?.password_change_enabled === true;
    for (const input of form.querySelectorAll("input,button")) input.disabled = !enabled;
    if (!enabled) passwordPanel.append(node("p", "Password changes are unavailable right now.", "muted"));
    content.append(passwordPanel);
    let syncingMismatch = false, mismatchShown = false;
    const syncMismatch = fromNew => {
      if (syncingMismatch) return;
      if (fromNew && newPassword.value !== confirmation.value) return;
      const hadMismatch = mismatchShown;
      mismatchShown = false;
      confirmation.setCustomValidity?.("");
      if (hadMismatch) {
        syncingMismatch = true;
        try { confirmation.dispatchEvent?.(new Event("input", { bubbles: true })); }
        finally { syncingMismatch = false; }
      }
    };
    newPassword.addEventListener?.("input", () => syncMismatch(true));
    confirmation.addEventListener?.("input", () => syncMismatch(false));
    form.addEventListener("submit", event => {
      event.preventDefault(); busy(form, async () => {
        if (!current(version) || !enabled) return;
        if (newPassword.value !== confirmation.value) {
          mismatchShown = true;
          confirmation.setCustomValidity?.("The new passwords do not match.");
          confirmation.reportValidity?.();
          confirmation.focus();
          return;
        }
        if (await window.AttendanceRoundsV2?.hasPendingWork(state.user.id)) throw new Error("Send or cancel your saved recording before changing your password.");
        if (!current(version)) return;
        await request("/api/me/password", "POST", { current_password: oldPassword.value, new_password: newPassword.value });
        form.reset(); clearSession(); notifyTabs("authentication");
        if (await bootstrap() !== false) message("auth-message", "Password changed. Sign in with your new password.", "success");
      });
    });
  }

  let passwordResetRequest = null, passwordResetRevision = 0;
  function resetPasswordDialog() {
    passwordResetRevision += 1; passwordResetRequest = null;
    $("password-reset-form").reset(); $("reset-email").readOnly = false;
    $("reset-password-fields").disabled = true; $("reset-password-fields").hidden = true;
    $("reset-send").hidden = false; $("reset-complete").hidden = true; $("reset-again").hidden = true;
    $("password-reset-form").querySelectorAll("button").forEach(control => { control.disabled = false; });
    message("password-reset-message", "");
  }
  $("forgot-password-button").addEventListener("click", () => {
    resetPasswordDialog();
    const enabled = state.boot?.password_reset_email_enabled === true;
    $("reset-email").disabled = !enabled; $("reset-send").disabled = !enabled;
    if (!enabled) message("password-reset-message", "Email password reset is unavailable right now.");
    $("password-reset-dialog").showModal();
  });
  $("password-reset-cancel").addEventListener("click", () => $("password-reset-dialog").close());
  $("password-reset-dialog").addEventListener("close", resetPasswordDialog);
  $("reset-again").addEventListener("click", () => { resetPasswordDialog(); $("reset-email").focus(); });
  $("password-reset-form").addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget, revision = passwordResetRevision;
    const active = () => revision === passwordResetRevision && $("password-reset-dialog").open;
    const controls = [...form.querySelectorAll("button")].filter(control => control.id !== "password-reset-cancel"); controls.forEach(control => { control.disabled = true; });
    try {
      if (state.boot?.password_reset_email_enabled !== true) throw new Error("Email password reset is unavailable right now.");
      if (!passwordResetRequest) {
        const data = await request("/api/auth/password-reset/request", "POST", { email: $("reset-email").value.trim().toLowerCase() });
        if (!active()) return;
        passwordResetRequest = data.request_id;
        $("reset-email").readOnly = true; $("reset-send").hidden = true;
        $("reset-password-fields").disabled = false; $("reset-password-fields").hidden = false;
        $("reset-complete").hidden = false; $("reset-again").hidden = false;
        message("password-reset-message", "If the address belongs to an active account, a reset code will be emailed. Codes are valid for ten minutes.");
        $("reset-code").focus();
      } else {
        if ($("reset-new-password").value !== $("reset-confirm-password").value) { $("reset-confirm-password").focus(); throw new Error("The new passwords do not match."); }
        await request("/api/auth/password-reset/complete", "POST", { request_id: passwordResetRequest, code: $("reset-code").value.trim(), new_password: $("reset-new-password").value });
        if (!active()) return;
        $("password-reset-dialog").close(); clearSession(); notifyTabs("authentication");
        if (await bootstrap() !== false) message("auth-message", "Password reset. Sign in with your new password.", "success");
      }
    } catch (error) { if (active()) message("password-reset-message", error.message, "error"); }
    finally { if (active()) { controls.forEach(control => { control.disabled = false; }); $("reset-send").disabled = state.boot?.password_reset_email_enabled !== true; } }
  });

  $("login-tab").addEventListener("click", () => tabs("login"));
  $("enroll-tab").addEventListener("click", () => tabs("enroll"));
  for (const [id, target] of [["login-tab", "enroll"], ["enroll-tab", "login"]]) {
    $(id).addEventListener("keydown", event => {
      if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
        event.preventDefault();
        tabs(target);
        $(target === "login" ? "login-tab" : "enroll-tab").focus();
      }
    });
  }
  $("login-form").addEventListener("submit", event => { event.preventDefault(); message("auth-message", ""); busy(event.currentTarget, async () => { const result = await authenticate($("login-name").value.trim(), $("login-password").value); setSession(result, true); notifyTabs("authentication"); }, "auth-message"); });
  $("enroll-form").addEventListener("submit", event => {
    event.preventDefault(); message("auth-message", ""); busy(event.currentTarget, async () => {
      const loginName = $("enroll-name").value.trim().toLowerCase(); const invitationToken = $("enroll-token").value.trim();
      let key = state.candidates.get(loginName);
      if (!key) {
        const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
        key = { privateKey: pair.privateKey, publicKey: pair.publicKey, loginName };
        // Commit and read back the candidate before the server can activate it.
        // Retain the old active credential separately if this attempt fails.
        await candidateCredentials(key);
        state.candidates = await candidateCredentials();
        key = state.candidates.get(loginName);
        if (!key?.privateKey || key.privateKey.extractable) throw new Error("Access setup could not be saved. Please try again.");
        notifyTabs("credential");
      }
      const exported = await crypto.subtle.exportKey("jwk", key.publicKey); const jwk = { kty: exported.kty, crv: exported.crv, x: exported.x, y: exported.y };
      const challenge = await request("/api/auth/challenge", "POST", { action: "enrollment", login_name: loginName, invitation_token: invitationToken, public_jwk: jwk });
      const enrollment = await request("/api/enrollment/complete", "POST", { login_name: loginName, password: $("enroll-password").value, invitation_token: invitationToken, public_jwk: jwk, challenge_id: challenge.challenge_id, signature: await sign(challenge, key) });
      await retainCanonicalAlias(key, enrollment.user.login_name);
      state.candidates.delete(loginName);
      state.candidates.delete(enrollment.user.login_name);
      if (loginName !== enrollment.user.login_name) {
        try {
          const db = await browserDB();
          const tx = db.transaction(STORE, "readwrite");
          tx.objectStore(STORE).delete(`pending:${loginName}`);
          await new Promise(resolve => { tx.oncomplete = tx.onerror = tx.onabort = resolve; });
          db.close();
        } catch {}
      }
      $("enroll-form").reset(); $("login-name").value = enrollment.user.login_name; keyState(); tabs("login"); message("auth-message", "Access setup completed. Sign in to continue.", "success");
    }, "auth-message");
  });
  let loggingOut = false;
  $("logout-button").addEventListener("click", async () => {
    if (loggingOut) return;
    loggingOut = true;
    const btn = $("logout-button");
    btn.disabled = true;
    try {
      try {
        await request("/api/auth/logout", "POST", {});
      } catch (error) {
        if (error.status !== 401) {
          message("global-message", error.message, "error");
          return;
        }
      }
      clearSession(); notifyTabs("authentication"); await bootstrap();
    } finally {
      loggingOut = false;
      btn.disabled = false;
    }
  });
  async function allowRenewal() {
    if (await window.AttendanceRoundsV2?.hasPendingWork(state.user?.id)) throw new Error("Send or cancel your saved recording before extending your sign-in.");
  }
  let renewBusy = false;
  $("renew-button").addEventListener("click", async () => {
    if (renewBusy || $("renew-dialog").open) return;
    renewBusy = true;
    try { await allowRenewal(); message("renew-message", ""); $("renew-password").value = ""; if (!$("renew-dialog").open) $("renew-dialog").showModal(); }
    catch (error) { message("global-message",error.message,"error"); }
    finally { renewBusy = false; }
  });
  $("renew-cancel").addEventListener("click", () => $("renew-dialog").close());
  $("renew-form").addEventListener("submit", event => { event.preventDefault(); busy(event.currentTarget, async () => { if (!state.user) throw new Error("Sign in again to renew your session."); await allowRenewal(); const result = await authenticate(state.user.login_name, $("renew-password").value, "reauthenticate"); $("renew-dialog").close(); $("renew-password").value = ""; setSession(result, true); notifyTabs("authentication"); message("global-message", "You are signed in for another 30 minutes.", "success"); }, "renew-message"); });
  $("login-name").addEventListener("input", keyState);
  accountChannel?.addEventListener("message", event => {
    if (event.data?.type === "authentication") refreshContext(true);
    else if (event.data?.type === "credential") reloadCredentials().catch(error => message("auth-message", error.message, "error"));
  });
  window.addEventListener("focus", () => refreshContext());
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refreshContext(); });
  window.addEventListener("pagehide", () => {
    state.dispose?.("pagehide"); state.dispose = null; viewVersion += 1; state.nav = null;
    for (const [controller, keepalive] of pending) if (!keepalive) controller.abort();
  });
  window.addEventListener("pageshow", event => { if (event.persisted) refreshContext(); });
  setInterval(updateClock, 1000);
  (async () => { try { await reloadCredentials(); const distinct = new Set([...state.keys.values()].map(k => k.publicKey)); if (distinct.size === 1 && state.keys.size) $("login-name").value = [...state.keys.keys()].pop(); } catch (error) { message("auth-message", error.message, "error"); } keyState(); await bootstrap(); })();
})();

/* BEGIN GLASS DRAFT PRESENTATION HELPERS */
(() => {
  "use strict";

  function installReasonAutosize(doc, win) {
    const selector = 'textarea.reason-autosize[name="reason"]', fields = new Map();
    let frame = null;
    function fit(field) {
      if (!field.isConnected || !field.clientWidth) return;
      const style = win.getComputedStyle(field), min = Number.parseFloat(style.minHeight) || 48;
      const max = Math.max(min, Math.min(240, win.innerHeight * .4));
      const borders = (Number.parseFloat(style.borderTopWidth) || 0) + (Number.parseFloat(style.borderBottomWidth) || 0);
      field.style.height = "auto";
      const needed = field.scrollHeight <= Math.ceil(min - borders) ? min : Math.ceil(field.scrollHeight + borders);
      field.style.height = `${Math.max(min, Math.min(max, needed))}px`;
      field.style.overflowY = needed > max ? "auto" : "hidden";
    }
    function schedule() {
      if (frame !== null) return;
      frame = win.requestAnimationFrame(() => { frame = null; for (const field of fields.keys()) fit(field); });
    }
    const sizes = win.ResizeObserver ? new win.ResizeObserver(entries => {
      for (const entry of entries) {
        if (fields.get(entry.target) !== entry.contentRect.width) { fields.set(entry.target, entry.contentRect.width); fit(entry.target); }
      }
    }) : null;
    function add(root) {
      const found = root.matches?.(selector) ? [root] : [...(root.querySelectorAll?.(selector) || [])];
      for (const field of found) if (!fields.has(field)) { fields.set(field, null); sizes?.observe(field); }
      if (found.length) schedule();
    }
    add(doc);
    if (win.MutationObserver) new win.MutationObserver(records => {
      let removed = false;
      for (const record of records) {
        for (const item of record.addedNodes) if (item.nodeType === 1) add(item);
        if ([...record.removedNodes].some(item => item.nodeType === 1)) removed = true;
      }
      if (removed) for (const field of fields.keys()) if (!field.isConnected) { sizes?.unobserve(field); fields.delete(field); }
    }).observe(doc.body, { childList: true, subtree: true });
    doc.addEventListener("input", event => { if (fields.has(event.target)) fit(event.target); }, true);
    doc.addEventListener("reset", event => queueMicrotask(() => {
      if (!event.defaultPrevented) for (const field of fields.keys()) if (event.target.contains(field)) fit(field);
    }), true);
    win.addEventListener("resize", schedule);
    win.addEventListener("pageshow", schedule);
  }

  function installInlineValidation(doc) {
    const feedback = new WeakMap(), batches = new Map();
    let nextId = 0;
    const isField = field => Boolean(field?.matches?.("input, select, textarea") && field.validity);
    const visible = field => field.isConnected && field.willValidate && !field.closest("[hidden]") && (!field.closest("dialog") || field.closest("dialog").open);
    function wording(field) {
      const validity = field.validity;
      if (validity.customError && field.validationMessage) return field.validationMessage;
      if (validity.valueMissing) {
        if (["login-name", "enroll-name", "reset-email"].includes(field.id)) return "Enter your email address.";
        if (["login-password", "enroll-password", "renew-password"].includes(field.id)) return "Enter your password.";
        if (field.id === "enroll-token") return "Enter the invitation code.";
        if (field.id === "reset-code") return "Enter the 6-digit code from your email.";
        if (field.tagName === "SELECT") return "Choose an option.";
        if (field.name === "reason") return "Enter a reason.";
        if (field.name === "password") return "Enter a password.";
        const label = field.labels?.[0]?.textContent?.trim().replace(/[:*]+$/, "").toLowerCase();
        return label ? `Enter ${label}.` : "Complete this field.";
      }
      if (validity.tooShort) return `Use at least ${field.minLength} characters.`;
      if (validity.tooLong) return `Use ${field.maxLength} characters or fewer.`;
      if (validity.typeMismatch && field.type === "email") return "Enter a valid email address.";
      if (validity.typeMismatch && field.type === "url") return "Enter a valid web address.";
      if (validity.rangeUnderflow) return `Enter a value of at least ${field.min}.`;
      if (validity.rangeOverflow) return `Enter a value of at most ${field.max}.`;
      if (validity.badInput || validity.stepMismatch) return "Enter a valid value.";
      if (validity.patternMismatch) return field.id === "reset-code" ? "Enter the 6-digit code from your email." : "Use the requested format.";
      return "Check this value.";
    }
    function clear(field) {
      const record = feedback.get(field);
      if (!record?.active) return;
      record.message.hidden = true;
      record.message.textContent = "";
      const descriptions = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter(id => id && id !== record.message.id);
      if (descriptions.length) field.setAttribute("aria-describedby", descriptions.join(" "));
      else field.removeAttribute("aria-describedby");
      if (field.getAttribute("aria-invalid") === "true") {
        if (record.previousInvalid === null) field.removeAttribute("aria-invalid");
        else field.setAttribute("aria-invalid", record.previousInvalid);
      }
      record.active = false;
    }
    function show(field) {
      let record = feedback.get(field);
      if (!record) {
        const message = doc.createElement("p");
        do { message.id = `field-error-${++nextId}`; } while (doc.getElementById(message.id));
        message.className = "field-error";
        message.setAttribute("role", "alert");
        field.insertAdjacentElement("afterend", message);
        record = { message, active: false, previousInvalid: null };
        feedback.set(field, record);
      }
      if (!record.active) record.previousInvalid = field.getAttribute("aria-invalid");
      record.active = true;
      record.message.textContent = wording(field);
      record.message.hidden = false;
      field.setAttribute("aria-invalid", "true");
      const descriptions = new Set((field.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean));
      descriptions.add(record.message.id);
      field.setAttribute("aria-describedby", [...descriptions].join(" "));
    }
    function clearWithin(root) {
      for (const field of root.querySelectorAll?.("input, select, textarea") || []) clear(field);
      for (const [form, batch] of batches) {
        if (form === root || root.contains?.(form)) { clearTimeout(batch.timer); batches.delete(form); }
      }
    }
    doc.addEventListener("invalid", event => {
      const field = event.target;
      if (!isField(field)) return;
      event.preventDefault(); // Suppress only the native popup; native validity still blocks submission.
      show(field);
      const form = field.form || field;
      let batch = batches.get(form);
      if (!batch) {
        batch = { fields: [], timer: null };
        batches.set(form, batch);
        batch.timer = setTimeout(() => {
          batches.delete(form);
          const first = batch.fields.find(candidate => visible(candidate) && !candidate.validity.valid);
          if (first) first.focus();
        }, 0);
      }
      if (!batch.fields.includes(field)) batch.fields.push(field);
    }, true);
    const edit = event => {
      const field = event.target;
      if (!isField(field) || !feedback.get(field)?.active) return;
      if (field.validity.valid) clear(field); else show(field);
    };
    doc.addEventListener("input", edit, true);
    doc.addEventListener("change", edit, true);
    doc.addEventListener("reset", event => queueMicrotask(() => { if (!event.defaultPrevented) clearWithin(event.target); }), true);
    doc.addEventListener("close", event => clearWithin(event.target), true);
    doc.addEventListener("submit", event => clearWithin(event.target), true);
  }

  function installTouchFeedback(doc, win) {
    if (!win.matchMedia || !win.requestAnimationFrame) return;
    const coarse = win.matchMedia("(hover: none) and (pointer: coarse)"), reduced = win.matchMedia("(prefers-reduced-motion: reduce)");
    let active = null, frame = null;
    const clamp = (value, limit) => Math.max(-limit, Math.min(limit, value));
    function settle() {
      if (frame !== null) { win.cancelAnimationFrame(frame); frame = null; }
      if (!active) return;
      const element = active.element;
      for (const [name, value] of [["--touch-x", "0px"], ["--touch-y", "0px"], ["--touch-scale-x", "1"], ["--touch-scale-y", "1"], ["--touch-rotate", "0deg"], ["--touch-glow", "0"]]) element.style.setProperty(name, value);
      element.classList.remove("touch-feedback", "touch-engaged");
      active = null;
    }
    function paint() {
      frame = null;
      if (!active || !coarse.matches || reduced.matches || doc.visibilityState === "hidden" || !active.element.isConnected) { settle(); return; }
      const { element, rect, x, y, startX, startY, button } = active;
      if (!button) { settle(); return; }
      const dx = x - startX, dy = y - startY, strength = .65;
      element.style.setProperty("--touch-x", `${clamp(dx * .075, 2.5) * strength}px`);
      element.style.setProperty("--touch-y", `${clamp(dy * .075, 2.5) * strength}px`);
      element.style.setProperty("--touch-scale-x", String(1 + Math.min(Math.abs(dx) / 5000, .008) * strength));
      element.style.setProperty("--touch-scale-y", String(1 - Math.min(Math.abs(dy) / 5000, .006) * strength));
      element.style.setProperty("--touch-rotate", "0deg");
      element.style.setProperty("--touch-glow-x", `${Math.max(0, Math.min(100, (x - rect.left) / Math.max(1, rect.width) * 100))}%`);
      element.style.setProperty("--touch-glow-y", `${Math.max(0, Math.min(100, (y - rect.top) / Math.max(1, rect.height) * 100))}%`);
      element.style.setProperty("--touch-glow", ".6");
    }
    function schedule() { if (frame === null) frame = win.requestAnimationFrame(paint); }
    doc.addEventListener("pointerdown", event => {
      if (event.pointerType !== "touch" || !coarse.matches || reduced.matches) return;
      settle();
      if (event.isPrimary === false || doc.visibilityState === "hidden") return;
      const target = event.target;
      if (!target?.closest || target.closest("input, textarea, select, option, label, a, summary, details, [contenteditable]")) return;
      const button = target.closest("button");
      if (!button || button.matches(":disabled")) return;
      const element = button;
      if (!element || !element.isConnected) return;
      const rect = element.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      element.classList.add("touch-feedback", "touch-engaged");
      active = { element, button: true, rect, id: event.pointerId, startX: event.clientX, startY: event.clientY, x: event.clientX, y: event.clientY };
      schedule();
    }, { passive: true });
    doc.addEventListener("pointermove", event => {
      if (!active || event.pointerType !== "touch" || event.pointerId !== active.id) return;
      if (Math.abs(event.clientY - active.startY) > 10 || Math.abs(event.clientX - active.startX) > 10) { settle(); return; }
      active.x = event.clientX; active.y = event.clientY; schedule();
    }, { passive: true });
    for (const name of ["pointerup", "pointercancel", "lostpointercapture"]) doc.addEventListener(name, event => { if (active && event.pointerId === active.id) settle(); }, { passive: true });
    win.addEventListener("blur", settle);
    win.addEventListener("pagehide", settle);
    doc.addEventListener("visibilitychange", () => { if (doc.visibilityState === "hidden") settle(); });
    const preference = () => { if (!coarse.matches || reduced.matches) settle(); };
    for (const media of [coarse, reduced]) {
      if (media.addEventListener) media.addEventListener("change", preference);
      else media.addListener?.(preference);
    }
  }

  function installViewTransitions(doc, win) {
    const reduced = win.matchMedia?.("(prefers-reduced-motion: reduce)");
    let active = null;
    function begin(host, version, isCurrent) {
      active?.cancel();
      const prior = { inert: Boolean(host.inert), height: host.style.minHeight, busy: host.getAttribute("aria-busy") };
      let resolveReady, resolveEnter;
      const run = { host, version, closed: false, timer: null, phase: "leaving", isCurrent,
        ready: new Promise(resolve => { resolveReady = resolve; }) };
      function restore(success) {
        if (run.closed) return;
        run.closed = true;
        if (run.timer !== null) { win.clearTimeout(run.timer); run.timer = null; }
        host.classList.remove("view-leaving", "view-entering");
        host.inert = false;
        host.style.minHeight = prior.height;
        if (prior.busy === null) host.removeAttribute("aria-busy"); else host.setAttribute("aria-busy", prior.busy);
        if (active === run) active = null;
        resolveReady(Boolean(success)); resolveEnter?.(Boolean(success));
      }
      run.cancel = () => restore(false);
      run.skipMotion = () => {
        if (run.closed) return;
        if (run.timer !== null) { win.clearTimeout(run.timer); run.timer = null; }
        host.classList.remove("view-leaving", "view-entering");
        if (run.phase === "entering") restore(true);
        else { run.phase = "fetching"; resolveReady(true); }
      };
      run.finish = () => {
        if (run.closed || !isCurrent()) { restore(false); return Promise.resolve(false); }
        run.phase = "entering";
        host.style.minHeight = prior.height;
        host.classList.remove("view-leaving");
        if (reduced?.matches || doc.visibilityState === "hidden") { restore(true); return Promise.resolve(true); }
        host.classList.add("view-entering");
        return new Promise(resolve => {
          resolveEnter = resolve;
          run.timer = win.setTimeout(() => { run.timer = null; restore(isCurrent()); }, 200);
        });
      };
      active = run;
      host.inert = true;
      host.setAttribute("aria-busy", "true");
      const height = Math.ceil(host.getBoundingClientRect().height);
      if (height > 0) host.style.minHeight = `${height}px`;
      if (reduced?.matches || doc.visibilityState === "hidden" || !host.hasChildNodes()) run.skipMotion();
      else {
        host.classList.add("view-leaving");
        run.timer = win.setTimeout(() => {
          run.timer = null;
          if (!isCurrent()) restore(false); else { run.phase = "fetching"; resolveReady(true); }
        }, 80);
      }
      return run;
    }
    win.AttendanceDraftViews = { begin, cancel: () => active?.cancel() };
    const workspace = doc.getElementById("workspace");
    if (workspace && win.MutationObserver) {
      const observer = new win.MutationObserver(() => { if (active && (!active.isCurrent() || workspace.hidden || !active.host.isConnected)) active.cancel(); });
      observer.observe(workspace, { attributes: true, attributeFilter: ["hidden"] });
    }
    win.addEventListener("pagehide", () => active?.cancel());
    doc.addEventListener("visibilitychange", () => { if (doc.visibilityState === "hidden") active?.skipMotion(); });
    const preference = () => { if (reduced?.matches) active?.skipMotion(); };
    if (reduced?.addEventListener) reduced.addEventListener("change", preference); else reduced?.addListener?.(preference);
  }

  function installAuthTabs(doc, win) {
    const card = doc.querySelector(".auth-card"), reduced = win.matchMedia?.("(prefers-reduced-motion: reduce)");
    if (!card) return;
    let active = null;
    function cancel() {
      if (!active) return;
      const run = active; active = null;
      if (run.frame !== null) win.cancelAnimationFrame(run.frame);
      if (run.timer !== null) win.clearTimeout(run.timer);
      run.panel?.classList.remove("auth-panel-entering");
      card.classList.remove("auth-height-changing");
      card.style.height = run.priorHeight;
    }
    function before() {
      const height = card.getBoundingClientRect().height;
      cancel();
      return { height, priorHeight: card.style.height };
    }
    function after(snapshot, panel) {
      if (!snapshot || !panel || reduced?.matches || doc.visibilityState === "hidden") return;
      const targetHeight = card.getBoundingClientRect().height;
      const run = { panel, priorHeight: snapshot.priorHeight, frame: null, timer: null };
      active = run;
      card.style.height = `${Math.round(snapshot.height)}px`;
      card.classList.add("auth-height-changing");
      panel.classList.add("auth-panel-entering");
      card.getBoundingClientRect();
      run.frame = win.requestAnimationFrame(() => {
        run.frame = null;
        if (active !== run) return;
        card.style.height = `${Math.round(targetHeight)}px`;
        run.timer = win.setTimeout(() => { if (active === run) cancel(); }, 210);
      });
    }
    win.AttendanceDraftTabs = { before, after, cancel };
    win.addEventListener("resize", cancel);
    win.addEventListener("pagehide", cancel);
    doc.addEventListener("visibilitychange", () => { if (doc.visibilityState === "hidden") cancel(); });
    const preference = () => { if (reduced?.matches) cancel(); };
    if (reduced?.addEventListener) reduced.addEventListener("change", preference); else reduced?.addListener?.(preference);
  }

  installReasonAutosize(document, window);
  installInlineValidation(document);
  installTouchFeedback(document, window);
  installViewTransitions(document, window);
  installAuthTabs(document, window);
})();
/* END GLASS DRAFT PRESENTATION HELPERS */
