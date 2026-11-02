"use strict";

(() => {
  const $ = id => document.getElementById(id);
  const state = { csrf: null, user: null, expires: 0, clockOffset: 0, keys: new Map(), candidates: new Map(), switchLock: null, epoch: 0, revision: 0, nav: null, boot: null };
  const pending = new Set();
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
    el.textContent = text || "";
    el.className = `message ${type}`;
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
      req.onerror = () => reject(new Error("Cannot access this browser's registration storage."));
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
        } else store.put(value, `account:${value.loginName}`);
        tx.oncomplete = () => {
          if (value !== undefined) { resolve(value); return; }
          const keys = new Map();
          for (const credential of [legacy, ...accounts]) {
            if (credential && typeof credential.loginName === "string" && credential.privateKey) keys.set(credential.loginName, credential);
          }
          resolve(keys);
        };
        tx.onerror = tx.onabort = () => reject(new Error("Your browser could not save its registration. Contact your administrator."));
      });
    } finally { db.close(); }
  }
  async function sign(challenge, key) {
    const result = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, unbase64(challenge.payload_b64));
    if (result.byteLength !== 64) throw new Error("This browser returned an unsupported registration signature.");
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
        tx.onerror = tx.onabort = () => reject(new Error("Your browser could not retain its registration key. Registration was not started; check browser storage before trying again."));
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
    if (invalidate) clearSession("Your sign-in changed in another tab. Checking the current account…");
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
    for (const controller of pending) controller.abort();
    pending.clear();
    state.user = null;
    state.expires = 0;
    state.nav = null;
    $("workspace").hidden = true;
    $("workspace-content").replaceChildren();
    $("role-navigation").replaceChildren();
    $("auth-view").hidden = false;
    $("renew-dialog").close();
    document.querySelectorAll("dialog.operation-dialog").forEach(el => { el.close(); el.remove(); });
    $("login-password").value = "";
    $("renew-password").value = "";
    message("auth-message", text, text ? "error" : "");
  }
  async function request(path, method = "GET", body, options = {}) {
    const epoch = state.epoch;
    const controller = new AbortController();
    pending.add(controller);
    const abort = () => controller.abort();
    options.signal?.addEventListener("abort", abort, { once: true });
    if (options.signal?.aborted) controller.abort();
    const timeout = Number.isFinite(options.timeoutMs) ? Math.max(1000, Math.min(50000, options.timeoutMs)) : 50000;
    const timer = setTimeout(abort, timeout);
    try {
      const response = await fetch(path, {
        method, credentials: "same-origin", cache: "no-store", signal: controller.signal,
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
        if (response.status === 401 && state.user && data.error?.code === "authentication_required") clearSession("Your session ended. Sign in again using this registered browser.");
        const error = new Error(data.error?.message || "This action could not be completed.");
        error.code = data.error?.code;
        error.status = response.status;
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
    const login = tab === "login";
    $("login-panel").hidden = !login;
    $("enroll-panel").hidden = login;
    $("login-tab").classList.toggle("selected", login);
    $("enroll-tab").classList.toggle("selected", !login);
    $("login-tab").setAttribute("aria-selected", String(login));
    $("enroll-tab").setAttribute("aria-selected", String(!login));
    message("auth-message", "");
  }
  function keyState() {
    const supported = window.isSecureContext && Boolean(crypto?.subtle) && Boolean(window.indexedDB);
    const loginName = $("login-name").value.trim().toLowerCase();
    const credential = state.keys.get(loginName) || state.candidates.get(loginName);
    const el = $("key-state");
    el.classList.toggle("ok", Boolean(credential));
    el.textContent = !supported ? "Open the trusted HTTPS portal to use browser registration." : credential ? `A registration is saved for ${credential.loginName}.` : state.keys.size ? "Enter an account ID registered in this browser. Another account needs its own administrator-approved registration." : "This browser has no saved registration. Use your administrator's invitation first.";
    $("login-button").disabled = !supported || !state.csrf;
    $("enroll-button").disabled = !supported || !state.csrf;
    updateSwitchClock();
  }
  function switchRemaining() {
    return state.switchLock ? Math.max(0, Math.ceil(state.switchLock.locked_until - (Date.now() / 1000 + state.clockOffset))) : 0;
  }
  function updateSwitchClock() {
    const remaining = switchRemaining();
    const countdown = `${String(Math.floor(remaining / 60)).padStart(2, "0")}:${String(remaining % 60).padStart(2, "0")}`;
    $("switch-countdown").textContent = remaining ? countdown : "Available";
    $("switch-state").hidden = !remaining;
    $("switch-state").textContent = remaining ? `This browser can sign in only to ${state.switchLock.login_name} for another ${countdown}. Signing out or reloading keeps this account-switch timer.` : "";
  }
  function setSession(data, authenticated = false) {
    if (authenticated) state.revision += 1;
    const changed = state.user?.id !== data.user.id;
    const expires = data.expires_at || data.session_expires_at;
    const renewed = state.user && !changed && state.expires !== expires;
    if (changed && state.user) clearSession();
    if (renewed) {
      state.dispose?.("session-renewal"); state.dispose = null;
      window.AttendanceRoundsV2?.clearAccount(state.user.id, state.expires).catch(() => {});
      state.epoch += 1; viewVersion += 1; state.nav = null;
      for (const controller of pending) controller.abort();
    }
    state.user = data.user;
    state.expires = expires;
    state.clockOffset = data.server_time - Date.now() / 1000;
    state.switchLock = data.account_switch_lock || null;
    $("auth-view").hidden = true;
    $("workspace").hidden = false;
    $("role-label").textContent = data.user.role.toUpperCase();
    $("welcome-title").textContent = `Hello, ${data.user.display_name}`;
    $("workspace-subtitle").textContent = data.user.role === "admin" ? "Manage accounts, registered browsers and class access." : data.user.role === "lecturer" ? "Manage your class sessions and view enrolled students." : "View the current sessions for your classes.";
    $("login-password").value = "";
    if (changed) message("global-message", "");
    updateClock();
    if (changed || !state.nav) navigation();
  }
  async function bootstrap() {
    const revision = state.revision;
    try {
      const data = await request("/api/auth/bootstrap");
      if (revision !== state.revision) return;
      if (data.origin !== location.origin || data.key_namespace !== DB_NAME) throw new Error("The portal address does not match the configured server. Contact your administrator.");
      state.boot = data;
      state.csrf = data.csrf_token;
      state.clockOffset = data.server_time - Date.now() / 1000;
      state.switchLock = data.account_switch_lock || null;
      $("connection-dot").className = "dot ready";
      $("connection-text").textContent = "Connected";
      keyState();
      if (data.user) setSession(data);
      else if (state.user) clearSession("Your sign-in ended in another tab. Sign in again using this registered browser.");
      const cleanupRevision = state.revision, cleanupAccount = state.user?.id, cleanupExpiry = state.expires;
      window.AttendanceRoundsV2?.cleanupSession(cleanupAccount, cleanupExpiry, data.server_time,
        () => state.revision === cleanupRevision && state.user?.id === cleanupAccount && state.expires === cleanupExpiry).catch(() => {});
    } catch (error) {
      if (revision !== state.revision) return;
      $("connection-dot").className = "dot error";
      $("connection-text").textContent = "Unavailable";
      message("auth-message", error.message, "error");
      keyState();
    }
  }
  async function authenticate(loginName, password, action = "login") {
    loginName = loginName.trim().toLowerCase();
    if (switchRemaining() && state.switchLock.login_name !== loginName) throw new Error("Wait for the account-switch timer to finish before signing in to another account.");
    const choices = [state.keys.get(loginName), state.candidates.get(loginName)].filter(Boolean);
    if (!choices.length) throw new Error("This account is not registered in this browser. Use its administrator-approved invitation first.");
    const challenge = await request("/api/auth/challenge", "POST", { action, login_name: loginName });
    const binding = JSON.parse(new TextDecoder().decode(unbase64(challenge.payload_b64)));
    let key = null;
    for (const candidate of choices) if (await keyFingerprint(candidate) === binding.public_key_fingerprint) { key = candidate; break; }
    if (!key) throw new Error("This browser's saved registration does not match this account. Contact your administrator for a supervised reset.");
    return request(action === "reauthenticate" ? "/api/auth/reauthenticate" : "/api/auth/login", "POST", {
      login_name: loginName, password, challenge_id: challenge.challenge_id, signature: await sign(challenge, key),
    });
  }
  async function busy(form, action, errorID = "global-message") {
    const buttons = [...form.querySelectorAll("button")];
    buttons.forEach(button => { button.disabled = true; });
    try { await action(); }
    catch (error) { message(errorID, error.message, "error"); }
    finally { buttons.forEach(button => { button.disabled = false; }); }
  }
  async function signCapture(challenge) {
    if (!state.user) throw new Error("Sign in using your registered browser before sending a recording.");
    const name = state.user.login_name;
    const binding = JSON.parse(new TextDecoder().decode(unbase64(challenge.payload_b64)));
    for (const key of [state.keys.get(name),state.candidates.get(name)].filter(Boolean)) {
      if (await keyFingerprint(key) === binding.public_key_fingerprint) return sign(challenge,key);
    }
    throw new Error("This browser's registration no longer matches. Contact your administrator.");
  }
  function updateClock() {
    updateSwitchClock();
    if (!state.user) return;
    const remaining = Math.max(0, Math.ceil(state.expires - (Date.now() / 1000 + state.clockOffset)));
    $("session-countdown").textContent = `${String(Math.floor(remaining / 60)).padStart(2, "0")}:${String(remaining % 60).padStart(2, "0")}`;
    if (!remaining) { clearSession("Your 30-minute sign-in session ended. Sign in again using this registered browser."); bootstrap(); }
  }
  function heading(title, copy, refresh) {
    const wrapper = node("div", null, "section-heading");
    const text = node("div");
    text.append(node("h2", title), node("p", copy));
    wrapper.append(text);
    if (refresh) { const button = node("button", "Refresh", "secondary"); button.type = "button"; button.addEventListener("click", refresh); wrapper.append(button); }
    return wrapper;
  }
  function empty(title, copy) { const el = node("div", null, "empty"); el.append(node("strong", title), node("span", copy)); return el; }
  function table(headers, rows) {
    const wrapper = node("div", null, "table-wrap"); const tableEl = node("table"); const head = node("thead"); const tr = node("tr");
    headers.forEach(value => tr.append(node("th", value))); head.append(tr); tableEl.append(head);
    const body = node("tbody"); rows.forEach(values => { const row = node("tr"); values.forEach(value => { const td = node("td"); td.append(value instanceof Node ? value : node("span", value)); row.append(td); }); body.append(row); });
    tableEl.append(body); wrapper.append(tableEl); return wrapper;
  }
  function button(label, action, className = "secondary") { const el = node("button", label, className); el.type = "button"; el.addEventListener("click", action); return el; }
  function field(form, label, name, type = "text", choices, initial = "") {
    const group = node("div"); const id = `field-${name}-${Math.random().toString(36).slice(2, 9)}`; const labelEl = node("label", label); labelEl.htmlFor = id;
    const input = node(type === "select" ? "select" : type === "textarea" ? "textarea" : "input");
    if (type !== "select" && type !== "textarea") input.type = type;
    input.name = name; input.id = id; input.required = true; input.maxLength = type === "password" ? 128 : name === "reason" ? 240 : name === "login_name" ? 64 : 100;
    if (type === "password") { input.autocomplete = "new-password"; input.minLength = 12; }
    if (choices) choices.forEach(value => { const option = node("option", value.label); option.value = value.value; input.append(option); });
    if (initial) input.value = initial;
    group.append(labelEl, input); form.append(group); return input;
  }
  function formData(form) { return Object.fromEntries(new FormData(form).entries()); }
  function operation(title, specs, submit, onResult) {
    const dialog = node("dialog", null, "operation-dialog"); const form = node("form"); const error = node("div", null, "message error"); error.hidden = true;
    form.append(node("h2", title)); specs.forEach(spec => field(form, spec.label, spec.name, spec.type, spec.choices, spec.initial));
    const controls = node("div", null, "actions"); controls.append(button("Cancel", () => dialog.close()), node("button", "Confirm", "primary")); controls.lastChild.type = "submit";
    form.append(error, controls); dialog.append(form); document.body.append(dialog);
    dialog.addEventListener("close", () => { form.reset(); dialog.remove(); });
    form.addEventListener("submit", async event => {
      event.preventDefault(); const epoch = state.epoch; controls.querySelectorAll("button").forEach(el => { el.disabled = true; });
      try { const result = await submit(formData(form)); if (epoch !== state.epoch) return; dialog.close(); if (onResult) await onResult(result); }
      catch (err) { error.textContent = err.message; error.hidden = false; }
      finally { controls.querySelectorAll("button").forEach(el => { el.disabled = false; }); }
    }); dialog.showModal();
  }
  function invitation(data) {
    if (!data?.invitation) return;
    const box = node("div", null, "token-box"); const token = data.invitation;
    box.append(node("strong", `Enrollment invitation for ${token.login_name}`), node("p", "Give this invitation to the account holder while supervising registration on their chosen browser. It expires after ten minutes and can be used once."), node("code", token.token));
    box.append(button("Copy invitation", async () => { try { await navigator.clipboard.writeText(token.token); message("global-message", "Invitation copied. Share it privately with the account holder.", "success"); } catch { message("global-message", "Select the invitation above and copy it."); } }));
    $("workspace-content").prepend(box);
  }
  const reason = { name: "reason", label: "Reason for this change", type: "textarea" };
  function navigation() {
    const choices = state.user.role === "admin" ? [["people", "People", people], ["classes", "Classes", classes], ["audit", "Activity", audit], ["profile", "Your account", profile]] : state.user.role === "lecturer" ? [["sessions", "Class sessions", teacherSessions], ["roster", "Class roster", teacherRoster], ["profile", "Your account", profile]] : [["sessions", "My classes", studentSessions], ["profile", "Your account", profile]];
    $("role-navigation").replaceChildren();
    for (const [id, label, render] of choices) { const el = button(label, () => openView(id, render), ""); el.dataset.view = id; $("role-navigation").append(el); }
    openView(choices[0][0], choices[0][2]);
  }
  async function openView(id, render) {
    state.dispose?.("view-change"); state.dispose = null;
    state.nav = id; message("global-message", ""); const version = ++viewVersion;
    $("role-navigation").querySelectorAll("button").forEach(el => el.classList.toggle("active", el.dataset.view === id));
    $("workspace-content").replaceChildren(node("p", "Loading…", "muted"));
    try { await render(version); } catch (error) { if (version === viewVersion && state.user) { $("workspace-content").replaceChildren(); message("global-message", error.message, "error"); } }
  }
  const current = version => version === viewVersion && Boolean(state.user);
  function roundContext(version) {
    const accountId = state.user.id, epoch = state.epoch, sessionExpiry = state.expires;
    const valid = () => current(version) && state.user?.id === accountId && state.epoch === epoch && state.expires === sessionExpiry && state.expires > Date.now()/1000 + state.clockOffset;
    const assertCurrent = () => { if (!valid()) throw new Error("This attendance view ended. Open the current class before continuing."); };
    return { host: $("workspace-content"), current: valid,
      request: (...args) => { assertCurrent(); return request(...args); },
      sign: async challenge => { assertCurrent(); const signature = await signCapture(challenge); assertCurrent(); return signature; },
      account: () => state.user, remaining: () => state.expires - (Date.now()/1000 + state.clockOffset),
      sessionExpiresAt: () => state.expires,
      dispose: callback => { if (valid()) state.dispose = callback; else callback("session-ended"); },
      review: (id,refresh) => { assertCurrent(); return operation("Review attendance", [
        {name:"present",label:"Attendance after lecturer review",type:"select",choices:[{value:"true",label:"Present"},{value:"false",label:"Absent"}]},reason],
        body => { assertCurrent(); return request(`/api/lecturer/captures/${id}/manual`,"POST",{present:body.present === "true",reason:body.reason}); },refresh); },
      reviewStudent: (lessonId,studentId,refresh) => { assertCurrent(); return operation("Review lesson attendance", [
        {name:"present",label:"Attendance after lecturer review",type:"select",choices:[{value:"true",label:"Present"},{value:"false",label:"Absent"}]},reason],
        body => { assertCurrent(); return request(`/api/lecturer/lessons/${lessonId}/attendance/${studentId}/manual`,"POST",{present:body.present === "true",reason:body.reason}); },refresh); },
      notify: (text,type="") => { if (valid()) message("global-message",text,type); } };
  }
  async function attendanceView(version, role, lesson) {
    const ctx = roundContext(version);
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
  async function people(version) {
    const data = await request("/api/admin/users"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("People", "Accounts, browser registration and access recovery.", () => openView("people", people)));
    const rows = data.users.map(user => {
      const name = node("div"); name.append(node("strong", user.display_name), node("span", user.login_name, "subtle"));
      const actions = node("div");
      if (!user.credential_enrolled && user.active) actions.append(button("Invitation", () => operation("Issue enrollment invitation", [reason], body => request(`/api/admin/users/${user.id}/invitation`, "POST", body), invitation)));
      actions.append(button("Reset browser", () => operation(`Reset browser: ${user.login_name}`, [reason], body => request(`/api/admin/users/${user.id}/device-reset`, "POST", body), async result => {
        await openView("people", people);
        if (result.invitation) invitation(result);
        else message("global-message", "Browser registration cleared. This account remains inactive. Reactivate it when appropriate, then issue an enrollment invitation.", "success");
      })), button("Password", () => operation(`Reset password: ${user.login_name}`, [{ name: "password", label: "New password", type: "password" }, reason], body => request(`/api/admin/users/${user.id}/password-reset`, "POST", body), async result => { await openView("people", people); invitation(result); })));
      actions.append(button(user.active ? "Deactivate" : "Reactivate", () => operation(`${user.active ? "Deactivate" : "Reactivate"}: ${user.login_name}`, [reason], body => request(`/api/admin/users/${user.id}/active`, "POST", { ...body, active: !user.active }), () => openView("people", people)), user.active ? "secondary danger" : "secondary"));
      return [name, user.role, user.credential_enrolled ? "Registered" : "Needs enrollment", user.active ? "Active" : "Inactive", actions];
    });
    content.append(rows.length ? table(["Person", "Role", "Browser", "Account", "Actions"], rows) : empty("No accounts", "Create an account below."));
    const panel = node("div", null, "panel"); panel.style.marginTop = "24px"; panel.append(node("h3", "Create an account")); const form = node("form", null, "form-grid");
    field(form, "Account ID", "login_name"); field(form, "Display name", "display_name"); field(form, "Role", "role", "select", ["student", "lecturer", "admin"].map(value => ({ value, label: value[0].toUpperCase() + value.slice(1) }))); field(form, "Initial password", "password", "password"); field(form, reason.label, "reason", "textarea"); const submit = node("button", "Create account", "primary"); submit.type = "submit"; form.append(submit); panel.append(form); content.append(panel);
    form.addEventListener("submit", event => { event.preventDefault(); busy(form, async () => { const result = await request("/api/admin/users", "POST", formData(form)); form.reset(); await openView("people", people); invitation(result); }); });
  }
  async function classes(version) {
    const [data, accounts] = await Promise.all([request("/api/admin/classes"), request("/api/admin/users")]); if (!current(version)) return;
    const lecturers = accounts.users.filter(user => user.role === "lecturer" && user.active);
    const content = $("workspace-content"); content.replaceChildren(heading("Classes", "Assign lecturers and manage student rosters.", () => openView("classes", classes)));
    const cards = node("div", null, "cards");
    for (const item of data.classes) { const card = node("div", null, "class-card"); card.append(node("span", "CLASS", "eyebrow"), node("h3", item.name), node("p", `Lecturer: ${item.lecturer_name}`)); card.append(button("Manage roster", () => openView("classes", value => adminRoster(value, item))), button("Change lecturer", () => operation(`Lecturer for ${item.name}`, [{ name: "lecturer_id", label: "Lecturer", type: "select", choices: lecturers.map(user => ({ value: user.id, label: user.display_name })), initial: item.lecturer_id }, reason], body => request(`/api/admin/classes/${item.id}/lecturer`, "PUT", body), () => openView("classes", classes)))); cards.append(card); }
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
    if (available.length) { const panel = node("div", null, "panel"); panel.style.marginTop = "24px"; panel.append(node("h3", "Add a student")); const form = node("form", null, "form-grid"); field(form, "Student", "student_id", "select", available.map(user => ({ value: user.id, label: `${user.display_name} (${user.login_name})` }))); field(form, reason.label, "reason", "textarea"); const submit = node("button", "Add student", "primary"); submit.type = "submit"; form.append(submit); panel.append(form); content.append(panel); form.addEventListener("submit", event => { event.preventDefault(); busy(form, async () => { await request(`/api/admin/classes/${item.id}/enrolments`, "POST", formData(form)); await openView("classes", value => adminRoster(value, item)); }); }); }
    content.append(button("Back to classes", () => openView("classes", classes), "ghost"));
  }
  async function audit(version) {
    const data = await request("/api/admin/audit?limit=100"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("Activity", "Account, class and access changes with operator reasons.", () => openView("audit", audit)));
    content.append(data.events.length ? table(["Time", "Action", "Actor", "Reason"], data.events.map(event => [new Date(event.created_at * 1000).toLocaleString(), event.action, event.actor_id || "Local operator", event.reason || "—"])) : empty("No recorded changes", "Account and class changes will appear here."));
  }
  async function teacherSessions(version) {
    const [classesData, lessons] = await Promise.all([request("/api/lecturer/classes"), request("/api/lecturer/lessons")]); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("Class sessions", "Open a session for students in your assigned class.", () => openView("sessions", teacherSessions)));
    const cards = node("div", null, "cards");
    lessons.lessons.forEach(lesson => { const card = node("div", null, "class-card"); card.append(node("span", lesson.state, `status ${lesson.state}`), node("h3", lesson.title), node("p", lesson.class_name)); card.append(button(lesson.state === "open" ? "Attendance sound" : "Review attendance", () => openView("sessions", value => attendanceView(value,"teacher",lesson)))); if (lesson.state === "open") { card.append(button("Close session", () => operation(`Close ${lesson.title}`, [reason], body => request(`/api/lecturer/lessons/${lesson.id}/close`, "POST", body), () => openView("sessions", teacherSessions)))); } cards.append(card); });
    content.append(lessons.lessons.length ? cards : empty("No sessions yet", "Open a session below after your class roster is ready."));
    const panel = node("div", null, "panel"); panel.style.marginTop = "24px"; panel.append(node("h3", "Open a class session"));
    if (!classesData.classes.length) panel.append(node("p", "Ask your administrator to assign a class to your account.", "muted"));
    else { const form = node("form", null, "form-grid"); field(form, "Class", "class_id", "select", classesData.classes.map(item => ({ value: item.id, label: item.name }))); field(form, "Session title", "title"); const submit = node("button", "Open session", "primary"); submit.type = "submit"; form.append(submit); panel.append(form); form.addEventListener("submit", event => { event.preventDefault(); busy(form, async () => { await request("/api/lecturer/lessons", "POST", formData(form)); await openView("sessions", teacherSessions); }); }); }
    panel.append(node("p", "Open Attendance sound to prepare a round and check which students are listening before playback.", "small-note")); content.append(panel);
  }
  async function teacherRoster(version) {
    const data = await request("/api/lecturer/classes"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("Class roster", "Students enrolled in your assigned classes."));
    if (!data.classes.length) { content.append(empty("No assigned classes", "Ask your administrator to assign a class.")); return; }
    const select = node("select"); select.setAttribute("aria-label", "Select class roster"); data.classes.forEach(item => { const option = node("option", item.name); option.value = item.id; select.append(option); }); const holder = node("div"); holder.style.marginTop = "20px"; content.append(select, holder);
    let rosterVersion = 0;
    const load = async () => { const token = ++rosterVersion; try { const roster = await request(`/api/lecturer/classes/${select.value}/roster`); if (!current(version) || token !== rosterVersion) return; holder.replaceChildren(roster.students.length ? table(["Account ID", "Student", "Browser", "Account"], roster.students.map(user => [user.login_name, user.display_name, user.credential_enrolled ? "Registered" : "Needs enrollment", user.active ? "Active" : "Inactive"])) : empty("No students enrolled", "Your administrator can update this roster.")); } catch (error) { message("global-message", error.message, "error"); } };
    select.addEventListener("change", load); await load();
  }
  async function studentSessions(version) {
    const data = await request("/api/me/lessons?history=true"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("My classes", "Open sessions and your attendance in previous sessions.", () => openView("sessions", studentSessions)));
    if (!data.lessons.length) { content.append(empty("No class sessions yet", "When your lecturer opens a session, it will appear here. Contact your administrator if your class enrollment needs updating.")); return; }
    const cards = node("div", null, "cards");
    data.lessons.forEach(lesson => { const card = node("div", null, "class-card"); const join = button(lesson.state === "open" ? "Open session" : "View attendance", async () => { join.disabled = true; try { if (lesson.state === "open") await request(`/api/lessons/${lesson.id}/enter`, "POST", {}); await openView("sessions", value => attendanceView(value,"student",lesson)); } catch (error) { message("global-message", error.message, "error"); } finally { join.disabled = false; } }); card.append(node("span", lesson.state === "open" ? "Open session" : "Closed session", "status"), node("h3", lesson.class_name), node("p", lesson.title), join); cards.append(card); }); content.append(cards);
  }
  async function profile(version) {
    const data = await request("/api/me"); if (!current(version)) return;
    const content = $("workspace-content"); content.replaceChildren(heading("Your account", "Keep using the browser registered to this account.")); const panel = node("div", null, "panel"); const grid = node("div", null, "info-grid");
    [["Account ID", data.user.login_name], ["Role", data.user.role], ["Browser registration", data.user.credential_enrolled ? "Registered" : "Not registered"]].forEach(([name, value]) => { const item = node("div", null, "info-item"); item.append(node("span", name), node("strong", value)); grid.append(item); }); panel.append(grid, node("p", "If you replace your phone or lose the browser's saved registration, contact your administrator for a supervised reset.", "small-note")); content.append(panel);
  }

  $("login-tab").addEventListener("click", () => tabs("login"));
  $("enroll-tab").addEventListener("click", () => tabs("enroll"));
  $("login-form").addEventListener("submit", event => { event.preventDefault(); message("auth-message", ""); busy(event.currentTarget, async () => { const result = await authenticate($("login-name").value.trim(), $("login-password").value); setSession(result, true); notifyTabs("authentication"); }, "auth-message"); });
  $("enroll-form").addEventListener("submit", event => {
    event.preventDefault(); message("auth-message", ""); busy(event.currentTarget, async () => {
      const loginName = $("enroll-name").value.trim().toLowerCase(); const invitationToken = $("enroll-token").value.trim();
      if (switchRemaining() && state.switchLock.login_name !== loginName) throw new Error("Wait for the account-switch timer to finish before registering another account.");
      let key = state.candidates.get(loginName);
      if (!key) {
        const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
        key = { privateKey: pair.privateKey, publicKey: pair.publicKey, loginName };
        // Commit and read back the candidate before the server can activate it.
        // Retain the old active credential separately if this attempt fails.
        await candidateCredentials(key);
        state.candidates = await candidateCredentials();
        key = state.candidates.get(loginName);
        if (!key?.privateKey || key.privateKey.extractable) throw new Error("This browser could not retain a private registration key. Registration was not started.");
        notifyTabs("credential");
      }
      const exported = await crypto.subtle.exportKey("jwk", key.publicKey); const jwk = { kty: exported.kty, crv: exported.crv, x: exported.x, y: exported.y };
      const challenge = await request("/api/auth/challenge", "POST", { action: "enrollment", login_name: loginName, invitation_token: invitationToken, public_jwk: jwk });
      const enrollment = await request("/api/enrollment/complete", "POST", { login_name: loginName, password: $("enroll-password").value, invitation_token: invitationToken, public_jwk: jwk, challenge_id: challenge.challenge_id, signature: await sign(challenge, key) });
      key.loginName = enrollment.user.login_name;
      await storedCredentials(key); state.keys.set(key.loginName, key); notifyTabs("credential"); $("enroll-form").reset(); $("login-name").value = key.loginName; keyState(); tabs("login"); message("auth-message", "This browser is registered for this account. Sign in with its password.", "success");
    }, "auth-message");
  });
  $("logout-button").addEventListener("click", async () => { state.dispose?.("session-ended"); state.dispose = null; window.AttendanceRoundsV2?.clearAccount(state.user?.id,state.expires).catch(() => {}); try { await request("/api/auth/logout", "POST", {}); clearSession(); notifyTabs("authentication"); await bootstrap(); } catch (error) { message("global-message", error.message, "error"); } });
  async function allowRenewal() {
    if (await window.AttendanceRoundsV2?.hasPendingWork(state.user?.id)) throw new Error("Send or cancel your retained whole recording before renewing sign-in. It belongs to this current session.");
  }
  $("renew-button").addEventListener("click", async () => { try { await allowRenewal(); message("renew-message", ""); $("renew-password").value = ""; $("renew-dialog").showModal(); } catch (error) { message("global-message",error.message,"error"); } });
  $("renew-cancel").addEventListener("click", () => $("renew-dialog").close());
  $("renew-form").addEventListener("submit", event => { event.preventDefault(); busy(event.currentTarget, async () => { if (!state.user) throw new Error("Sign in again to renew your session."); await allowRenewal(); const result = await authenticate(state.user.login_name, $("renew-password").value, "reauthenticate"); $("renew-dialog").close(); $("renew-password").value = ""; setSession(result, true); notifyTabs("authentication"); message("global-message", "Your sign-in has been renewed for 30 minutes. Its separate account-switch timer is shown above.", "success"); }, "renew-message"); });
  $("login-name").addEventListener("input", keyState);
  accountChannel?.addEventListener("message", event => {
    if (event.data?.type === "authentication") refreshContext(true);
    else if (event.data?.type === "credential") reloadCredentials().catch(error => message("auth-message", error.message, "error"));
  });
  window.addEventListener("focus", () => refreshContext());
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refreshContext(); });
  window.addEventListener("pagehide", () => { state.dispose?.("pagehide"); state.dispose = null; viewVersion += 1; state.nav = null; for (const controller of pending) controller.abort(); });
  window.addEventListener("pageshow", event => { if (event.persisted) refreshContext(); });
  setInterval(updateClock, 1000);
  (async () => { try { await reloadCredentials(); if (state.keys.size === 1) $("login-name").value = state.keys.keys().next().value; } catch (error) { message("auth-message", error.message, "error"); } keyState(); await bootstrap(); })();
})();
