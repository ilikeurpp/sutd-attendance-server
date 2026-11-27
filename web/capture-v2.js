"use strict";
(() => {
  const E = globalThis.AttendanceCaptureV2;
  const store = new E.RecordingStore();
  const busyAccounts = new Set();
  let cleanupGeneration = 0;
  const node = (tag, text, className) => { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (className) el.className = className; return el; };
  const button = (text, action, className = "secondary") => { const el = node("button", text, className); el.type = "button"; el.addEventListener("click", action); return el; };
  const time = seconds => `${String(Math.floor(Math.max(0, seconds) / 60)).padStart(2, "0")}:${String(Math.floor(Math.max(0, seconds)) % 60).padStart(2, "0")}`;
  const accepted = recording => recording && ["queued", "processing", "complete"].includes(recording.state);
  const attendanceLabels = { not_submitted: "Unchecked", pending: "Pending", review_required: "Needs review", present: "Present", absent: "Absent" };
  const sessionDate = new Intl.DateTimeFormat("en-SG", { day: "numeric", month: "short", year: "numeric", hour: "numeric", minute: "2-digit", timeZone: "Asia/Singapore" });
  const setText = (element, text) => { if (element.textContent !== text) element.textContent = text; };
  function readLocation() {
    const geo = globalThis.navigator?.geolocation;
    if (!geo || typeof geo.getCurrentPosition !== "function") return Promise.resolve({ status: "unavailable" });
    const query = options => new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => { if (!settled) { settled = true; reject({ code: 3 }); } }, (options.timeout || 5000) + 12000);
      try {
        geo.getCurrentPosition(
          pos => {
            if (settled) return;
            settled = true; clearTimeout(timer);
            const lat = pos?.coords?.latitude, lon = pos?.coords?.longitude, acc = pos?.coords?.accuracy;
            if (Number.isFinite(lat) && Number.isFinite(lon) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) {
              const out = { status: "granted", lat, lon };
              if (Number.isFinite(acc) && acc >= 0 && acc <= 100000) out.accuracy_m = acc;
              resolve(out);
            } else resolve({ status: "unavailable" });
          },
          err => { if (settled) return; settled = true; clearTimeout(timer); reject(err || { code: 2 }); },
          options
        );
      } catch { if (!settled) { settled = true; clearTimeout(timer); reject({ code: 2 }); } }
    });
    return query({ enableHighAccuracy: true, timeout: 6000, maximumAge: 30000 }).catch(err => {
      if (err?.code === 1) return { status: "denied" };
      return query({ enableHighAccuracy: false, timeout: 4000, maximumAge: 60000 })
        .catch(fallbackErr => ({ status: fallbackErr?.code === 1 ? "denied" : "unavailable" }));
    });
  }
  function refreshSessionContext(lesson, data) {
    const fresh = data.lesson, next = data.next_lesson;
    if (fresh && (fresh.id !== lesson.id || fresh.class_id !== lesson.class_id)) throw new Error("The session changed unexpectedly. Open your class again.");
    if (data.round && data.round.lesson_id !== lesson.id) throw new Error("The sound belongs to a different session. Open your class again.");
    if (next && (!fresh || fresh.state !== "closed" || next.id === lesson.id || next.class_id !== lesson.class_id || next.state !== "open")) throw new Error("The next session could not be confirmed. Open your class again.");
    if (fresh) Object.assign(lesson, fresh);
    return next || null;
  }
  function description(capture, user) {
    if (!capture) return user?.basis === "lecturer" ? "Reviewed" : "—";
    if (capture.manual_decision || user?.basis === "lecturer") return "Reviewed";
    return ({ reserved: "Recording", queued: "Received", processing: "Processing…", verified: "Complete",
      not_verified: "Needs review", incomplete: "Needs review", manual_help: "Needs review" })[capture.status] || "Received";
  }
  function csvDownloadName(lesson) {
    const classSlug = (lesson.class_name || lesson.title || "class").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "class";
    const now = Number.isFinite(lesson?.created_at) ? new Date(lesson.created_at * 1000) : new Date();
    const parts = new Intl.DateTimeFormat("en-SG", {
      timeZone: "Asia/Singapore",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23"
    }).formatToParts(now);
    const find = type => parts.find(p => p.type === type)?.value || "00";
    const yyyy = find("year");
    const mm = find("month");
    const dd = find("day");
    const hh = find("hour");
    const min = find("minute");
    return `attendance-${classSlug}-${yyyy}-${mm}-${dd}-${hh}${min}.csv`;
  }
  function shell(ctx, lesson, student, info) {
    const header = node("div", undefined, "section-heading"), text = node("div");
    const titleText = lesson.title || lesson.class_name || "Session";
    const showClassMeta = lesson.class_name && lesson.class_name.trim().toLowerCase() !== titleText.trim().toLowerCase();
    const meta = [showClassMeta ? lesson.class_name : "", Number.isFinite(lesson.created_at) ? sessionDate.format(lesson.created_at * 1000) : ""].filter(Boolean).join(" · ");
    text.append(node("h2", titleText), node("p", meta, "capture-heading-meta"));
    const badges = node("div", undefined, "capture-heading-badges"), session = node("span"), hub = node("span");
    badges.append(session, hub); header.append(text, badges);
    const panel = node("div", undefined, "panel capture-panel capture-v2"), stage = node("strong", "Checking the round…", "capture-stage"), detail = node("p", "", "muted"), result = node("p", "", "capture-result");
    stage.setAttribute("role", "status"); stage.setAttribute("aria-live", "polite"); result.setAttribute("role", "status");
    const panelHeading = node("div", undefined, "section-heading"), attendance = node("span", "Unchecked", "status");
    panelHeading.append(node("h3", student ? "Attendance" : "Attendance round"));
    if (student) panelHeading.append(attendance);
    const stageRow = node("div", undefined, "capture-stage-row"), icon = node("span", undefined, "capture-state-icon");
    icon.setAttribute("aria-hidden", "true"); icon.hidden = true; stageRow.append(icon, stage);
    const piPicker = node("div", undefined, "capture-pi-picker");
    piPicker.hidden = true;
    const controls = node("div", undefined, "actions"), progress = node("progress"), progressLabel = node("p", "", "recording-progress-label");
    progress.max = 330; progress.value = 0; progress.setAttribute("aria-label", student ? "Recording duration or upload progress" : "Ready participants");
    panel.append(panelHeading, stageRow, detail, progress, progressLabel, piPicker, controls, result);
    ctx.host.replaceChildren(header, panel);
    if ("inert" in ctx.host) ctx.host.inert = false;
    const ui = { panel, stage, icon, detail, piPicker, controls, result, progress, progressLabel, attendance, session, hub };
    showHeader(ui, lesson, info);
    return ui;
  }
  function showHeader(ui, lesson, info) {
    const closed = lesson.state === "closed", devices = Array.isArray(info.runtime?.devices) ? info.runtime.devices : [];
    const online = info.runtime?.available === true;
    setText(ui.session, closed ? "Closed" : "Open");
    ui.session.className = `status ${closed ? "capture-closed" : "capture-open"}`;
    if (devices.length > 1) {
      const onlineCount = devices.filter(d => d.available).length;
      setText(ui.hub, onlineCount > 0 ? `${onlineCount}/${devices.length} Pis online` : "Pis offline");
    } else {
      setText(ui.hub, online ? "Pi online" : "Pi offline");
    }
    ui.hub.className = `status ${online ? "capture-hub-online" : "capture-hub-offline"}`;
    ui.hub.hidden = closed;
  }
  function showStage(ui, label, icon = "") {
    setText(ui.stage, label);
    ui.icon.className = `capture-state-icon${icon ? ` capture-state-${icon}` : ""}`;
    ui.icon.hidden = !icon;
  }
  function showAttendance(ui, attendance) {
    const state = attendance?.attendance || "not_submitted";
    setText(ui.attendance, attendanceLabels[state] || "Unchecked");
    ui.attendance.className = `status attendance-state-${state}`;
  }

  async function student(ctx, lesson, info) {
    const ui = shell(ctx, lesson, true, info), accountId = ctx.account().id, sessionExpiry = ctx.sessionExpiresAt(), tabId = E.id(), tracker = new E.RoundTracker();
    const followCurrentSession = lesson.state === "open";
    if (!info.enabled || !info.configured || !followCurrentSession) {
      ui.progress.hidden = ui.progressLabel.hidden = ui.detail.hidden = true;
      showStage(ui, followCurrentSession ? "Sound attendance unavailable" : "Session closed");
      if (typeof ctx.backToSessions === "function") ui.controls.append(button("Back to my classes", () => ctx.backToSessions()));
      let checking = false, pollError = false;
      async function readAttendance() {
        if (!ctx.current() || checking) return;
        checking = true;
        try {
          const data = await ctx.request(`/api/lessons/${lesson.id}/attendance`);
          if (!ctx.current() || !data.attendance) return;
          if (data.lesson && data.lesson.id !== lesson.id) throw new Error("The attendance result belongs to a different session.");
          if (pollError) { pollError = false; ctx.notify(""); }
          showAttendance(ui, data.attendance);
          const att = data.attendance.attendance;
          if (att === "present") showStage(ui, "Complete", "complete");
          else if (!followCurrentSession && att === "absent") showStage(ui, "Absent");
          else if (!followCurrentSession && att === "review_required") showStage(ui, "Needs review");
          else if (!followCurrentSession && att === "pending") showStage(ui, "Pending");
          else showStage(ui, followCurrentSession ? "Sound attendance unavailable" : "Session closed");
          const manualReason = data.attendance.manual_reason && data.attendance.manual_reason !== "--" ? data.attendance.manual_reason : "";
          const captureReason = att === "review_required" && data.attendance.latest_capture_reason ? data.attendance.latest_capture_reason : "";
          setText(ui.result, manualReason || captureReason);
        } catch (error) {
          pollError = true;
          if (ctx.current()) ctx.notify(error.message, "error");
        }
        finally { checking = false; }
      }
      const timer = setInterval(readAttendance, 2000); ctx.dispose(() => clearInterval(timer));
      await readAttendance();
      return;
    }
    let alive = true, round = null, recording = null, lastReadiness = null, local = null, mic = null, timeline = null, phase = "idle", pollBusy = false, actionBusy = false, pollError = false;
    let wakeLock = null;
    async function acquireWakeLock() {
      try {
        if ("wakeLock" in navigator && !wakeLock) {
          const lock = await navigator.wakeLock.request("screen");
          if (!active() || !mic) {
            await lock.release().catch(() => {});
            return;
          }
          wakeLock = lock;
          wakeLock.addEventListener("release", () => { if (wakeLock === lock) wakeLock = null; }, { once: true });
        }
      } catch {}
    }
    async function releaseWakeLock() {
      try {
        if (wakeLock) {
          const lock = wakeLock;
          wakeLock = null;
          await lock.release();
        }
      } catch {}
    }
    let finishFrame = null, stopFrame = null, readyTask = null, lastReady = -1, lastReadyAttempt = -Infinity, captureEpoch = 0, serverOffset = info.server_time - Date.now() / 1000;
    let deadlineTimer = null, heartbeat = null, uploadAbort = null, attendance = null, closedLiveSession = false, localCheckedRound = null, autoSent = false;
    const active = () => alive && ctx.current() && ctx.account()?.id === accountId && ctx.sessionExpiresAt() === sessionExpiry;
    const start = button("Start recording", startRecording, "primary");
    const send = button("Send recording", () => sendRecording(false), "primary");
    const discard = button("Cancel and delete", () => cancelRecording("Student cancelled and discarded the recording"), "secondary danger");
    const stop = button("Stop and save", () => freezeRecording("stopped_early", false));
    const back = button("Back to my classes", () => ctx.backToSessions()); back.hidden = true;
    ui.controls.append(start, stop, send, discard, back);
    const now = () => Date.now() / 1000 + serverOffset;
    const syncTime = data => { if (Number.isFinite(data.server_time)) serverOffset = data.server_time - Date.now() / 1000; };
    const hasFile = () => Boolean(local?.manifest);
    function show() {
      if (!active()) return;
      showHeader(ui, lesson, info);
      if (closedLiveSession) {
        for (const control of [start, stop, send, discard]) control.hidden = true;
        back.hidden = typeof ctx.backToSessions !== "function";
        showStage(ui, "Session closed"); showAttendance(ui, null); setText(ui.result, "");
        setText(ui.detail, "Waiting for the next session."); ui.detail.hidden = false;
        ui.progress.hidden = true; setText(ui.progressLabel, "");
        return;
      }
      const capturing = Boolean(mic), pending = Boolean(local && !accepted(recording));
      const cancelledInPrepared = round?.state === "prepared" && (["cancelled", "expired"].includes(recording?.state) || (recording?.state === "recording" && !local && !lastReadiness?.ready));
      start.hidden = !round || round.state !== "prepared" || capturing || actionBusy || (pending && local?.state !== "reserving") || accepted(recording) || lesson.state === "closed";
      if (recording && !cancelledInPrepared && (!local || local.id !== recording.id)) start.hidden = true;
      if (local && local.ownerTab !== tabId && !local.manifest && local.state !== "reserving") start.hidden = true;
      setText(start, local?.state === "reserving" ? "Retry recording setup" : "Start recording");
      start.disabled = ctx.remaining() < (info.limits?.session_required_at_arm_seconds ?? 600);
      stop.hidden = !capturing || round?.state === "prepared"; stop.disabled = actionBusy || !timeline;
      discard.hidden = !local && !capturing;
      discard.disabled = phase === "discarding";
      send.hidden = !hasFile() || capturing || actionBusy || accepted(recording);
      send.disabled = round?.playback?.state !== "completed" || !Number.isFinite(round?.playback?.finished_at) || now() >= (recording?.upload_deadline ?? local?.uploadDeadline ?? 0);
      setText(send, phase === "delivery_error" ? "Retry sending" : "Send recording");
      const settled = !capturing && phase !== "uploading";
      const complete = settled && attendance?.attendance === "present";
      const processing = settled && (attendance?.attendance === "pending" || ["queued", "processing"].includes(recording?.state));
      const needsReview = settled && attendance?.attendance === "review_required";
      const busyCapture = capturing || ["location", "reserving", "permission", "tail", "freezing", "uploading", "discarding"].includes(phase);
      const roundDead = !round || round.state === "closed" || ["failed", "uncertain"].includes(round.playback?.state);
      back.hidden = busyCapture || (pending && !roundDead) || typeof ctx.backToSessions !== "function";
      showAttendance(ui, attendance);
      const labels = { location: "Preparing recording…", reserving: "Preparing recording…", permission: "Allow microphone access", recording: "Recording…", tail: "Finishing recording…",
        freezing: "Saving recording…", uploading: "Sending recording…", retained: "Recording saved", hard_limit: "Recording limit reached",
        stopped_early: "Stopped early", delivery_error: "Upload failed", discarding: "Deleting recording…" };
      const label = complete ? "Complete" : needsReview ? "Needs review" : processing ? "Processing recording…" :
        settled && attendance?.attendance === "absent" ? "Absent" : labels[phase] || (accepted(recording) ? "Recording received" :
          round?.state === "closed" ? "Round closed" : recording && !cancelledInPrepared && !local ? "Recording already exists" :
          round?.state === "started" ? "Round started" : round ? "Ready to record" : "Waiting for a round");
      showStage(ui, label, complete ? "complete" : processing || phase === "uploading" ? "loading" : "");
      const manualReason = settled && attendance?.manual_reason && attendance.manual_reason !== "--" ? attendance.manual_reason : "";
      const captureReason = settled && needsReview && attendance?.latest_capture_reason ? attendance.latest_capture_reason : "";
      setText(ui.result, manualReason || captureReason || (complete ? "Attendance recorded" : ""));
      const showCaptureBar = (capturing && ["recording", "tail"].includes(phase)) || phase === "uploading";
      ui.progress.hidden = !showCaptureBar;
      ui.progressLabel.hidden = ui.progress.hidden;
      if (phase !== "uploading" && showCaptureBar) {
        const samples = timeline?.total ?? local?.sampleCount ?? 0, rate = local?.sampleRate || recording?.sample_rate || 48000;
        ui.progress.max = 330; ui.progress.value = samples / rate;
        setText(ui.progressLabel, `${time(samples / rate)} / 05:30`);
      }
      let detail = "";
      if (capturing || phase === "uploading") detail = "Keep this page open and visible.";
      else if (phase === "delivery_error") detail = "Your recording is saved. Choose Retry sending.";
      else if (!start.hidden && start.disabled) detail = "Renew your sign-in before recording.";
      else if (hasFile() && !local.normalTail) detail = "Send after playback. Your lecturer may need to review this recording.";
      else if (hasFile()) detail = "Keep this page open until your recording is sent.";
      else if (local && local.ownerTab !== tabId && local.state !== "reserving") detail = "Return to the recording tab or cancel and ask for a new round.";
      else if (recording && !cancelledInPrepared && !local && !accepted(recording)) detail = "Ask your lecturer for another round or a review.";
      setText(ui.detail, detail); ui.detail.hidden = !detail;
    }
    function clearCaptureTimers() { clearTimeout(deadlineTimer); clearInterval(heartbeat); deadlineTimer = heartbeat = null; }
    function physicalStop() { mic?.stop(); mic = null; clearCaptureTimers(); releaseWakeLock(); }
    async function markInactive(previous) {
      if (!previous) return;
      await readyTask?.catch(() => {});
      if (!active()) return;
      try { await ctx.request(`/api/v2/rounds/${previous.roundId}/ready`,"POST",{active:false,recording_id:previous.id,sample_rate:previous.sampleRate,observed_frames:0},{timeoutMs:8000}); }
      catch { /* Cancellation and the server's short readiness lease also revoke readiness. */ }
    }
    async function cancelRecording(reason, remote = true) {
      captureEpoch += 1;
      const previous = local, ownedTimeline = timeline; phase = "discarding"; physicalStop(); uploadAbort?.abort(); timeline = null; actionBusy = true; show();
      if (ownedTimeline) await ownedTimeline.cancel().catch(() => {}); else if (previous) await store.remove(previous.id).catch(() => {});
      if (remote && previous && active()) {
        await readyTask?.catch(() => {});
        try { const data = await ctx.request(`/api/v2/recordings/${previous.id}/cancel`, "POST", { reason }, { timeoutMs: 8000 }); if (active()) recording = data.recording; }
        catch (error) { if (active()) ctx.notify(`${error.message} The microphone is off and the saved recording was deleted.`, "error"); }
      }
      local = null; busyAccounts.delete(accountId); actionBusy = false; phase = "idle"; if (active()) show();
    }
    function fault(error) {
      if (!active()) { physicalStop(); timeline?.cancel().catch(() => {}); return; }
      ctx.notify(error.message, "error"); cancelRecording("Microphone or local storage failure; recording discarded").catch(() => {});
    }
    function applyRound(value) {
      round = tracker.update(value);
      if (mic && timeline && local && round?.playback?.state === "completed" && Number.isFinite(round.playback.finished_at) && finishFrame === null) {
        finishFrame = timeline.total; stopFrame = finishFrame + Math.ceil(local.sampleRate * info.limits.tail_seconds); phase = "tail"; show();
      }
    }
    async function acknowledgeReady() {
      if (!active() || !mic || !timeline || timeline.total < 256 || readyTask || timeline.total <= lastReady || performance.now() - lastReadyAttempt < 3500) return;
      const frames = timeline.total, rid = local.id, rate = local.sampleRate, epoch = captureEpoch;
      lastReadyAttempt = performance.now();
      const task = ctx.request(`/api/v2/rounds/${local.roundId}/ready`, "POST", { active: true, recording_id: rid, sample_rate: rate, observed_frames: frames }, { timeoutMs: 8000 });
      readyTask = task;
      try { const data = await task; if (!active() || epoch !== captureEpoch || local?.id !== rid || !mic) return; lastReady = frames; syncTime(data); applyRound(data.round); }
      catch (error) {
        if (active() && epoch === captureEpoch && local?.id === rid && mic) {
          if (["not_ready", "round_closed", "recording_expired", "capture_conflict", "microphone_stalled", "recording_session", "recording_binding"].includes(error.code)) fault(error);
          else ctx.notify(`${error.message} Your recording is not yet confirmed ready. Keep this page open while we check again.`, "error");
        }
      } finally { if (readyTask === task) readyTask = null; }
    }
    async function freezeRecording(reason, normalTail) {
      if (!active() || !mic || actionBusy) return;
      const epoch = captureEpoch, ownedTimeline = timeline;
      physicalStop(); markInactive(local); phase = "freezing"; actionBusy = true; show();
      try {
        const frozen = await ownedTimeline.freeze(reason, normalTail); if (!active() || epoch !== captureEpoch) return; local = frozen;
        phase = normalTail ? "retained" : reason; busyAccounts.add(accountId); actionBusy = false; autoSent = false; show();
        if (normalTail && document.visibilityState !== "hidden") { autoSent = true; await sendRecording(true); }
      } catch (error) { if (active() && epoch === captureEpoch) fault(error); }
      finally { if (epoch === captureEpoch) { actionBusy = false; if (active()) show(); } }
    }
    async function startRecording() {
      if (!active() || mic || actionBusy || round?.state !== "prepared" || ctx.remaining() < (info.limits?.session_required_at_arm_seconds ?? 600)) return;
      const epoch = ++captureEpoch;
      actionBusy = true; phase = "reserving"; finishFrame = stopFrame = null; lastReady = -1; lastReadyAttempt = -Infinity;
      const roundId = round.id;
      const owned = new E.WholeMicrophone((samples, frameStart) => {
        if (!active() || mic !== owned) { owned.stop(); releaseWakeLock(); timeline?.cancel().catch(() => {}); return; }
        const state = timeline.push(samples, frameStart);
        if (stopFrame !== null && state.total >= stopFrame) { freezeRecording("playback_completed", true); return; }
        if (state.hardLimit) { freezeRecording("hard_limit", false); return; }
        if (lastReady < 0) acknowledgeReady();
      }, fault);
      mic = owned; show();
      try {
        const rate = await owned.prepare(); if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); releaseWakeLock(); return; }
        phase = "location"; show();
        const location = await readLocation();
        if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); releaseWakeLock(); return; }
        if (round?.id !== roundId || round?.state !== "prepared") throw new Error("The round changed or closed before recording started.");
        phase = "reserving"; show();
        const effectiveRid = (local && local.roundId === round.id && !local.manifest && local.sampleRate === rate) ? local.id : E.id();
        acquireWakeLock();
        await store.capacity(rate); if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); releaseWakeLock(); return; }
        local = { id: effectiveRid, accountId, roundId, lessonId: lesson.id, sampleRate: rate, sessionExpiry, ownerTab: tabId,
          state: "reserving", sampleCount: 0, chunkCount: 0, createdAt: Date.now(), updatedAt: Date.now() };
        let winner = await store.create(local);
        if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); releaseWakeLock(); if (winner.ownerTab === tabId) await store.remove(winner.id); return; }
        if (winner.ownerTab !== tabId && winner.state === "recording") throw new Error("A recording for this round already belongs to another tab. Use that tab or discard it there.");
        if (winner.ownerTab !== tabId && winner.state === "reserving" && !winner.manifest) {
          winner = await store.update(winner.id, { ownerTab: tabId, sampleRate: rate, sessionExpiry, updatedAt: Date.now() }) || winner;
        }
        if (winner.manifest) { local = winner; physicalStop(); phase = "retained"; return; }
        local = winner; busyAccounts.add(accountId);
        const data = await ctx.request(`/api/v2/rounds/${roundId}/recordings`, "POST", { recording_id: winner.id, sample_rate: rate, max_seconds: 330, location });
        if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); releaseWakeLock(); return; } syncTime(data); recording = data.recording;
        local = await store.update(winner.id, { state: "recording", sampleRate: rate, uploadDeadline: recording.upload_deadline, recordingDeadline: recording.recording_deadline, updatedAt: Date.now() });
        if (!active() || epoch !== captureEpoch || mic !== owned || !local) { owned.stop(); releaseWakeLock(); return; }
        timeline = new E.WholeTimeline(store, local, fault); phase = "permission"; show();
        deadlineTimer = setTimeout(() => {
          if (!active() || epoch !== captureEpoch || mic !== owned) return;
          actionBusy = false;
          if (timeline.total) freezeRecording("hard_limit",false);
          else { ctx.notify("No microphone audio arrived before the recording time limit. Ask your lecturer for help or manual attendance review.","error"); cancelRecording("Recording deadline ended before microphone frames arrived").catch(() => {}); }
        },Math.max(0,(recording.recording_deadline-now())*1000));
        if (recording.recording_deadline <= now()) throw new Error("The microphone setup exceeded the recording deadline.");
        await owned.start(); if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); releaseWakeLock(); return; }
        actionBusy = false; phase = "recording";
        heartbeat = setInterval(acknowledgeReady, 5000); show();
      } catch (error) {
        if (epoch !== captureEpoch || !active()) { owned.stop(); releaseWakeLock(); return; }
        physicalStop(); if (timeline?.total) { await timeline.cancel().catch(() => {}); local = null; timeline = null; busyAccounts.delete(accountId); }
        else if (local && local.ownerTab === tabId) { local = await store.update(local.id, { state: "reserving", updatedAt: Date.now() }); }
        else if (!local) { busyAccounts.delete(accountId); }
        if (active()) { phase = "idle"; ctx.notify(`${error.message} The microphone is off. Retry recording setup or ask your lecturer for help.`, "error"); }
      } finally {
        if (mic !== owned || !active() || epoch !== captureEpoch) { owned.stop(); releaseWakeLock(); }
        if (epoch === captureEpoch) { actionBusy = false; if (active()) show(); }
      }
    }
    async function sendRecording(automatic) {
      if (!active() || !hasFile() || mic || actionBusy || document.visibilityState === "hidden") return;
      if (automatic && !local.normalTail) return;
      if (round?.playback?.state !== "completed" || !Number.isFinite(round.playback.finished_at)) { ctx.notify("Wait until the classroom sound has finished before sending. Your recording is still saved on this browser.", "error"); return; }
      const epoch = captureEpoch, controller = new AbortController();
      actionBusy = true; phase = "uploading"; uploadAbort = controller;
      ui.progress.value = 0; ui.progress.max = Math.max(1, (local.sampleCount || 1) * 2 + 44);
      setText(ui.progressLabel, "Preparing upload…");
      show();
      try {
        const uploading = new E.SequentialUpload(store, { ...ctx, current: () => active() && epoch === captureEpoch && document.visibilityState !== "hidden" && !controller.signal.aborted,
          request: (path, method, body, options = {}) => ctx.request(path, method, body, { ...options, signal: controller.signal }) }, local,
          (sent, total, label) => { if (active()) { ui.progress.max = total; ui.progress.value = sent; ui.progressLabel.textContent = `Sending recording · ${(sent / 1000000).toFixed(1)} / ${(total / 1000000).toFixed(1)} MB`; } });
        const data = await uploading.run(round); if (!active() || epoch !== captureEpoch) return;
        recording = data.recording; await store.remove(local.id); local = null; timeline = null; busyAccounts.delete(accountId); phase = "idle";
        ctx.notify("Recording received.", "success");
      } catch (error) {
        if (active() && epoch === captureEpoch) { phase = "delivery_error"; ctx.notify(`${error.message} Your recording is saved. Choose Retry sending.`, "error"); }
      } finally { if (uploadAbort === controller) uploadAbort = null; if (epoch === captureEpoch) { actionBusy = false; if (active()) show(); } }
    }
    async function loadLocal() {
      await store.purge(record => active() && record.accountId === accountId && (record.sessionExpiry < sessionExpiry || record.sessionExpiry <= now() || (record.uploadDeadline && record.uploadDeadline <= now())));
      if (!active() || !round) return;
      localCheckedRound = round.id;
      local = await store.find(accountId, round.id); if (!active()) return;
      if (local) {
        if (local.manifest) { phase = local.stopReason === "hard_limit" ? "hard_limit" : local.normalTail ? "retained" : "stopped_early"; busyAccounts.add(accountId); }
        else if (local.state === "recording") { phase = "idle"; }
      }
    }
    async function poll() {
      if (!active() || pollBusy) return; pollBusy = true;
      const epoch = captureEpoch;
      try {
        const data = await ctx.request(`/api/v2/lessons/${lesson.id}/round`, "GET", undefined, { timeoutMs: 8000 }); if (!active() || epoch !== captureEpoch) return; syncTime(data);
        if (data.runtime) info = { ...info, runtime: data.runtime };
        const nextSession = refreshSessionContext(lesson, data);
        if (followCurrentSession && lesson.state === "closed") {
          closedLiveSession = true;
          if (mic || local || timeline || uploadAbort) await cancelRecording("Session closed", false);
          if (!active()) return;
          attendance = recording = null;
          show();
          if (nextSession && ctx.openSession) await ctx.openSession(nextSession);
          return;
        }
        if (round && round.id !== data.round?.id && local) await cancelRecording("Round changed; previous recording discarded");
        if (!active() || epoch !== captureEpoch) return;
        applyRound(data.round);
        if (round !== data.round) return;
        recording = data.recording;
        lastReadiness = data.readiness || null;
        if (local && recording?.id === local.id && accepted(recording)) { captureEpoch += 1; physicalStop(); uploadAbort?.abort(); await store.remove(local.id); local = null; timeline = null; busyAccounts.delete(accountId); phase = "idle"; actionBusy = false; }
        if (mic && (round?.state === "closed" || (round?.state === "started" && !data.readiness?.eligible) || ["failed", "uncertain"].includes(round?.playback?.state))) await cancelRecording("Round cancelled, playback failed, or recording was not admitted");
        if (!local && round && !accepted(recording) && localCheckedRound !== round.id) await loadLocal();
        if (local && recording?.id === local.id && ["cancelled", "expired"].includes(recording?.state)) await cancelRecording("Recording was cancelled or expired", false);
        if (local && now() >= (recording?.upload_deadline ?? local.uploadDeadline ?? Infinity) && !mic && phase !== "uploading") { await cancelRecording("The upload deadline ended", false); ctx.notify("Time to send this recording has ended. The saved copy was deleted; ask your lecturer for attendance review.", "error"); }
        const summary = await ctx.request(`/api/lessons/${lesson.id}/attendance`,"GET",undefined,{timeoutMs:8000}); if (!active() || epoch !== captureEpoch) return;
        if (summary.lesson && summary.lesson.id !== lesson.id) throw new Error("The attendance result belongs to a different session.");
        attendance = summary.attendance;
        if (pollError) { pollError = false; ctx.notify(""); }
        show();
      } catch (error) {
        pollError = true;
        if (active()) ctx.notify(`${error.message} We could not check whether the sound has finished yet. Keep this page open.`, "error");
      }
      finally { pollBusy = false; }
    }
    const visibility = () => {
      if (document.visibilityState === "hidden") {
        if (mic) { cancelRecording("Recording discarded when page left the foreground").catch(() => {}); ctx.notify("Recording stopped and was deleted because this page was hidden. Ask your lecturer for another round.", "error"); }
        else if (uploadAbort) { uploadAbort.abort(); phase = "delivery_error"; }
      } else {
        poll(); show();
        if (phase === "retained" && !mic && !actionBusy && local?.manifest && local.normalTail && !autoSent && round?.playback?.state === "completed") {
          autoSent = true;
          sendRecording(true);
        }
      }
    };
    document.addEventListener("visibilitychange", visibility);
    const pollTimer = setInterval(poll, 2000), displayTimer = setInterval(show, 1000);
    ctx.dispose(reason => {
      physicalStop(); uploadAbort?.abort();
      if (local && !local.manifest && local.ownerTab === tabId) ctx.request(`/api/v2/recordings/${local.id}/cancel`,"POST",{reason:"Recording page ended before a complete local file was retained"},{timeoutMs:8000, keepalive:true}).catch(() => {});
      alive = false; captureEpoch += 1; clearInterval(pollTimer); clearInterval(displayTimer); document.removeEventListener("visibilitychange", visibility);
      if (timeline && !local?.manifest) timeline.cancel().catch(() => {});
      else if (local && (!local.manifest || ["session-ended", "session-renewal"].includes(reason))) store.remove(local.id).catch(() => {});
      busyAccounts.delete(accountId);
    });
    show(); await poll(); if (active()) show();
  }

  async function teacher(ctx, lesson, info) {
    const ui = shell(ctx, lesson, false, info), accountId = ctx.account().id, tracker = new E.RoundTracker();
    const followCurrentSession = lesson.state === "open";
    let alive = true, loaded = false, round = null, students = [], attendance = null, pollBusy = false, actionBusy = false, giveLocationBusy = false, locationPostBusy = false, ignoreLocationBusy = false, mutationVersion = 0, closedLiveSession = false;
    let lastRosterSignature = "", lastPiSignature = "", selectedDeviceId = "", pollError = false, rosterScrollingUntil = 0;
    const active = () => alive && ctx.current() && ctx.account()?.id === accountId;
    const piLabel = node("label", "Classroom Pi", "capture-pi-label");
    const piSelect = node("select", undefined, "capture-pi-select");
    piSelect.id = "capture-v2-pi-select";
    piLabel.setAttribute?.("for", piSelect.id);
    piSelect.addEventListener("change", changeDevice);
    ui.piPicker.append(piLabel, piSelect);
    const prepare = button("Prepare round", prepareRound, "primary");
    const giveLocation = button("Give location", shareLocation, "secondary");
    const ignoreLocation = button("Ignore location", disableLocation, "secondary");
    const play = button("Play once", playOnce, "primary");
    const close = button("Cancel round", closeRound, "secondary danger");
    const back = button("Back to sessions", () => ctx.backToSessions());
    const csv = button("Export CSV", exportCsv);
    const closeSession = button("Close session", () => ctx.closeSession(), "secondary danger");
    const roster = node("div", undefined, "table-wrap capture-roster");
    const markRosterScrolling = () => { rosterScrollingUntil = Date.now() + 1200; };
    roster.addEventListener("scroll", markRosterScrolling, { passive: true });
    roster.addEventListener("touchstart", markRosterScrolling, { passive: true });
    const counts = node("p", "", "muted");
    const sessionActions = node("div", undefined, "actions capture-session-actions");
    ui.controls.append(prepare, giveLocation, ignoreLocation, close, play); sessionActions.append(back, csv, closeSession);
    ui.panel.append(roster, counts, sessionActions); ui.progress.hidden = ui.progressLabel.hidden = true;
    function resolvedDeviceId(devices) {
      if (!devices.length) return "";
      if (round && round.state !== "closed" && round.device_id && devices.some(d => d.id === round.device_id)) {
        selectedDeviceId = round.device_id;
        return selectedDeviceId;
      }
      if (!selectedDeviceId || !devices.some(d => d.id === selectedDeviceId)) {
        const best = devices.find(d => d.speaker_available) || devices.find(d => d.available) || devices[0];
        selectedDeviceId = best.id;
      }
      return selectedDeviceId;
    }
    function deviceLabel(dev) {
      if (dev.available && dev.speaker_available) return `${dev.id} (online, speaker ready)`;
      if (dev.available) return `${dev.id} (online, no speaker)`;
      return `${dev.id} (offline)`;
    }
    function show() {
      if (!active()) return;
      showHeader(ui, lesson, info);
      const sessionClosed = lesson.state !== "open";
      const devices = Array.isArray(info.runtime?.devices) ? info.runtime.devices : [];
      back.hidden = typeof ctx.backToSessions !== "function";
      closeSession.hidden = sessionClosed || typeof ctx.closeSession !== "function";
      if (closedLiveSession) {
        lastRosterSignature = "";
        ui.piPicker.hidden = prepare.hidden = giveLocation.hidden = ignoreLocation.hidden = play.hidden = close.hidden = true;
        showStage(ui, "Session closed"); setText(ui.detail, ""); ui.detail.hidden = true;
        setText(ui.result, ""); setText(counts, "");
        roster.replaceChildren(); return;
      }
      if (!loaded) {
        ui.piPicker.hidden = prepare.hidden = giveLocation.hidden = ignoreLocation.hidden = play.hidden = close.hidden = true;
        showStage(ui, "Checking the round…", "loading");
        setText(ui.detail, ""); ui.detail.hidden = true;
        return;
      }
      const playback = round?.playback?.state || "unclaimed", ready = students.filter(user => user.ready).length;
      const soundEnabled = info.enabled && info.configured;
      const locationIgnored = Boolean(round?.location?.location_ignored);
      const multiPi = devices.length > 1;
      const targetDeviceId = resolvedDeviceId(devices);
      ui.piPicker.hidden = sessionClosed || !soundEnabled || !multiPi || Boolean(round && round.state === "closed");
      if (multiPi) {
        const piSig = devices.map(d => `${d.id}:${d.available ? 1 : 0}:${d.speaker_available ? 1 : 0}`).join(";");
        if (piSig !== lastPiSignature) {
          lastPiSignature = piSig;
          piSelect.replaceChildren(...devices.map(dev => {
            const opt = node("option", deviceLabel(dev));
            opt.value = dev.id;
            return opt;
          }));
        }
        piSelect.value = targetDeviceId;
        piSelect.disabled = actionBusy || ignoreLocationBusy || locationPostBusy || Boolean(round && playback !== "unclaimed");
      }
      const selectedDev = multiPi ? devices.find(d => d.id === targetDeviceId) : null;
      const targetAvailable = selectedDev ? selectedDev.available : info.runtime?.available;
      const targetSpeaker = selectedDev ? selectedDev.speaker_available : info.runtime?.speaker_available;
      prepare.hidden = sessionClosed || Boolean(round && round.state !== "closed"); prepare.disabled = actionBusy || !soundEnabled;
      giveLocation.hidden = !round || round.state === "closed" || playback !== "unclaimed" || sessionClosed || !soundEnabled;
      giveLocation.disabled = actionBusy || giveLocationBusy || ignoreLocationBusy;
      ignoreLocation.hidden = !round || round.state === "closed" || playback !== "unclaimed" || sessionClosed || !soundEnabled;
      ignoreLocation.disabled = actionBusy || giveLocationBusy || ignoreLocationBusy || locationIgnored;
      setText(ignoreLocation, locationIgnored ? "Location ignored" : "Ignore location");
      play.hidden = !round || round.state === "closed" || playback !== "unclaimed" || sessionClosed;
      play.disabled = actionBusy || ignoreLocationBusy || locationPostBusy || !soundEnabled || !targetAvailable || targetSpeaker === false || (round?.state === "prepared" && !ready);
      close.hidden = !round || round.state === "closed" || sessionClosed; close.disabled = actionBusy || ignoreLocationBusy || locationPostBusy;
      const states = { unclaimed: `${ready} of ${students.length} ready`, queued: "Waiting for playback…", playing: "Playing sound…",
        completed: "Sound finished", failed: "Playback failed", uncertain: "Playback unconfirmed" };
      const stage = sessionClosed ? "Session closed" : !soundEnabled ? "Sound attendance unavailable" :
        !round ? "No round prepared" : round.state === "closed" ? "Round closed" : states[playback] || "Checking the round…";
      showStage(ui, stage, !sessionClosed && ["queued", "playing"].includes(playback) ? "loading" : "");
      let detail = "";
      if (!sessionClosed && ["failed", "uncertain"].includes(playback)) detail = "Cancel this round before trying again.";
      else if (!play.hidden && play.disabled && !actionBusy && soundEnabled) {
        if (multiPi && selectedDev) {
          if (!targetAvailable) detail = `Classroom Pi "${selectedDev.id}" is offline.`;
          else if (targetSpeaker === false) detail = `No speaker detected on "${selectedDev.id}".`;
          else if (round?.state === "prepared" && !ready) detail = "Waiting for at least one ready student.";
        } else {
          if (!targetAvailable) detail = "Pi worker is offline.";
          else if (targetSpeaker === false) detail = "No Pi speaker detected.";
          else if (round?.state === "prepared" && !ready) detail = "Waiting for at least one ready student.";
        }
      }
      setText(ui.detail, detail); ui.detail.hidden = !detail;
      const totals = attendance?.counts;
      setText(counts, totals ? `${totals.present} present · ${totals.absent} absent · ${totals.pending} pending · ${totals.review_required} need review · ${totals.not_submitted} unchecked` : "");
      const rows = attendance?.students || students.map(user => ({ student_id: user.id, login_name: user.login_name, display_name: user.display_name, attendance: "not_submitted" }));
      const signature = `${sessionClosed ? 1 : 0}:${rows.map(user => {
        const live = students.find(value => value.id === user.student_id);
        const capture = live?.recording?.capture || (user.latest_capture_status ? { status: user.latest_capture_status } : null);
        const noSubmittedAudio = sessionClosed && user.submitted_capture_count === 0 && capture?.status !== "verified";
        const recordingLabel = noSubmittedAudio ? "—" : live?.ready && playback === "unclaimed" ? "Ready" :
          (capture || user.basis === "lecturer") ? description(capture, user) : live?.eligible ? "Recording" : sessionClosed ? "—" : "Waiting";
        const flagReason = user.attendance === "review_required" ? (user.latest_capture_reason || live?.recording?.capture?.result?.geofence_reason || "") : "";
        return `${user.student_id}:${user.display_name}:${user.login_name}:${recordingLabel}:${user.attendance}:${flagReason}:${user.basis}:${user.review_requested_at}:${user.review_resolved_at}:${user.review_reason}:${user.submitted_capture_count}:${user.attempt_count}:${user.armed_in_lesson}:${live?.ready}:${live?.eligible}`;
      }).join(";")}`;
      if (signature !== lastRosterSignature && Date.now() >= rosterScrollingUntil && !roster.matches?.(":active, :focus-within")) {
        lastRosterSignature = signature;
        const prevScroll = roster.scrollLeft || 0;
        const table = node("table"), head = node("thead"), tr = node("tr"), body = node("tbody");
        ["Student", "Recording", "Attendance", "Action"].forEach(label => tr.append(node("th", label))); head.append(tr); table.append(head);
        for (const user of rows) {
          const live = students.find(value => value.id === user.student_id), row = node("tr"), review = node("td");
          const capture = live?.recording?.capture || (user.latest_capture_status ? { status: user.latest_capture_status } : null);
          const noSubmittedAudio = sessionClosed && user.submitted_capture_count === 0 && capture?.status !== "verified";
          const recordingLabel = noSubmittedAudio ? "—" : live?.ready && playback === "unclaimed" ? "Ready" :
            (capture || user.basis === "lecturer") ? description(capture, user) : live?.eligible ? "Recording" : sessionClosed ? "—" : "Waiting";
          const status = node("td"), state = user.attendance || "not_submitted";
          status.append(node("span", attendanceLabels[state] || "Unchecked", `status attendance-state-${state}`));
          const flagReason = state === "review_required" ? (user.latest_capture_reason || live?.recording?.capture?.result?.geofence_reason || "") : "";
          if (flagReason) status.append(node("div", flagReason, "small-note capture-flag-note"));
          row.append(node("td", `${user.display_name} (${user.login_name})`), node("td", recordingLabel), status);
          const pendingReview = user.review_requested_at != null && user.review_resolved_at == null;
          const reviewActions = node("div", undefined, "review-actions");
          if (pendingReview) reviewActions.append(node("span", "Pending request", "status attendance-review-badge"));
          reviewActions.append(button("Review", () => ctx.reviewStudent(lesson.id, user.student_id, poll, user, live), pendingReview ? "primary" : "secondary"));
          review.append(reviewActions);
          row.append(review); body.append(row);
        }
        table.append(body); roster.replaceChildren(rows.length ? table : node("p", "No students are on the class roster.", "muted"));
        if (prevScroll) roster.scrollLeft = prevScroll;
      }
    }
    async function changeDevice() {
      const devices = Array.isArray(info.runtime?.devices) ? info.runtime.devices : [];
      const nextId = piSelect.value;
      if (!active() || !devices.some(d => d.id === nextId)) return;
      selectedDeviceId = nextId;
      if (!round || round.state === "closed" || round.playback?.state !== "unclaimed") { show(); return; }
      if (actionBusy || ignoreLocationBusy || locationPostBusy || round.device_id === nextId) { show(); return; }
      mutationVersion += 1; actionBusy = true; show();
      try {
        const data = await ctx.request(`/api/v2/lecturer/rounds/${round.id}/device`, "POST", { device_id: nextId });
        mutationVersion += 1;
        if (active() && data?.round) { round = tracker.update(data.round); await poll(); }
      } catch (error) {
        if (active()) ctx.notify(error.message, "error");
      } finally {
        actionBusy = false; if (active()) show();
      }
    }
    async function prepareRound() {
      if (!active() || actionBusy) return;
      mutationVersion += 1; actionBusy = true; show();
      try {
        const devices = Array.isArray(info.runtime?.devices) ? info.runtime.devices : [];
        const payload = devices.length > 1 && selectedDeviceId ? { device_id: selectedDeviceId } : {};
        const data = await ctx.request(`/api/v2/lecturer/lessons/${lesson.id}/rounds`, "POST", payload);
        mutationVersion += 1;
        if (active()) { round = tracker.update(data.round); await poll(); }
      } catch (error) {
        if (active()) ctx.notify(error.message, "error");
      } finally {
        actionBusy = false; if (active()) show();
      }
    }
    async function shareLocation() {
      if (!active() || actionBusy || giveLocationBusy || ignoreLocationBusy || !round || round.state === "closed" || round.playback?.state !== "unclaimed") return;
      const targetRoundId = round.id;
      giveLocationBusy = true; show();
      try {
        const location = await readLocation();
        if (!active() || actionBusy || ignoreLocationBusy || !round || round.id !== targetRoundId || round.state === "closed" || round.playback?.state !== "unclaimed") return;
        locationPostBusy = true; mutationVersion += 1; show();
        const data = await ctx.request(`/api/v2/lecturer/rounds/${targetRoundId}/location`, "POST", { location });
        mutationVersion += 1;
        if (active()) {
          round = tracker.update(data.round);
          await poll();
        }
      } catch (error) {
        if (active()) ctx.notify(error.message, "error");
      } finally {
        locationPostBusy = false; giveLocationBusy = false; if (active()) show();
      }
    }
    async function disableLocation() {
      if (!active() || actionBusy || giveLocationBusy || ignoreLocationBusy || !round || round.state === "closed" || round.playback?.state !== "unclaimed" || round.location?.location_ignored) return;
      const targetRoundId = round.id;
      ignoreLocationBusy = true; mutationVersion += 1; show();
      try {
        const data = await ctx.request(`/api/v2/lecturer/rounds/${targetRoundId}/location/ignore`, "POST", {});
        mutationVersion += 1;
        if (active()) {
          round = tracker.update(data.round);
          await poll();
        }
      } catch (error) {
        if (active()) ctx.notify(error.message, "error");
      } finally {
        ignoreLocationBusy = false; if (active()) show();
      }
    }
    async function playOnce() {
      if (!active() || actionBusy || ignoreLocationBusy || locationPostBusy || !round || round.playback.state !== "unclaimed") return; mutationVersion += 1; actionBusy = true; show();
      try {
        // Admission and Pi dispatch are one server command. Leaving the view
        // after it is accepted cannot suppress a separate playback request.
        const devices = Array.isArray(info.runtime?.devices) ? info.runtime.devices : [];
        const targetId = devices.length > 1 ? resolvedDeviceId(devices) : "";
        const payload = targetId ? { device_id: targetId } : {};
        const data = await ctx.request(`/api/v2/lecturer/rounds/${round.id}/play-on-hub`, "POST", payload, { keepalive: true });
        mutationVersion += 1;
        if (!active()) return; round = tracker.update(data.round);
        ctx.notify("Playback requested.", "success");
      } catch (error) { if (active()) ctx.notify(`${error.message} The round status will update here. Do not restart the sound for this round.`, "error"); }
      finally { try { if (active()) await poll(); } finally { actionBusy = false; if (active()) show(); } }
    }
    async function closeRound() {
      if (!active() || !round || actionBusy || ignoreLocationBusy || locationPostBusy) return;
      mutationVersion += 1; actionBusy = true; show();
      try {
        const data = await ctx.request(`/api/v2/lecturer/rounds/${round.id}/close`, "POST", { reason: "Lecturer explicitly cancelled the V2 round; this is not normal playback completion" });
        mutationVersion += 1;
        if (active()) {
          if (data?.round) {
            round = tracker.update(data.round);
            if (round?.state === "closed") students = [];
          }
          await poll();
        }
      } catch (error) {
        if (active()) ctx.notify(error.message, "error");
      } finally {
        actionBusy = false; if (active()) show();
      }
    }
    async function exportCsv() { try { const bytes = await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance.csv`, "GET", undefined, { binary: true }); if (!active()) return; const url = URL.createObjectURL(new Blob([bytes], { type: "text/csv;charset=utf-8" })), link = node("a"); link.href = url; link.download = csvDownloadName(lesson); document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 60000); } catch (error) { if (active()) ctx.notify(error.message, "error"); } }
    async function poll() {
      if (!active() || pollBusy) return; pollBusy = true;
      const version = mutationVersion, valid = () => active() && version === mutationVersion;
      try {
        if (followCurrentSession) {
          const fresh = await ctx.request("/api/v2/info","GET",undefined,{timeoutMs:8000}); if (!valid()) return; info = fresh;
          const current = await ctx.request(`/api/v2/lecturer/lessons/${lesson.id}/round`, "GET", undefined, { timeoutMs: 8000 }); if (!valid()) return;
          const nextSession = refreshSessionContext(lesson, current);
          if (lesson.state === "closed") {
            closedLiveSession = true; loaded = true; students = []; attendance = null; show();
            if (nextSession && ctx.openSession) await ctx.openSession(nextSession);
            return;
          }
          round = tracker.update(current.round);
          if (!round) students = [];
          if (round) { const data = await ctx.request(`/api/v2/lecturer/rounds/${round.id}/readiness`, "GET", undefined, { timeoutMs: 8000 }); if (!valid()) return; round = tracker.update(data.round); students = data.students; }
        }
        const summary = await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance`, "GET", undefined, { timeoutMs: 8000 }); if (valid()) {
          if (summary.lesson?.id !== lesson.id) throw new Error("The attendance result belongs to a different session.");
          if (pollError) { pollError = false; ctx.notify(""); }
          loaded = true; attendance = summary; show();
        }
      } catch (error) { if (valid()) { loaded = true; pollError = true; ctx.notify(error.message, "error"); } } finally { pollBusy = false; }
    }
    const timer = setInterval(poll, 2000);
    ctx.dispose(() => { alive = false; clearInterval(timer); });
    show(); await poll(); if (active()) show();
  }

  globalThis.AttendanceRoundsV2 = { student, teacher,
    async clearAccount(accountId,sessionExpiry) { if (!accountId) return; cleanupGeneration += 1; busyAccounts.delete(accountId); await store.purge(record => record.accountId === accountId && (!sessionExpiry || record.sessionExpiry === sessionExpiry)); },
    async cleanupSession(accountId,sessionExpiry,now,isCurrent=()=>true) {
      const generation = ++cleanupGeneration;
      // Another tab can have a valid retained file. Only explicit teardown may
      // delete that known session; stale bootstrap must not purge other users.
      await store.purge(record => generation === cleanupGeneration && isCurrent() &&
        (record.sessionExpiry <= now || (record.uploadDeadline && record.uploadDeadline <= now) ||
         (accountId && record.accountId === accountId && record.sessionExpiry < sessionExpiry)));
    },
    async hasPendingWork(accountId) { return Boolean(accountId) && (busyAccounts.has(accountId) || (await store.list()).some(record => record.accountId === accountId)); } };
})();
