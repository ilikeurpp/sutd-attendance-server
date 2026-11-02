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
  function description(capture) {
    if (!capture) return "No recording submitted.";
    if (capture.manual_decision) return capture.manual_decision.present ? "Marked present by lecturer review." : "Marked absent by lecturer review.";
    return ({ reserved: "Getting ready; no recording sent yet.", queued: "Recording received; waiting for the result.", processing: "Checking your recording…",
      verified: "The lesson sound was recognised.", not_verified: "The recording could not be verified. Ask your lecturer for review.", incomplete: "The full lesson sound was not recognised. Ask your lecturer for review.",
      manual_help: "Your lecturer needs to review this recording." })[capture.status] || "Waiting for the recording result.";
  }
  function shell(ctx, lesson, student) {
    const header = node("div", undefined, "section-heading"), text = node("div");
    text.append(node("h2", lesson.title), node("p", "Attendance sound")); header.append(text);
    const panel = node("div", undefined, "panel capture-panel capture-v2"), stage = node("strong", "Checking the round…", "capture-stage"), detail = node("p", "", "muted"), result = node("p", "", "capture-result");
    stage.setAttribute("role", "status"); stage.setAttribute("aria-live", "polite"); result.setAttribute("role", "status");
    const disclosure = node("p", student ? "Your microphone records all sound while you wait, including conversations and background noise. The full recording is saved on this browser and sent to the attendance server after playback finishes. Waiting can last up to five minutes; recording stops within 5 minutes 30 seconds. Keep this page open and visible. Cancel stops the microphone and deletes the saved recording." : "Students' phones record all sound while waiting, then send the full recording for attendance checking. Students can wait up to five minutes. Wait for the intended students to show Ready before playing the sound once. Phones keep recording for a final half-second after playback finishes, then stop. Ask students to keep this page open and visible.", "recording-disclosure");
    const controls = node("div", undefined, "actions"), progress = node("progress"), progressLabel = node("p", "", "recording-progress-label");
    progress.max = 330; progress.value = 0; progress.setAttribute("aria-label", student ? "Recording duration or upload progress" : "Ready participants");
    panel.append(disclosure, stage, detail, progress, progressLabel, controls, result); ctx.host.replaceChildren(header, panel);
    return { panel, stage, detail, controls, result, progress, progressLabel };
  }
  function configured(ui, info) {
    if (info.enabled && info.configured) return true;
    ui.stage.textContent = "Sound attendance is unavailable";
    ui.detail.textContent = "Ask your lecturer for help or manual attendance review.";
    ui.progress.hidden = true; return false;
  }

  async function student(ctx, lesson, info) {
    const ui = shell(ctx, lesson, true), accountId = ctx.account().id, sessionExpiry = ctx.sessionExpiresAt(), tabId = E.id(), tracker = new E.RoundTracker();
    if (!configured(ui, info)) {
      try { const data = await ctx.request(`/api/lessons/${lesson.id}/attendance`); if (ctx.current() && data.attendance) ui.result.textContent = `Lesson attendance: ${data.attendance.attendance.replaceAll("_", " ")}. ${data.attendance.manual_reason || ""}`; }
      catch (error) { if (ctx.current()) ctx.notify(error.message,"error"); }
      return;
    }
    let alive = true, round = null, recording = null, local = null, mic = null, timeline = null, phase = "idle", pollBusy = false, actionBusy = false;
    let finishFrame = null, stopFrame = null, readyTask = null, lastReady = -1, lastReadyAttempt = -Infinity, captureEpoch = 0, serverOffset = info.server_time - Date.now() / 1000;
    let deadlineTimer = null, heartbeat = null, uploadAbort = null, attendance = null;
    const active = () => alive && ctx.current() && ctx.account()?.id === accountId && ctx.sessionExpiresAt() === sessionExpiry;
    const start = button("Start recording", startRecording, "primary"), send = button("Send / retry recording", () => sendRecording(false), "primary"), discard = button("Cancel and delete recording", () => cancelRecording("Student cancelled and discarded the recording"), "secondary danger");
    const stop = button("Stop and save for later", () => freezeRecording("stopped_early", false));
    ui.controls.append(start, stop, send, discard);
    const now = () => Date.now() / 1000 + serverOffset;
    const syncTime = data => { if (Number.isFinite(data.server_time)) serverOffset = data.server_time - Date.now() / 1000; };
    const hasFile = () => Boolean(local?.manifest);
    function show() {
      if (!active()) return;
      const capturing = Boolean(mic), pending = Boolean(local && !accepted(recording));
      start.hidden = !round || round.state !== "prepared" || capturing || actionBusy || (pending && local?.state !== "reserving") || accepted(recording) || lesson.state === "closed";
      if (recording && (!local || local.id !== recording.id)) start.hidden = true;
      if (local && local.ownerTab !== tabId && !local.manifest) start.hidden = true;
      start.textContent = local?.state === "reserving" ? "Retry recording setup" : "Start recording";
      start.disabled = ctx.remaining() < info.limits.session_required_at_arm_seconds;
      stop.hidden = !capturing; discard.hidden = !local && !capturing;
      discard.disabled = phase === "discarding";
      send.hidden = !hasFile() || capturing || actionBusy || accepted(recording);
      send.disabled = round?.playback?.state !== "completed" || !Number.isFinite(round?.playback?.finished_at) || now() >= (recording?.upload_deadline ?? local?.uploadDeadline ?? 0);
      if (attendance && ["present", "absent"].includes(attendance.attendance) && !capturing) {
        ui.stage.textContent = `Lesson attendance: ${attendance.attendance}`;
        ui.result.textContent = attendance.manual_reason || "Attendance recorded.";
      } else {
        const messages = { reserving: "Getting your recording ready", permission: "Allow microphone access", recording: "Recording · keep this page open",
          tail: "Sound finished · recording the final half-second", freezing: "Recording stopped · saving your recording", uploading: "Recording stopped · sending your recording",
          retained: "Recording saved on this browser", hard_limit: "Recording time limit reached · sound completion was not confirmed in time",
          stopped_early: "Stopped early · recording saved on this browser", delivery_error: "Recording saved · choose Send to retry", discarding: "Stopping and deleting the recording" };
        ui.stage.textContent = messages[phase] || (accepted(recording) ? "Recording received · microphone stopped" : round?.state === "closed" ? "Attendance round closed" : recording && !local ? "This round already has a recording · ask your lecturer for help" : round?.state === "started" ? "The attendance round has started" : round ? "Ready to record · start before the sound plays" : "Waiting for your lecturer to prepare a round");
        ui.result.textContent = description(recording?.capture);
      }
      if (phase !== "uploading") {
        const samples = timeline?.total ?? local?.sampleCount ?? 0, rate = local?.sampleRate || recording?.sample_rate || 48000;
        ui.progress.max = 330; ui.progress.value = samples / rate;
        ui.progressLabel.textContent = samples ? `Recorded ${time(samples / rate)} / 05:30 · ${(samples * 2 / 1000000).toFixed(1)} MB saved` : "No audio recorded yet.";
      }
      if (ctx.remaining() < info.limits.session_required_at_arm_seconds && !pending && !capturing) ui.detail.textContent = "Renew your sign-in before starting; at least ten minutes must remain for recording and upload.";
      else if (capturing) ui.detail.textContent = "Keep this page open and visible until recording stops. Your recording stays on this browser while the microphone is on.";
      else if (hasFile() && !local.normalTail) ui.detail.textContent = "This recording stopped before the usual finish. It stays saved on this browser. You can send it once playback finishes; your lecturer may need to review it.";
      else if (hasFile()) ui.detail.textContent = "Your recording is saved on this browser. Send or retry uses the same recording. Keep this page open until it is received.";
      else if (local && local.ownerTab !== tabId) ui.detail.textContent = "Your recording is open in another tab or was interrupted. Return to that tab, or cancel it and ask your lecturer for a fresh round.";
      else if (recording && !local && !accepted(recording)) ui.detail.textContent = "This round cannot accept a replacement recording. Ask your lecturer for a fresh round or manual attendance review.";
      else ui.detail.textContent = lesson.state === "closed" ? "This lesson is closed. Your attendance remains available." : "Start recording before your lecturer plays the sound. Cancel deletes your recording without marking attendance.";
    }
    function clearCaptureTimers() { clearTimeout(deadlineTimer); clearInterval(heartbeat); deadlineTimer = heartbeat = null; }
    function physicalStop() { mic?.stop(); mic = null; clearCaptureTimers(); }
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
      if (mic && round?.playback?.state === "completed" && Number.isFinite(round.playback.finished_at) && finishFrame === null) {
        finishFrame = timeline.total; stopFrame = finishFrame + Math.ceil(local.sampleRate * info.limits.tail_seconds); phase = "tail"; show();
      }
    }
    async function acknowledgeReady() {
      if (!active() || !mic || !timeline || timeline.total < 256 || readyTask || timeline.total <= lastReady || performance.now() - lastReadyAttempt < 4500) return;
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
        phase = normalTail ? "retained" : reason; busyAccounts.add(accountId); actionBusy = false; show();
        if (normalTail && document.visibilityState !== "hidden") await sendRecording(true);
      } catch (error) { if (active() && epoch === captureEpoch) fault(error); }
      finally { if (epoch === captureEpoch) { actionBusy = false; if (active()) show(); } }
    }
    async function startRecording() {
      if (!active() || mic || actionBusy || round?.state !== "prepared" || ctx.remaining() < info.limits.session_required_at_arm_seconds) return;
      const epoch = ++captureEpoch;
      actionBusy = true; phase = "reserving"; finishFrame = stopFrame = null; lastReady = -1; lastReadyAttempt = -Infinity;
      const rid = local?.id || E.id(), roundId = round.id;
      const owned = new E.WholeMicrophone((samples, frameStart) => {
        if (!active() || mic !== owned) { owned.stop(); timeline?.cancel().catch(() => {}); return; }
        const state = timeline.push(samples, frameStart);
        if (stopFrame !== null && state.total >= stopFrame) { freezeRecording("playback_completed", true); return; }
        if (state.hardLimit) { freezeRecording("hard_limit", false); return; }
        if (lastReady < 0) acknowledgeReady();
      }, fault);
      mic = owned; show();
      try {
        const rate = await owned.prepare(); if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); return; }
        await store.capacity(rate); if (!active() || epoch !== captureEpoch || mic !== owned) return;
        local = { id: rid, accountId, roundId, lessonId: lesson.id, sampleRate: rate, sessionExpiry, ownerTab: tabId,
          state: "reserving", sampleCount: 0, chunkCount: 0, createdAt: Date.now(), updatedAt: Date.now() };
        const winner = await store.create(local);
        if (!active() || epoch !== captureEpoch || mic !== owned) { if (winner.ownerTab === tabId) await store.remove(winner.id); return; }
        if (winner.ownerTab !== tabId && ["recording", "reserving"].includes(winner.state)) throw new Error("A recording for this round already belongs to another tab. Use that tab or discard it there.");
        if (winner.manifest) { local = winner; physicalStop(); phase = "retained"; return; }
        local = winner; busyAccounts.add(accountId);
        const data = await ctx.request(`/api/v2/rounds/${roundId}/recordings`, "POST", { recording_id: winner.id, sample_rate: rate, max_seconds: 330 });
        if (!active() || epoch !== captureEpoch || mic !== owned) return; syncTime(data); recording = data.recording;
        local = await store.update(winner.id, { state: "recording", sampleRate: rate, uploadDeadline: recording.upload_deadline, recordingDeadline: recording.recording_deadline, updatedAt: Date.now() });
        if (!active() || epoch !== captureEpoch || mic !== owned || !local) return;
        timeline = new E.WholeTimeline(store, local, fault); phase = "permission"; show();
        deadlineTimer = setTimeout(() => {
          if (!active() || epoch !== captureEpoch || mic !== owned) return;
          actionBusy = false;
          if (timeline.total) freezeRecording("hard_limit",false);
          else { ctx.notify("No microphone audio arrived before the recording time limit. Ask your lecturer for help or manual attendance review.","error"); cancelRecording("Recording deadline ended before microphone frames arrived").catch(() => {}); }
        },Math.max(0,(recording.recording_deadline-now())*1000));
        if (recording.recording_deadline <= now()) throw new Error("The microphone setup exceeded the recording deadline.");
        await owned.start(); if (!active() || epoch !== captureEpoch || mic !== owned) { owned.stop(); return; }
        actionBusy = false; phase = "recording";
        heartbeat = setInterval(acknowledgeReady, 5000); show();
      } catch (error) {
        if (epoch !== captureEpoch || !active()) { owned.stop(); return; }
        physicalStop(); if (timeline?.total) { await timeline.cancel().catch(() => {}); local = null; timeline = null; busyAccounts.delete(accountId); }
        else if (local) { local = await store.update(local.id, { state: "reserving", updatedAt: Date.now() }); }
        if (active()) { phase = "idle"; ctx.notify(`${error.message} The microphone is off. Retry recording setup or ask your lecturer for help.`, "error"); }
      } finally { if (epoch === captureEpoch) { actionBusy = false; if (active()) show(); } }
    }
    async function sendRecording(automatic) {
      if (!active() || !hasFile() || mic || actionBusy || document.visibilityState === "hidden") return;
      if (automatic && !local.normalTail) return;
      if (round?.playback?.state !== "completed" || !Number.isFinite(round.playback.finished_at)) { ctx.notify("Wait until the classroom sound has finished before sending. Your recording is still saved on this browser.", "error"); return; }
      const epoch = captureEpoch, controller = new AbortController();
      actionBusy = true; phase = "uploading"; uploadAbort = controller; show();
      try {
        const uploading = new E.SequentialUpload(store, { ...ctx, current: () => active() && epoch === captureEpoch && document.visibilityState !== "hidden" && !controller.signal.aborted,
          request: (path, method, body, options = {}) => ctx.request(path, method, body, { ...options, signal: controller.signal }) }, local,
          (sent, total, label) => { if (active()) { ui.progress.max = total; ui.progress.value = sent; ui.progressLabel.textContent = `Sending recording · ${(sent / 1000000).toFixed(1)} / ${(total / 1000000).toFixed(1)} MB`; } });
        const data = await uploading.run(round); if (!active() || epoch !== captureEpoch) return;
        recording = data.recording; await store.remove(local.id); local = null; timeline = null; busyAccounts.delete(accountId); phase = "idle";
        ctx.notify("Your recording was received. The result will appear here; you do not need to record again.", "success");
      } catch (error) {
        if (active() && epoch === captureEpoch) { phase = "delivery_error"; ctx.notify(`${error.message} Your recording is still saved on this browser. Choose Send / retry recording to try sending it again.`, "error"); }
      } finally { if (uploadAbort === controller) uploadAbort = null; if (epoch === captureEpoch) { actionBusy = false; if (active()) show(); } }
    }
    async function loadLocal() {
      await store.purge(record => active() && record.accountId === accountId && (record.sessionExpiry < sessionExpiry || record.sessionExpiry <= now() || (record.uploadDeadline && record.uploadDeadline <= now())));
      if (!active() || !round) return;
      local = await store.find(accountId, round.id); if (!active()) return;
      if (local) {
        if (local.manifest) { phase = local.stopReason === "hard_limit" ? "hard_limit" : local.normalTail ? "retained" : "stopped_early"; busyAccounts.add(accountId); }
        else if (local.state === "recording") { phase = "idle"; ui.detail.textContent = "Your recording is open in another tab or was interrupted. Cancel it before asking your lecturer for a fresh round."; }
      }
    }
    async function poll() {
      if (!active() || pollBusy) return; pollBusy = true;
      const epoch = captureEpoch;
      try {
        const data = await ctx.request(`/api/v2/lessons/${lesson.id}/round`, "GET", undefined, { timeoutMs: 8000 }); if (!active() || epoch !== captureEpoch) return; syncTime(data);
        if (round && round.id !== data.round?.id && local) await cancelRecording("Round changed; previous recording discarded");
        if (!active()) return;
        applyRound(data.round);
        if (round !== data.round) return;
        recording = data.recording;
        if (local && recording?.id === local.id && accepted(recording)) { captureEpoch += 1; physicalStop(); uploadAbort?.abort(); await store.remove(local.id); local = null; timeline = null; busyAccounts.delete(accountId); phase = "idle"; actionBusy = false; }
        if (mic && (round?.state === "closed" || (round?.state === "started" && !data.readiness?.eligible) || ["failed", "uncertain"].includes(round?.playback?.state))) await cancelRecording("Round cancelled, playback failed, or recording was not admitted");
        if (!local && round && !accepted(recording)) await loadLocal();
        if (local && ["cancelled", "expired"].includes(recording?.state)) await cancelRecording("Recording was cancelled or expired", false);
        if (local && now() >= (recording?.upload_deadline ?? local.uploadDeadline ?? Infinity) && !mic) { await cancelRecording("The upload deadline ended", false); ctx.notify("Time to send this recording has ended. The saved copy was deleted; ask your lecturer for attendance review.", "error"); }
        const summary = await ctx.request(`/api/lessons/${lesson.id}/attendance`,"GET",undefined,{timeoutMs:8000}); if (!active()) return; attendance = summary.attendance;
        show();
      } catch (error) { if (active()) ctx.notify(`${error.message} We could not check whether the sound has finished yet. Keep this page open.`, "error"); }
      finally { pollBusy = false; }
    }
    const visibility = () => {
      if (document.visibilityState === "hidden") {
        if (mic) { cancelRecording("Recording discarded when page left the foreground").catch(() => {}); ctx.notify("Recording stopped and was deleted because this page was hidden. Ask your lecturer for another round.", "error"); }
        else if (uploadAbort) { uploadAbort.abort(); phase = "delivery_error"; }
      } else { poll(); show(); }
    };
    document.addEventListener("visibilitychange", visibility);
    const pollTimer = setInterval(poll, 2000), displayTimer = setInterval(show, 1000);
    ctx.dispose(reason => {
      physicalStop(); uploadAbort?.abort();
      if (local && !local.manifest && local.ownerTab === tabId && ctx.current()) ctx.request(`/api/v2/recordings/${local.id}/cancel`,"POST",{reason:"Recording page ended before a complete local file was retained"},{timeoutMs:8000}).catch(() => {});
      alive = false; captureEpoch += 1; clearInterval(pollTimer); clearInterval(displayTimer); document.removeEventListener("visibilitychange", visibility);
      if (timeline && !local?.manifest) timeline.cancel().catch(() => {});
      else if (["session-ended", "session-renewal"].includes(reason) && local) store.remove(local.id).catch(() => {});
      busyAccounts.delete(accountId);
    });
    await poll(); if (active()) show();
  }

  async function teacher(ctx, lesson, info) {
    const ui = shell(ctx, lesson, false), accountId = ctx.account().id, tracker = new E.RoundTracker();
    if (!configured(ui, info)) return;
    let alive = true, round = null, students = [], attendance = null, pollBusy = false, actionBusy = false, mutationVersion = 0;
    const active = () => alive && ctx.current() && ctx.account()?.id === accountId;
    const prepare = button("Prepare attendance round", prepareRound, "primary"), play = button("Start ready students and play sound", playOnce, "primary"), close = button("Cancel attendance round", closeRound, "secondary danger"), csv = button("Export attendance CSV", exportCsv);
    const roster = node("div", undefined, "table-wrap capture-roster"); ui.controls.append(prepare, play, close, csv); ui.panel.append(roster); ui.progress.hidden = true;
    function show() {
      if (!active()) return;
      const playback = round?.playback?.state || "unclaimed", ready = students.filter(user => user.ready).length;
      prepare.hidden = lesson.state !== "open" || Boolean(round && round.state !== "closed"); prepare.disabled = actionBusy || !info.configured;
      play.hidden = !round || round.state === "closed" || playback !== "unclaimed" || lesson.state !== "open";
      play.textContent = round?.state === "started" ? "Play sound once" : "Start ready students and play sound";
      play.disabled = actionBusy || !info.configured || !info.runtime?.available || (round?.state === "prepared" && !ready);
      close.hidden = !round || round.state === "closed"; close.disabled = actionBusy;
      const states = { unclaimed: `${ready} student${ready === 1 ? "" : "s"} ready · sound not played`, queued: "Waiting for the classroom sound to play", playing: "Classroom sound is playing", completed: "Sound finished · phones are finishing and sending their recordings", failed: "Sound could not play · cancel this round and try a fresh round", uncertain: "Playback could not be confirmed · cancel this round before trying a fresh round" };
      ui.stage.textContent = !round ? "Prepare attendance round" : round.state === "closed" ? "Attendance round closed" : states[playback] || "Checking the classroom sound";
      ui.detail.textContent = "Start when the intended students show Ready. You can review attendance for students who are absent or unable to record. Phones stop automatically after the sound finishes; use Cancel only to abandon this round.";
      ui.progressLabel.textContent = info.runtime?.available ? "The classroom audio system is connected. Check that students can hear the speaker." : "The classroom audio system is offline. Sound attendance cannot start. Check the classroom hub or review attendance manually.";
      const rows = attendance?.students || students.map(user => ({ student_id: user.id, login_name: user.login_name, display_name: user.display_name, attendance: "not_submitted" }));
      const table = node("table"), head = node("thead"), tr = node("tr"), body = node("tbody");
      ["Student", "Readiness", "Recording / result", "Attendance", "Review"].forEach(label => tr.append(node("th", label))); head.append(tr); table.append(head);
      for (const user of rows) {
        const live = students.find(value => value.id === user.student_id), row = node("tr"), review = node("td");
        row.append(node("td", `${user.display_name} (${user.login_name})`), node("td", live?.ready ? "Recording · Ready" : live?.eligible ? "Taking part" : "Not ready"),
          node("td", live?.recording ? description(live.recording.capture) : "No recording submitted"), node("td", (user.attendance || "not_submitted").replaceAll("_", " ")));
        review.append(button("Review attendance", () => ctx.reviewStudent(lesson.id, user.student_id, poll))); row.append(review); body.append(row);
      }
      table.append(body); roster.replaceChildren(rows.length ? table : node("p", "No students are on the class roster.", "muted"));
    }
    async function prepareRound() { if (!active() || actionBusy) return; mutationVersion += 1; actionBusy = true; show(); try { const data = await ctx.request(`/api/v2/lecturer/lessons/${lesson.id}/rounds`, "POST", {}); if (active()) { round = tracker.update(data.round); await poll(); } } catch (error) { if (active()) ctx.notify(error.message, "error"); } finally { actionBusy = false; if (active()) show(); } }
    async function playOnce() {
      if (!active() || actionBusy || !round || round.playback.state !== "unclaimed") return; mutationVersion += 1; actionBusy = true; show();
      try {
        if (round.state === "prepared") { const data = await ctx.request(`/api/v2/lecturer/rounds/${round.id}/start`, "POST", {}); if (!active()) return; round = tracker.update(data.round); }
        if (!active() || round.playback.state !== "unclaimed") return;
        const data = await ctx.request(`/api/v2/lecturer/rounds/${round.id}/play-on-hub`, "POST", {}); if (!active()) return; round = tracker.update(data.round);
        ctx.notify("The classroom hub has been asked to play the sound once. Keep this page open; phones stop after playback finishes.", "success");
      } catch (error) { if (active()) ctx.notify(`${error.message} The round status will update here. Do not restart the sound for this round.`, "error"); }
      finally { actionBusy = false; if (active()) { await poll(); show(); } }
    }
    async function closeRound() { if (!active() || !round || actionBusy) return; mutationVersion += 1; actionBusy = true; show(); try { await ctx.request(`/api/v2/lecturer/rounds/${round.id}/close`, "POST", { reason: "Lecturer explicitly cancelled the V2 round; this is not normal playback completion" }); if (active()) await poll(); } catch (error) { if (active()) ctx.notify(error.message, "error"); } finally { actionBusy = false; if (active()) show(); } }
    async function exportCsv() { try { const bytes = await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance.csv`, "GET", undefined, { binary: true }); if (!active()) return; const url = URL.createObjectURL(new Blob([bytes], { type: "text/csv;charset=utf-8" })), link = node("a"); link.href = url; link.download = "attendance.csv"; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); } catch (error) { if (active()) ctx.notify(error.message, "error"); } }
    async function poll() {
      if (!active() || pollBusy) return; pollBusy = true;
      const version = mutationVersion, valid = () => active() && version === mutationVersion;
      try {
        const fresh = await ctx.request("/api/v2/info","GET",undefined,{timeoutMs:8000}); if (!valid()) return; info = fresh;
        const current = await ctx.request(`/api/v2/lecturer/lessons/${lesson.id}/round`, "GET", undefined, { timeoutMs: 8000 }); if (!valid()) return; round = tracker.update(current.round);
        if (round) { const data = await ctx.request(`/api/v2/lecturer/rounds/${round.id}/readiness`, "GET", undefined, { timeoutMs: 8000 }); if (!valid()) return; round = tracker.update(data.round); students = data.students; }
        const summary = await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance`, "GET", undefined, { timeoutMs: 8000 }); if (valid()) { attendance = summary; show(); }
      } catch (error) { if (valid()) ctx.notify(error.message, "error"); } finally { pollBusy = false; }
    }
    const timer = setInterval(poll, 2000); ctx.dispose(() => { alive = false; clearInterval(timer); }); await poll(); if (active()) show();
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
