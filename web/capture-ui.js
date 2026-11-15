"use strict";
(() => {
  const attendanceLabels = { not_submitted: "Unchecked", pending: "Pending", review_required: "Needs review", present: "Present", absent: "Absent" };
  const recordingLabels = { reserved: "Waiting for audio", queued: "Received", processing: "Verifying…", verified: "Verified", not_verified: "Needs review", incomplete: "Incomplete", manual_help: "Needs review" };
  const sessionDate = new Intl.DateTimeFormat("en-SG", { timeZone: "Asia/Singapore", dateStyle: "medium", timeStyle: "short" });
  const node = (tag,text,className) => { const el=document.createElement(tag); if(text!==undefined)el.textContent=text; if(className)el.className=className; return el; };
  const button = (text,callback,style="secondary") => { const el=node("button",text,style); el.type="button"; el.addEventListener("click",callback); return el; };
  function refreshSessionContext(lesson, data) {
    const fresh = data.lesson;
    const next = data.next_lesson;
    if (fresh && (fresh.id !== lesson.id || fresh.class_id !== lesson.class_id)) {
      throw new Error("The session changed unexpectedly. Open your class again.");
    }
    if (data.round && data.round.lesson_id !== lesson.id) {
      throw new Error("The sound belongs to a different session. Open your class again.");
    }
    if (next && (!fresh || fresh.state !== "closed" || next.id === lesson.id || next.class_id !== lesson.class_id || next.state !== "open")) {
      throw new Error("The next session could not be confirmed. Open your class again.");
    }
    if (fresh) lesson.state = fresh.state;
    return next || null;
  }

  async function findSuccessor(ctx, lesson, captureEnabled, teacher) {
    if (captureEnabled) {
      const prefix = teacher ? "/api/lecturer" : "/api";
      const data = await ctx.request(`${prefix}/lessons/${lesson.id}/round`);
      return ctx.current() ? refreshSessionContext(lesson, data) : null;
    }
    const path = teacher ? "/api/lecturer/lessons" : "/api/me/lessons";
    const data = await ctx.request(path);
    if (!ctx.current()) return null;
    const candidates = data.lessons.filter(item => item.id !== lesson.id && item.class_id === lesson.class_id && item.state === "open");
    return candidates.length === 1 ? candidates[0] : null;
  }

  function describe(capture, user) {
    if (!capture) return user?.basis === "lecturer" ? "Reviewed" : "—";
    if (capture.manual_decision || user?.basis === "lecturer") return "Reviewed";
    return recordingLabels[capture.status] || "Needs review";
  }
  function csvDownloadName(lesson) {
    const slug = String(lesson?.class_name || lesson?.title || "session").trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 32) || "session";
    const parts = Number.isFinite(lesson?.created_at)
      ? new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Singapore", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).formatToParts(lesson.created_at * 1000)
      : [];
    const get = type => parts.find(p => p.type === type)?.value || "";
    const stamp = get("year") ? `${get("year")}-${get("month")}-${get("day")}-${get("hour")}${get("minute")}` : "session";
    return `attendance-${slug}-${stamp}.csv`;
  }
  function shell(ctx,lesson,student) {
    const heading=node("div",undefined,"section-heading"),text=node("div"),badges=node("div",undefined,"capture-heading-badges");
    const titleText = lesson.title || lesson.class_name || "Session";
    const showClassMeta = lesson.class_name && lesson.class_name.trim().toLowerCase() !== titleText.trim().toLowerCase();
    const metadata = [showClassMeta ? lesson.class_name : "", Number.isFinite(lesson.created_at) ? sessionDate.format(lesson.created_at * 1000) : ""].filter(Boolean);
    text.append(node("h2",titleText));
    if (metadata.length) text.append(node("p",metadata.join(" · "),"capture-heading-meta"));
    const session = node("span"), hub = node("span");
    badges.append(session, hub); heading.append(text, badges);
    const panel=node("div",undefined,"panel capture-panel"),stage=node("strong","Loading…","capture-stage"),detail=node("p","","muted"),controls=node("div",undefined,"actions"),result=node("p","","capture-result");
    const stageRow=node("div",undefined,"capture-stage-row"),icon=node("span",undefined,"capture-state-icon"),title=node("div",undefined,"section-heading");
    const attendance=node("span","Unchecked","status");
    icon.setAttribute("aria-hidden","true");icon.hidden=true;
    stage.setAttribute("role","status");stage.setAttribute("aria-live","polite");result.setAttribute("role","status");
    title.append(node("h3",student?"Attendance":"Attendance round"));
    if (student) title.append(attendance);
    stageRow.append(icon,stage);
    panel.append(title,stageRow,detail,controls,result);ctx.host.replaceChildren(heading,panel);
    return {panel,stage,detail,controls,result,session,hub,icon,attendance};
  }
  function showHeader(ui, lesson, info) {
    const closed = lesson.state === "closed";
    ui.session.textContent = closed ? "Closed" : "Open";
    ui.session.className = `status capture-${closed ? "closed" : "open"}`;
    const available = info.runtime?.available === true;
    ui.hub.hidden = !info.capture_enabled;
    // V1 reports verification readiness independently from speaker readiness.
    ui.hub.textContent = available ? "Verification online" : "Verification offline";
    ui.hub.className = `status capture-hub-${available ? "online" : "offline"}`;
  }
  function showStage(ui, label, detail="", icon="") {
    if (ui.stage.textContent !== label) ui.stage.textContent = label;
    ui.detail.textContent = detail;
    ui.detail.hidden = !detail;
    ui.icon.hidden = !icon;
    ui.icon.className = icon ? `capture-state-icon capture-state-${icon}` : "capture-state-icon";
  }
  async function student(ctx,lesson) {
    const ui=shell(ctx,lesson,true),accountId=ctx.account().id;
    const followCurrentSession = lesson.state === "open";
    let alive=true,round=null,capture=null,attendance=null,microphone=null,sealed=null,pollBusy=false,phase="idle",pollError=false;
    let wakeLock = null;
    async function acquireWakeLock() {
      try {
        if ("wakeLock" in navigator && !wakeLock) {
          const lock = await navigator.wakeLock.request("screen");
          if (!active() || !microphone) {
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
    let closedLiveSession = false;
    const info=await ctx.request("/api/capture/info");if(!ctx.current())return;
    const active=()=>alive && ctx.current() && ctx.account()?.id===accountId;
    const listen=button("Start recording",startListening,"primary"),cancel=button("Cancel and delete",()=>stopListening(true),"secondary danger"),retry=button("Retry sending",sendSealed,"primary"),help=button("Ask for review",requestHelp);
    const back = button("Back to my classes", () => ctx.backToSessions?.());
    ui.controls.append(listen,cancel,retry,help);
    if (ctx.backToSessions) ui.controls.append(back);
    function discard(){if(sealed)new Uint8Array(sealed.bytes).fill(0);sealed=null;}
    function show(){
      if(!active())return;
      showHeader(ui, lesson, info);
      ui.attendance.textContent = attendanceLabels[attendance?.attendance] || "Unchecked";
      ui.attendance.className = `status attendance-state-${attendance?.attendance || "not_submitted"}`;
      back.hidden = Boolean(microphone || (sealed && phase !== "delivery_error") || ["permission", "listening", "retaining", "sending"].includes(phase)) || typeof ctx.backToSessions !== "function";
      if (closedLiveSession) {
        for (const control of [listen, cancel, retry, help]) control.hidden = true;
        showStage(ui, "Session closed", "Waiting for the next session.");
        ui.result.textContent = "";
        return;
      }
      if(attendance && ["present","absent"].includes(attendance.attendance)){
        listen.hidden=true;cancel.hidden=!microphone;retry.hidden=true;help.hidden=true;
        const present = attendance.attendance === "present";
        showStage(ui, present ? "Complete" : "Absent", present ? "Attendance recorded" : "", present ? "complete" : "");
        ui.result.textContent=attendance.manual_reason === "--" ? "" : attendance.manual_reason || "";return;
      }
      if(lesson.state==="closed"){
        listen.hidden=true;cancel.hidden=!microphone;retry.hidden=true;help.hidden=true;
        const closedLabel = attendance?.attendance === "review_required" ? "Needs review" : attendance?.attendance === "pending" ? "Pending" : "Session closed";
        showStage(ui, closedLabel);
        ui.result.textContent=attendance?.manual_reason === "--" ? "" : attendance?.manual_reason || "";return;
      }
      listen.hidden=Boolean(microphone || sealed || capture) || round?.state!=="prepared" || !info.capture_enabled;listen.disabled=ctx.remaining()<180;
      cancel.hidden=!microphone && !(sealed && phase === "delivery_error");retry.hidden=!sealed || phase==="sending" || (capture && capture.status!=="reserved");
      help.hidden=!round || Boolean(microphone) || phase==="sending" || capture?.status==="verified" || capture?.status==="manual_help" || Boolean(capture?.manual_decision);
      const states={permission:"Allow microphone access",listening:"Listening…",retaining:"Recording…",sending:"Sending recording…"};
      const waiting = !info.capture_enabled ? "Recording unavailable" : !round ? "Waiting for lecturer" :
        round.state === "prepared" ? "Ready to record" : round.state === "started" ? "Round started" : "Round closed";
      const processing = ["queued", "processing"].includes(capture?.status);
      const complete = capture?.status === "verified";
      const label = states[phase] || (sealed ? "Recording saved on this device" : complete ? "Complete" : capture ? describe(capture) : waiting);
      const disclosure = "Your microphone hears nearby sound, including voices. It keeps the latest two seconds while waiting and sends the class recording automatically.";
      const detail = listen.hidden ? microphone || phase === "sending" ? "Keep this page open." : complete ? "Attendance recorded" : ""
        : listen.disabled ? "Renew sign-in before recording." : disclosure;
      showStage(ui, label, detail, complete ? "complete" : processing || phase === "sending" ? "loading" : "");
      ui.result.textContent="";
    }
    async function stopListening(report){
      const owned=microphone;microphone=null;if(owned)await owned.stop();
      releaseWakeLock();
      if(!owned && sealed && report){discard();phase="idle";show();return;}
      if(report && active() && round)try{await ctx.request(`/api/rounds/${round.id}/ready`,"POST",{active:false});}catch(error){ctx.notify(error.message,"error");}
      phase="idle";show();
    }
    async function requestHelp(){
      if(!active() || closedLiveSession || !round)return;help.disabled=true;
      try{const data=await ctx.request(`/api/rounds/${round.id}/help`,"POST",{reason:"Student requests lecturer review for an incomplete or unsuccessful capture"});if(active() && !closedLiveSession){capture=data.capture;discard();phase="idle";show();}}
      catch(error){if(active() && !closedLiveSession)ctx.notify(error.message,"error");}finally{help.disabled=false;}
    }
    async function sendSealed(){
      if(!active() || closedLiveSession || !sealed || phase==="sending")return;
      const recording=sealed;phase="sending";show();
      const stillSending = () => active() && !closedLiveSession && sealed === recording;
      try{
        if(!recording.metadata){
          const hash=await crypto.subtle.digest("SHA-256",recording.bytes.slice(44));if(!stillSending())return;
          recording.metadata={capture_id:recording.captureId,pcm_sha256:[...new Uint8Array(hash)].map(value=>value.toString(16).padStart(2,"0")).join(""),sample_rate:recording.rate,sample_count:(recording.bytes.byteLength-44)/2};
        }
        if(!recording.challenge || recording.challenge.expires_at <= (Date.now()/1000) + 5){recording.challenge=await ctx.request(`/api/rounds/${recording.roundId}/capture-challenge`,"POST",recording.metadata);recording.headers=null;}
        if(!stillSending())return;
        if(!recording.headers){const signature=await ctx.sign(recording.challenge);if(!stillSending())return;recording.headers={"X-Capture-ID":recording.captureId,"X-Capture-Challenge":recording.challenge.challenge_id,"X-Capture-Signature":signature};}
        const data=await ctx.request(`/api/rounds/${recording.roundId}/captures`,"POST",recording.bytes,{raw:true,headers:recording.headers});if(!stillSending())return;
        capture=data.capture;discard();phase="idle";ctx.notify("Your recording was received. No second recording is needed.","success");show();
      }catch(error){if(stillSending()){
        if(capture?.id===recording.captureId && capture.received_at!==null && capture.received_at!==undefined){discard();phase="idle";}
        else{phase="delivery_error";ctx.notify(`${error.message} Retry sends the same retained recording and proof.`,"error");}
        show();
      }}
    }
    async function startListening(){
      if(!active() || closedLiveSession || microphone || round?.state!=="prepared" || ctx.remaining()<180)return;
      const roundId=round.id;phase="permission";ui.result.textContent="";
      const owned=new window.AttendanceCapture.MicrophoneCapture(
        value=>{if(active() && microphone===owned){phase=value==="complete"?"retaining":value;show();}},
        async(rate,frames)=>{if(!active() || microphone!==owned)throw new Error("The active account or round changed.");await ctx.request(`/api/rounds/${roundId}/ready`,"POST",{active:true,sample_rate:rate,observed_frames:frames});},
        async(bytes,rate)=>{
          if(!active() || microphone!==owned){new Uint8Array(bytes).fill(0);return;}
          microphone=null;releaseWakeLock();
          sealed={bytes,roundId,captureId:crypto.randomUUID(),rate,metadata:null,challenge:null,headers:null};
          phase="captured";show();
          ctx.request(`/api/rounds/${roundId}/ready`,"POST",{active:false}).catch(()=>{});
          await sendSealed();
        },
        error=>{if(active() && microphone===owned){microphone=null;releaseWakeLock();phase="idle";ctx.notify(error.message,"error");stopListening(true);}}
      );
      microphone=owned;show();acquireWakeLock();try{await owned.start();}catch(error){if(active() && microphone===owned){microphone=null;releaseWakeLock();phase="idle";ctx.notify(error.message,"error");show();}}
    }

    async function followClosedSession(nextSession) {
      if (!closedLiveSession) {
        closedLiveSession = true;
        attendance = capture = round = null;
        discard();
        await stopListening(false);
      }
      if (!active() || !ctx.openSession) return;
      const next = nextSession === undefined
        ? await findSuccessor(ctx, lesson, info.capture_enabled, false)
        : nextSession;
      if (active() && next) await ctx.openSession(next);
    }

    async function poll(){
      if(!active() || pollBusy)return;pollBusy=true;
      try{
        if (closedLiveSession) { await followClosedSession(); return; }
        const summary = await ctx.request(`/api/lessons/${lesson.id}/attendance`);
        if (!active()) return;
        refreshSessionContext(lesson, summary);
        if (followCurrentSession && lesson.state === "closed") {
          await followClosedSession();
          return;
        }
        attendance = summary.attendance;
        if(attendance && ["present","absent"].includes(attendance.attendance) && microphone)await stopListening(true);
        if (!active()) return;
        if (pollError) { pollError = false; ctx.notify(""); }
        if(!info.capture_enabled || lesson.state==="closed" || (attendance && ["present","absent"].includes(attendance.attendance))){show();return;}
        const data=await ctx.request(`/api/lessons/${lesson.id}/round`);if(!active())return;
        const nextSession = refreshSessionContext(lesson, data);
        if (followCurrentSession && lesson.state === "closed") {
          await followClosedSession(nextSession);
          return;
        }
        if(round && round.id!==data.round?.id){await stopListening(false);discard();}
        if (!active()) return;
        round=data.round;capture=data.capture;
        if(sealed && capture?.id===sealed.captureId && capture.received_at!==null && capture.received_at!==undefined){discard();phase="idle";}
        if(microphone && (round?.state==="closed" || (round?.state==="started" && !data.readiness?.eligible))){await stopListening(false);ctx.notify("This recording round is unavailable. Ask your lecturer for another round.","error");}
        if(capture && capture.status!=="reserved" && microphone)await stopListening(false);
        show();
      }catch(error){pollError=true;if(active())ctx.notify(error.message,"error");}finally{pollBusy=false;}
    }
    const hidden=()=>{if(document.visibilityState==="hidden" && microphone){stopListening(true);ctx.notify("Listening stopped when this page went into the background. Start again before playback.","error");}};
    document.addEventListener("visibilitychange",hidden);const timer=setInterval(poll,2000);
    ctx.dispose(()=>{alive=false;clearInterval(timer);document.removeEventListener("visibilitychange",hidden);microphone?.stop();microphone=null;releaseWakeLock();discard();});
    await poll();show();
  }
  async function teacher(ctx,lesson){
    const ui=shell(ctx,lesson,false),accountId=ctx.account().id;
    const followCurrentSession = lesson.state === "open";
    let alive=true,round=null,students=[],attendance=null,pollBusy=false,actionBusy=false,audio=null,source=null;
    let closedLiveSession = false, lastRosterSignature = "", pollError = false;
    const info=await ctx.request("/api/capture/info");if(!ctx.current())return;
    const active=()=>alive && ctx.current() && ctx.account()?.id===accountId;
    const roster=node("div",undefined,"table-wrap capture-roster");ui.panel.append(roster);
    const prepare=button("Prepare round",prepareRound,"primary"),play=button("Play once",startPlayback,"primary"),close=button("Cancel round",closeRound);
    const back=button("Back to sessions",()=>ctx.backToSessions?.());
    const exportCsv=button("Export CSV",downloadCsv),counts=node("p","","muted"),footer=node("div",undefined,"actions capture-session-actions");
    const closeSession=button("Close session",()=>ctx.closeSession?.(),"secondary danger");
    ui.controls.append(prepare,close,play);
    if (ctx.backToSessions) footer.append(back);
    footer.append(exportCsv);
    if (ctx.closeSession) footer.append(closeSession);
    ui.panel.append(counts,footer);
    function show(){
      if(!active())return;
      showHeader(ui, lesson, info);
      back.hidden = typeof ctx.backToSessions !== "function";
      if (closedLiveSession) {
        lastRosterSignature = "";
        for (const control of [prepare, play, close, exportCsv, closeSession]) control.hidden = true;
        showStage(ui, "Session closed", "Waiting for the next session.");
        ui.result.textContent = "";
        counts.textContent = "";
        roster.replaceChildren();
        return;
      }
      prepare.hidden=lesson.state!=="open" || Boolean(round && round.state!=="closed");prepare.disabled=actionBusy || !info.capture_enabled;
      play.hidden=lesson.state!=="open" || round?.state!=="prepared";play.disabled=actionBusy || !["browser_development","pi_alsa"].includes(info.playback_mode) || !students.some(user=>user.ready);
      close.hidden=lesson.state!=="open" || !round || round.state==="closed";close.disabled=actionBusy;
      closeSession.hidden=lesson.state!=="open";
      closeSession.disabled=actionBusy;
      const count=students.filter(user=>user.ready).length;
      const rows=attendance?.students || [];
      const stage = lesson.state === "closed" ? "Session closed" : !info.capture_enabled ? "Recording unavailable" : !round ? "Prepare a round" :
        round.state === "prepared" ? `${count} of ${attendance ? rows.length : students.length} students ready` :
        round.state === "started" ? "Round started" : "Round closed";
      const detail = info.playback_mode === "browser_development" && round?.state === "prepared" ? "Playback uses this browser." : "";
      showStage(ui, stage, detail);
      const totals=attendance?.counts;
      counts.textContent=totals?`${totals.present} present · ${totals.absent} absent · ${totals.pending} pending · ${totals.review_required} need review · ${totals.not_submitted} unchecked`:"";
      const signature = `${lesson.state === "closed" ? 1 : 0}:${rows.map(user => {
        const live = students.find(item => item.id === user.student_id);
        const capture = live?.capture || (user.latest_capture_status ? { status: user.latest_capture_status } : null);
        const latestCapture = lesson.state === "closed" && user.submitted_capture_count === 0 && capture?.status !== "verified" ? null : capture;
        const recording = (latestCapture || user.basis === "lecturer") ? describe(latestCapture, user) : lesson.state === "closed" ? "—" : live?.ready ? "Ready" : live?.eligible ? "Admitted" : "Waiting";
        return `${user.student_id}:${user.display_name}:${user.login_name}:${recording}:${user.attendance}:${user.basis}:${user.review_requested_at}:${user.review_resolved_at}:${user.review_reason}:${user.submitted_capture_count}:${user.attempt_count}:${user.armed_in_lesson}:${live?.ready}:${live?.eligible}`;
      }).join(";")}`;
      if (signature !== lastRosterSignature && !roster.matches?.(":active, :focus-within")) {
        lastRosterSignature = signature;
        const prevScroll = roster.scrollLeft || 0;
        const table=node("table"),head=node("thead"),header=node("tr"),body=node("tbody");
        ["Student","Recording","Attendance","Action"].forEach(value=>header.append(node("th",value)));head.append(header);table.append(head);
        const nameCounts = new Map();
        for (const user of rows) nameCounts.set(user.display_name, (nameCounts.get(user.display_name) || 0) + 1);
        for (const user of rows) {
          const live = students.find(item => item.id === user.student_id), row = node("tr"), review = node("td"), recordingCell=node("td"), attendanceCell=node("td");
          const capture = live?.capture || (user.latest_capture_status ? { status: user.latest_capture_status } : null);
          const latestCapture = lesson.state === "closed" && user.submitted_capture_count === 0 && capture?.status !== "verified" ? null : capture;
          const recording = (latestCapture || user.basis === "lecturer") ? describe(latestCapture, user) : lesson.state === "closed" ? "—" : live?.ready ? "Ready" : live?.eligible ? "Admitted" : "Waiting";
          const recClass = (live?.ready || latestCapture?.status === "verified" || recording === "Reviewed") ? "status capture-open"
            : ["Needs review", "Incomplete"].includes(recording) ? "status attendance-state-review_required" : "status capture-hub-offline";
          recordingCell.append(node("span", recording, recClass));
          attendanceCell.append(node("span", attendanceLabels[user.attendance] || "Unchecked", `status attendance-state-${user.attendance || "not_submitted"}`));
          const studentCell = node("td", user.display_name);
          if (nameCounts.get(user.display_name) > 1) studentCell.append(node("div", user.login_name, "subtle"));
          row.append(studentCell, recordingCell, attendanceCell);
          const reviewActions = node("div", undefined, "review-actions");
          if (user.review_requested_at != null && user.review_resolved_at == null) {
            reviewActions.append(node("span", "Pending request", "status attendance-review-badge"));
          }
          reviewActions.append(button("Review", () => ctx.reviewStudent(lesson.id, user.student_id, poll, user, live)));
          review.append(reviewActions);
          row.append(review);
          body.append(row);
        }
        table.append(body);roster.replaceChildren(rows.length?table:node("p","No students on this roster.","muted"));
        if (prevScroll) roster.scrollLeft = prevScroll;
      }
    }
    async function prepareRound(){actionBusy=true;show();try{const data=await ctx.request(`/api/lecturer/lessons/${lesson.id}/rounds`,"POST",{});if(active()){round=data.round;await poll();}}catch(error){if(active())ctx.notify(error.message,"error");}finally{actionBusy=false;show();}}
    async function startPlayback(){
      if(!active() || !round || actionBusy)return;actionBusy=true;show();
      try{
        if(info.playback_mode==="browser_development"){audio=new AudioContext();await audio.resume();if(!active())return;}
        if(info.playback_mode==="pi_alsa"){
          await ctx.request(`/api/lecturer/rounds/${round.id}/play-on-hub`,"POST",{},{keepalive:true});if(!active())return;
          ctx.notify("The Pi player completed. Check the classroom speaker; a lost broadcast needs a new round.","success");return;
        }
        const started=await ctx.request(`/api/lecturer/rounds/${round.id}/start`,"POST",{}),receivedAt=performance.now();if(!active())return;round=started.round;
        const bytes=await ctx.request(`/api/lecturer/rounds/${round.id}/playback`,"POST",{}, {binary:true});if(!active())return;
        const decoded=await audio.decodeAudioData(bytes);if(!active())return;
        const estimatedServerTime=started.server_time+(performance.now()-receivedAt)/1000;
        if(round.upload_deadline-estimatedServerTime<decoded.duration+5)throw new Error("Playback arrived too late. Close this round and prepare a new supervised round.");
        source=audio.createBufferSource();source.buffer=decoded;source.connect(audio.destination);source.start();
        source.onended=()=>{audio?.close();audio=null;source=null;};ctx.notify("Playback started on this development browser. A lost broadcast needs a new round.","success");
      }catch(error){if(active())ctx.notify(`${error.message} This broadcast is not automatically replayed.`,"error");try{source?.stop();}catch{}source=null;if(audio)await audio.close().catch(()=>{});audio=null;}
      finally{if(audio && !source){audio.close().catch(()=>{});audio=null;}actionBusy=false;if(active()){await poll();show();}}
    }
    async function closeRound(){if(!round)return;actionBusy=true;show();try{await ctx.request(`/api/lecturer/rounds/${round.id}/close`,"POST",{reason:"Lecturer closed the current sound round"});await poll();}catch(error){if(active())ctx.notify(error.message,"error");}finally{actionBusy=false;show();}}
    async function downloadCsv(){try{const bytes=await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance.csv`,"GET",undefined,{binary:true});if(!active())return;const url=URL.createObjectURL(new Blob([bytes],{type:"text/csv;charset=utf-8"})),link=node("a");link.href=url;link.download=csvDownloadName(lesson);document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);}catch(error){if(active())ctx.notify(error.message,"error");}}

    async function followClosedSession(nextSession) {
      if (!closedLiveSession) {
        closedLiveSession = true;
        attendance = round = null;
        students = [];
        try { source?.stop(); } catch {}
        source = null;
        audio?.close().catch(() => {});
        audio = null;
        show();
      }
      if (!active() || !ctx.openSession) return;
      const next = nextSession === undefined
        ? await findSuccessor(ctx, lesson, info.capture_enabled, true)
        : nextSession;
      if (active() && next) await ctx.openSession(next);
    }

    async function poll(){
      if(!active() || pollBusy)return;pollBusy=true;
      try{
        if (closedLiveSession) { await followClosedSession(); return; }
        const summary = await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance`);
        if (!active()) return;
        refreshSessionContext(lesson, summary);
        if (followCurrentSession && lesson.state === "closed") {
          await followClosedSession();
          return;
        }
        if (info.capture_enabled && (!round || round.state === "closed")) {
          const data = await ctx.request(`/api/lecturer/lessons/${lesson.id}/round`);
          if (!active()) return;
          const nextSession = refreshSessionContext(lesson, data);
          if (followCurrentSession && lesson.state === "closed") {
            await followClosedSession(nextSession);
            return;
          }
          round = data.round;
          if (!round) students = [];
        }
        if (info.capture_enabled && round) {
          const roundId = round.id;
          const data = await ctx.request(`/api/lecturer/rounds/${roundId}/readiness`);
          if (!active() || round?.id !== roundId) return;
          refreshSessionContext(lesson, data);
          if (data.round?.id !== roundId) throw new Error("The readiness result belongs to a different round.");
          round = data.round;
          students = data.students;
        }
        attendance = summary;
        if (pollError) { pollError = false; ctx.notify(""); }
        show();
      }catch(error){pollError=true;if(active())ctx.notify(error.message,"error");}finally{pollBusy=false;}
    }
    const timer=setInterval(poll,2000);ctx.dispose(()=>{alive=false;clearInterval(timer);try{source?.stop();}catch{}source=null;audio?.close();audio=null;});await poll();show();
  }
  window.AttendanceRounds={student,teacher};
})();
