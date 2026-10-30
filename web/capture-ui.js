"use strict";
(() => {
  const terminal = new Set(["verified","not_verified","incomplete","manual_help"]);
  const node = (tag,text,className) => { const el=document.createElement(tag); if(text!==undefined)el.textContent=text; if(className)el.className=className; return el; };
  const button = (text,callback,style="secondary") => { const el=node("button",text,style); el.type="button"; el.addEventListener("click",callback); return el; };
  function describe(capture) {
    if(!capture)return "No recording submitted.";
    if(capture.manual_decision)return capture.manual_decision.present ? "Marked present by lecturer review." : "Marked absent by lecturer review.";
    return ({reserved:"Recording reserved; waiting for upload.",queued:"Recording received; waiting for verification.",processing:"Verifying the recording…",verified:"The current sound code was verified.",not_verified:"Verification did not pass. Ask your lecturer for help.",incomplete:"The full sound packet could not be found. Ask your lecturer for help.",manual_help:"Lecturer review is needed. This is not a finding of misconduct."})[capture.status] || "Ask your lecturer to check the recording status.";
  }
  function shell(ctx,lesson,student) {
    const heading=node("div",undefined,"section-heading"),text=node("div");
    text.append(node("h2",lesson.title),node("p",student?"Listen for the class sound while keeping this page open.":"Prepare a round after students have started listening."));heading.append(text);
    const panel=node("div",undefined,"panel capture-panel"),stage=node("strong","Checking the round…","capture-stage"),detail=node("p","","muted"),controls=node("div",undefined,"actions"),result=node("p","","capture-result");
    stage.setAttribute("role","status");stage.setAttribute("aria-live","polite");result.setAttribute("role","status");
    panel.append(stage,detail,controls,result);ctx.host.replaceChildren(heading,panel);return {panel,stage,detail,controls,result};
  }
  async function student(ctx,lesson) {
    const ui=shell(ctx,lesson,true),accountId=ctx.account().id;
    let alive=true,round=null,capture=null,attendance=null,microphone=null,sealed=null,pollBusy=false,phase="idle";
    const info=await ctx.request("/api/capture/info");if(!ctx.current())return;
    const active=()=>alive && ctx.current() && ctx.account()?.id===accountId;
    const listen=button("Start listening",startListening,"primary"),cancel=button("Cancel listening",()=>stopListening(true)),retry=button("Retry sending this recording",sendSealed,"primary"),help=button("Ask for lecturer review",requestHelp);
    ui.controls.append(listen,cancel,retry,help);
    function discard(){if(sealed)new Uint8Array(sealed.bytes).fill(0);sealed=null;}
    function show(){
      if(!active())return;
      if(attendance && ["present","absent"].includes(attendance.attendance)){
        listen.hidden=true;cancel.hidden=!microphone;retry.hidden=true;help.hidden=true;
        ui.stage.textContent=`Lesson attendance: ${attendance.attendance}`;
        ui.detail.textContent=attendance.basis==="lecturer"?"Your lecturer recorded this decision. Speak with them if it needs correcting.":"Your recording verified this lesson's sound code.";
        ui.result.textContent=attendance.manual_reason || "Attendance recorded.";return;
      }
      if(lesson.state==="closed"){
        listen.hidden=true;cancel.hidden=!microphone;retry.hidden=true;help.hidden=true;
        ui.stage.textContent="This lesson is closed";ui.detail.textContent="Your saved attendance remains available here.";
        ui.result.textContent=attendance?`${attendance.attendance.replaceAll("_"," ")}. Contact your lecturer if review is needed.`:"No saved attendance result.";return;
      }
      listen.hidden=Boolean(microphone || sealed || capture) || round?.state!=="prepared" || !info.capture_enabled;listen.disabled=ctx.remaining()<180;
      cancel.hidden=!microphone;retry.hidden=!sealed || phase==="sending" || (capture && capture.status!=="reserved");
      help.hidden=!round || Boolean(microphone) || phase==="sending" || capture?.status==="verified" || Boolean(capture?.manual_decision);
      const states={permission:"Allow microphone access to start listening",listening:"Microphone active · listening for the class cue",retaining:"Microphone active · retaining the complete sound",sending:"Microphone stopped · sending your recording"};
      ui.stage.textContent=states[phase] || (sealed?"Recording retained · delivery needs attention":capture?"Microphone stopped · recording status":!info.capture_enabled?"Recording is not enabled on this server":!round?"Waiting for the lecturer to prepare a round":round.state==="prepared"?"Round prepared · start listening before playback":round.state==="started"?"This round has already started":"Round closed");
      ui.detail.textContent=ctx.remaining()<180 && !microphone?"Use Renew sign-in before listening so there is time to record and receive the result.":"While waiting, only the latest two seconds are kept. The cue starts bounded packet retention. Listening stops automatically after capture or cancellation.";
      if(capture)ui.result.textContent=describe(capture);
    }
    async function stopListening(report){
      const owned=microphone;microphone=null;if(owned)await owned.stop();
      if(report && active() && round)try{await ctx.request(`/api/rounds/${round.id}/ready`,"POST",{active:false});}catch(error){ctx.notify(error.message,"error");}
      phase="idle";show();
    }
    async function requestHelp(){
      if(!active() || !round)return;help.disabled=true;
      try{const data=await ctx.request(`/api/rounds/${round.id}/help`,"POST",{reason:"Student requests lecturer review for an incomplete or unsuccessful capture"});if(active()){capture=data.capture;discard();show();}}
      catch(error){if(active())ctx.notify(error.message,"error");}finally{help.disabled=false;}
    }
    async function sendSealed(){
      if(!active() || !sealed || phase==="sending")return;
      const recording=sealed;phase="sending";show();
      try{
        if(!recording.metadata){
          const hash=await crypto.subtle.digest("SHA-256",recording.bytes.slice(44));if(!active())return;
          recording.metadata={capture_id:recording.captureId,pcm_sha256:[...new Uint8Array(hash)].map(value=>value.toString(16).padStart(2,"0")).join(""),sample_rate:recording.rate,sample_count:(recording.bytes.byteLength-44)/2};
        }
        if(!recording.challenge)recording.challenge=await ctx.request(`/api/rounds/${recording.roundId}/capture-challenge`,"POST",recording.metadata);
        if(!active())return;
        if(!recording.headers){const signature=await ctx.sign(recording.challenge);if(!active())return;recording.headers={"X-Capture-ID":recording.captureId,"X-Capture-Challenge":recording.challenge.challenge_id,"X-Capture-Signature":signature};}
        const data=await ctx.request(`/api/rounds/${recording.roundId}/captures`,"POST",recording.bytes,{raw:true,headers:recording.headers});if(!active())return;
        capture=data.capture;discard();phase="idle";ctx.notify("Your recording was received. No second recording is needed.","success");show();
      }catch(error){if(active()){
        if(capture?.id===recording.captureId && capture.received_at!==null && capture.received_at!==undefined){discard();phase="idle";}
        else{phase="delivery_error";ctx.notify(`${error.message} Retry sends the same retained recording and proof.`,"error");}
        show();
      }}
    }
    async function startListening(){
      if(!active() || microphone || round?.state!=="prepared" || ctx.remaining()<180)return;
      const roundId=round.id;phase="permission";ui.result.textContent="";
      const owned=new window.AttendanceCapture.MicrophoneCapture(
        value=>{if(active() && microphone===owned){phase=value==="complete"?"retaining":value;show();}},
        async(rate,frames)=>{if(!active() || microphone!==owned)throw new Error("The active account or round changed.");await ctx.request(`/api/rounds/${roundId}/ready`,"POST",{active:true,sample_rate:rate,observed_frames:frames});},
        async(bytes,rate)=>{
          if(!active() || microphone!==owned){new Uint8Array(bytes).fill(0);return;}
          microphone=null;
          sealed={bytes,roundId,captureId:crypto.randomUUID(),rate,metadata:null,challenge:null,headers:null};
          phase="captured";show();
          ctx.request(`/api/rounds/${roundId}/ready`,"POST",{active:false}).catch(()=>{});
          await sendSealed();
        },
        error=>{if(active() && microphone===owned){microphone=null;phase="idle";ctx.notify(error.message,"error");stopListening(true);}}
      );
      microphone=owned;show();try{await owned.start();}catch(error){if(active() && microphone===owned){microphone=null;phase="idle";ctx.notify(error.message,"error");show();}}
    }
    async function poll(){
      if(!active() || pollBusy)return;pollBusy=true;
      try{
        attendance=(await ctx.request(`/api/lessons/${lesson.id}/attendance`)).attendance;if(!active())return;
        if(attendance && ["present","absent"].includes(attendance.attendance) && microphone)await stopListening(true);
        if(!info.capture_enabled || lesson.state==="closed" || (attendance && ["present","absent"].includes(attendance.attendance))){show();return;}
        const data=await ctx.request(`/api/lessons/${lesson.id}/round`);if(!active())return;
        if(round && round.id!==data.round?.id){await stopListening(false);discard();}
        round=data.round;capture=data.capture;
        if(sealed && capture?.id===sealed.captureId && capture.received_at!==null && capture.received_at!==undefined){discard();phase="idle";}
        if(microphone && (round?.state==="closed" || (round?.state==="started" && !data.readiness?.eligible))){await stopListening(false);ctx.notify("This recording round is unavailable. Ask your lecturer for another round.","error");}
        if(capture && capture.status!=="reserved" && microphone)await stopListening(false);
        show();
      }catch(error){if(active())ctx.notify(error.message,"error");}finally{pollBusy=false;}
    }
    const hidden=()=>{if(document.visibilityState==="hidden" && microphone){stopListening(true);ctx.notify("Listening stopped when this page went into the background. Start again before playback.","error");}};
    document.addEventListener("visibilitychange",hidden);const timer=setInterval(poll,2000);
    ctx.dispose(()=>{alive=false;clearInterval(timer);document.removeEventListener("visibilitychange",hidden);microphone?.stop();microphone=null;discard();});
    await poll();show();
  }
  async function teacher(ctx,lesson){
    const ui=shell(ctx,lesson,false),accountId=ctx.account().id;
    let alive=true,round=null,students=[],attendance=null,pollBusy=false,actionBusy=false,audio=null,source=null;
    const info=await ctx.request("/api/capture/info");if(!ctx.current())return;
    const active=()=>alive && ctx.current() && ctx.account()?.id===accountId;
    const roster=node("div",undefined,"table-wrap capture-roster");ui.panel.append(roster);
    const prepare=button("Prepare sound round",prepareRound,"primary"),play=button(info.playback_mode==="pi_alsa"?"Start and play once on the Pi":"Start and play once on this browser",startPlayback,"primary"),close=button("Close this round",closeRound);
    const exportCsv=button("Export attendance CSV",downloadCsv),counts=node("p","","muted");
    ui.controls.append(prepare,play,close,exportCsv);ui.panel.append(counts);
    function show(){
      if(!active())return;
      prepare.hidden=lesson.state!=="open" || Boolean(round && round.state!=="closed");prepare.disabled=actionBusy || !info.capture_enabled;
      play.hidden=round?.state!=="prepared";play.disabled=actionBusy || !["browser_development","pi_alsa"].includes(info.playback_mode) || !students.some(user=>user.ready);
      close.hidden=!round || round.state==="closed";close.disabled=actionBusy;
      const count=students.filter(user=>user.ready).length;
      ui.stage.textContent=!info.capture_enabled?"Recording is not enabled on this server":!round?"Prepare a new sound round":round.state==="prepared"?`${count} student${count===1?"":"s"} listening now`:round.state==="started"?"Round started · one broadcast only":"Round closed";
      ui.detail.textContent=info.playback_mode==="pi_alsa"?"Playback uses the Pi's configured speaker. Confirm the speaker and volume before class. Ask students to start listening before pressing Play.":info.playback_mode==="browser_development"?"Development playback uses this browser's speakers. It does not establish Raspberry Pi output. Ask students to start listening before pressing Play.":"Playback is disabled until an approved hub output is configured.";
      ui.result.textContent=info.runtime.available?"The model worker is available. Every recording still needs to pass alignment and verification.":"The model worker is unavailable. Recordings cannot be automatically verified; lecturer review remains separate.";
      const table=node("table"),head=node("thead"),header=node("tr"),body=node("tbody"),rows=attendance?.students || [];
      const totals=attendance?.counts;counts.textContent=totals?`${totals.present} present · ${totals.absent} marked absent · ${totals.pending} pending · ${totals.review_required} need review · ${totals.not_submitted} not submitted`:"Loading lesson attendance…";
      ["Student","Listening","Latest recording","Lesson attendance","Review"].forEach(value=>header.append(node("th",value)));head.append(header);table.append(head);
      for(const user of rows){const live=students.find(item=>item.id===user.student_id),row=node("tr"),review=node("td");row.append(node("td",`${user.display_name} (${user.login_name})`),node("td",live?.ready?"Listening":live?.eligible?"Admitted":"Not listening"),node("td",describe(live?.capture)),node("td",`${user.attendance.replaceAll("_"," ")}${user.basis?` (${user.basis})`:""}`));review.append(button("Review attendance",()=>ctx.reviewStudent(lesson.id,user.student_id,poll)));row.append(review);body.append(row);}
      table.append(body);roster.replaceChildren(rows.length?table:node("p","No students are on this class roster.","muted"));
    }
    async function prepareRound(){actionBusy=true;show();try{const data=await ctx.request(`/api/lecturer/lessons/${lesson.id}/rounds`,"POST",{});if(active()){round=data.round;await poll();}}catch(error){if(active())ctx.notify(error.message,"error");}finally{actionBusy=false;show();}}
    async function startPlayback(){
      if(!active() || !round || actionBusy)return;actionBusy=true;show();
      try{
        if(info.playback_mode==="browser_development"){audio=new AudioContext();await audio.resume();if(!active())return;}
        const started=await ctx.request(`/api/lecturer/rounds/${round.id}/start`,"POST",{}),receivedAt=performance.now();if(!active())return;round=started.round;
        if(info.playback_mode==="pi_alsa"){
          await ctx.request(`/api/lecturer/rounds/${round.id}/play-on-hub`,"POST",{});if(!active())return;
          ctx.notify("The Pi player completed. Check the classroom speaker; a lost broadcast needs a new round.","success");return;
        }
        const bytes=await ctx.request(`/api/lecturer/rounds/${round.id}/playback`,"POST",{}, {binary:true});if(!active())return;
        const decoded=await audio.decodeAudioData(bytes);if(!active())return;
        const estimatedServerTime=started.server_time+(performance.now()-receivedAt)/1000;
        if(round.upload_deadline-estimatedServerTime<decoded.duration+5)throw new Error("Playback arrived too late. Close this round and prepare a new supervised round.");
        source=audio.createBufferSource();source.buffer=decoded;source.connect(audio.destination);source.start();
        source.onended=()=>{audio?.close();audio=null;source=null;};ctx.notify("Playback started on this development browser. A lost broadcast needs a new round.","success");
      }catch(error){if(active())ctx.notify(`${error.message} This broadcast is not automatically replayed.`,"error");try{source?.stop();}catch{}source=null;if(audio)await audio.close().catch(()=>{});audio=null;}
      finally{actionBusy=false;if(active()){await poll();show();}}
    }
    async function closeRound(){if(!round)return;actionBusy=true;show();try{await ctx.request(`/api/lecturer/rounds/${round.id}/close`,"POST",{reason:"Lecturer closed the current sound round"});await poll();}catch(error){if(active())ctx.notify(error.message,"error");}finally{actionBusy=false;show();}}
    async function downloadCsv(){try{const bytes=await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance.csv`,"GET",undefined,{binary:true});if(!active())return;const url=URL.createObjectURL(new Blob([bytes],{type:"text/csv;charset=utf-8"})),link=node("a");link.href=url;link.download="attendance.csv";document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}catch(error){if(active())ctx.notify(error.message,"error");}}
    async function poll(){
      if(!active() || pollBusy)return;pollBusy=true;
      try{if(info.capture_enabled && (!round || round.state==="closed")){const data=await ctx.request(`/api/lecturer/lessons/${lesson.id}/round`);if(!active())return;round=data.round;}
        if(info.capture_enabled && round){const data=await ctx.request(`/api/lecturer/rounds/${round.id}/readiness`);if(!active())return;round=data.round;students=data.students;}
        attendance=await ctx.request(`/api/lecturer/lessons/${lesson.id}/attendance`);if(!active())return;show();
      }catch(error){if(active())ctx.notify(error.message,"error");}finally{pollBusy=false;}
    }
    const timer=setInterval(poll,2000);ctx.dispose(()=>{alive=false;clearInterval(timer);try{source?.stop();}catch{}source=null;audio?.close();audio=null;});await poll();show();
  }
  window.AttendanceRounds={student,teacher};
})();
