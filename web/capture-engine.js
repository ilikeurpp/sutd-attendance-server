"use strict";

// Public timing-cue processing only. Neither the expected digits nor AI scores
// are available to this detector. The server independently validates alignment.
(() => {
  const RATES = [32000, 44100, 48000];
  class CueCapture {
    constructor(sampleRate, onState = () => {}) {
      if (!RATES.includes(sampleRate)) throw new Error("This browser's microphone sample rate is unsupported. Use a current supported browser.");
      this.rate = sampleRate;
      this.onState = onState;
      this.ring = new Float32Array(Math.ceil(sampleRate * 2));
      this.retained = null;
      this.total = 0;
      this.retainedLength = 0;
      this.nextStart = 0;
      this.firstFrame = null;
      this.phase = "listening";
      this.cueLength = Math.round(sampleRate * .2);
      this.hop = Math.max(1, Math.round(sampleRate * .0005));
      this.decimation = Math.max(1, Math.floor(sampleRate / 12000));
      this.sin = [];
      this.cos = [];
      this.segment = [];
      this.templateEnergy = new Float64Array(10);
      for (let index = 0; index < this.cueLength; index += this.decimation) {
        const t = index / sampleRate;
        const ramp = Math.min(1, t / .005, (.2 - t) / .005);
        const envelope = .5 - .5 * Math.cos(Math.PI * Math.max(0, ramp));
        const phase = 2 * Math.PI * (1000 * t + .5 * (3500 / .2) * t * t);
        const segment = Math.min(9, Math.floor(t / .02));
        this.sin.push(Math.sin(phase) * envelope);
        this.cos.push(Math.cos(phase) * envelope);
        this.segment.push(segment);
        this.templateEnergy[segment] += envelope * envelope / 2;
      }
    }
    score(start) {
      const sine = new Float64Array(10), cosine = new Float64Array(10);
      let energy = 0;
      for (let i = 0; i < this.sin.length; i++) {
        const sample = this.ring[(start + i * this.decimation) % this.ring.length];
        const segment = this.segment[i];
        sine[segment] += sample * this.sin[i];
        cosine[segment] += sample * this.cos[i];
        energy += sample * sample;
      }
      if (energy < 1e-10) return 0;
      let matchedEnergy = 0;
      for (let i = 0; i < 10; i++) matchedEnergy += (sine[i] ** 2 + cosine[i] ** 2) / Math.max(1e-12, this.templateEnergy[i]);
      return Math.min(1, matchedEnergy / energy);
    }
    push(chunk, frameStart) {
      if (this.phase === "complete" || this.phase === "cancelled") return null;
      if (!(chunk instanceof Float32Array) || !chunk.length || !Number.isInteger(frameStart)) throw new Error("Microphone samples are unavailable.");
      if (this.firstFrame === null) this.firstFrame = frameStart;
      if (frameStart !== this.firstFrame + this.total) throw new Error("The microphone stream was interrupted. Ask your lecturer for another round.");
      for (const sample of chunk) if (!Number.isFinite(sample)) throw new Error("The microphone returned invalid samples.");
      if (this.phase === "retaining") {
        const count = Math.min(chunk.length, this.endFrame - this.total);
        if (this.retainedLength + count > this.retained.length) throw new Error("The recording exceeded its capture limit.");
        this.retained.set(chunk.subarray(0, count), this.retainedLength);
        this.retainedLength += count;
        this.total += chunk.length;
        return this.total >= this.endFrame ? this.complete() : null;
      }
      // Retain only the latest two seconds while waiting for the public cue.
      for (const sample of chunk) { this.ring[this.total % this.ring.length] = sample; this.total++; }
      if (this.total > this.rate * 60) throw new Error("No class sound arrived within one minute. Listening has stopped.");
      this.nextStart = Math.max(this.nextStart, this.total - this.ring.length);
      for (; this.nextStart + this.cueLength <= this.total; this.nextStart += this.hop) {
        if (this.score(this.nextStart) < .24) continue;
        this.phase = "retaining";
        this.cueFrame = this.nextStart;
        this.beginFrame = Math.max(0, this.total - this.ring.length);
        this.endFrame = this.cueFrame + Math.round(this.rate * 8.25);
        this.retained = new Float32Array(this.rate * 12);
        this.retainedLength = this.total - this.beginFrame;
        for (let i = 0; i < this.retainedLength; i++) this.retained[i] = this.ring[(this.beginFrame + i) % this.ring.length];
        this.onState("retaining");
        return null;
      }
      return null;
    }
    complete() {
      this.phase = "complete";
      const result = { pcm: this.retained.slice(0, this.retainedLength), sampleRate: this.rate };
      this.ring.fill(0);
      this.retained.fill(0);
      this.retained = null;
      this.onState("complete");
      return result;
    }
    cancel() {
      this.phase = "cancelled";
      this.ring.fill(0);
      this.retained?.fill(0);
      this.retained = null;
    }
  }
  function pcm16Wav(pcm, rate) {
    if (!RATES.includes(rate) || !(pcm instanceof Float32Array) || !pcm.length || pcm.length > rate * 12) throw new Error("The capture format or duration is unsupported.");
    const buffer = new ArrayBuffer(44 + pcm.length * 2), view = new DataView(buffer);
    const label = (offset, value) => { for (let i = 0; i < value.length; i++) view.setUint8(offset + i, value.charCodeAt(i)); };
    label(0, "RIFF"); view.setUint32(4, buffer.byteLength - 8, true); label(8, "WAVE"); label(12, "fmt ");
    view.setUint32(16, 16, true); view.setUint16(20, 1, true); view.setUint16(22, 1, true);
    view.setUint32(24, rate, true); view.setUint32(28, rate * 2, true); view.setUint16(32, 2, true); view.setUint16(34, 16, true);
    label(36, "data"); view.setUint32(40, pcm.length * 2, true);
    for (let i = 0; i < pcm.length; i++) {
      if (!Number.isFinite(pcm[i])) throw new Error("The capture contains invalid samples.");
      const value = Math.min(1, Math.max(-1, pcm[i]));
      view.setInt16(44 + i * 2, Math.round(value < 0 ? value * 32768 : value * 32767), true);
    }
    return buffer;
  }
  class MicrophoneCapture {
    constructor(onState, onReady, onComplete, onError) {
      Object.assign(this, { onState, onReady, onComplete, onError });
      this.cancelled = false;
    }
    async start() {
      if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia || !window.AudioWorkletNode) throw new Error("Open the trusted HTTPS portal in a browser with microphone support.");
      try {
        this.context = new AudioContext();
        await this.context.resume();
        this.stream = await navigator.mediaDevices.getUserMedia({audio:{channelCount:1,echoCancellation:false,noiseSuppression:false,autoGainControl:false},video:false});
        if (this.cancelled) { await this.stop(); return; }
        this.engine = new CueCapture(this.context.sampleRate, this.onState);
        await this.context.audioWorklet.addModule("/capture-worklet.js");
        if (this.cancelled) { await this.stop(); return; }
        this.node = new AudioWorkletNode(this.context, "attendance-microphone", {numberOfInputs:1,numberOfOutputs:1,outputChannelCount:[1]});
        this.source = this.context.createMediaStreamSource(this.stream);
        this.source.connect(this.node);
        this.node.connect(this.context.destination); // Worklet emits silence; no mic feedback.
        this.lastFrameAt = performance.now();
        let ready = false;
        const updateReady = () => {
          if (this.readyTask) return this.readyTask;
          this.readyTask = Promise.resolve(this.onReady(this.context.sampleRate,this.engine.total)).finally(() => { this.readyTask = null; });
          return this.readyTask;
        };
        const fail = async error => { if (!this.cancelled) { await this.stop(); this.onError(error); } };
        this.node.port.onmessage = async event => {
          if (this.cancelled) return;
          try {
            this.lastFrameAt = performance.now();
            const {samples,frameStart} = event.data;
            const result = this.engine.push(samples, frameStart);
            if (!ready) { ready = true; this.onState("listening"); await updateReady(); }
            if (result) {
              const wav = pcm16Wav(result.pcm,result.sampleRate); result.pcm.fill(0);
              if (this.cancelled) return;
              // Physical capture ends as soon as the bounded packet is complete.
              // A delayed heartbeat cannot keep the microphone open.
              this.readyTask?.catch(() => {});
              await this.stop();
              try { await this.onComplete(wav,result.sampleRate); } catch (error) { this.onError(error); }
            }
          } catch (error) { await fail(error); }
        };
        this.node.onprocessorerror = () => fail(new Error("Microphone processing stopped. Ask your lecturer for another round."));
        for (const track of this.stream.getTracks()) track.addEventListener("ended", () => fail(new Error("Microphone access ended before capture completed.")));
        this.timer = setInterval(() => { if (performance.now() - this.lastFrameAt > 5000) fail(new Error("Microphone samples stopped arriving. Listening has ended.")); },1000);
        this.heartbeat = setInterval(() => { if (!this.cancelled && ready) updateReady().catch(fail); },5000);
        this.deadline = setTimeout(() => fail(new Error("Listening timed out. Ask your lecturer for another round.")),72000);
      } catch (error) { await this.stop(); throw error; }
    }
    async stop() {
      this.cancelled = true;
      clearInterval(this.timer); clearInterval(this.heartbeat); clearTimeout(this.deadline);
      this.engine?.cancel();
      if (this.node) { this.node.port.onmessage = null; this.node.disconnect(); }
      this.source?.disconnect();
      this.stream?.getTracks().forEach(track => track.stop());
      if (this.context && this.context.state !== "closed") await this.context.close().catch(() => {});
    }
  }
  const api = { CueCapture, pcm16Wav, MicrophoneCapture };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else window.AttendanceCapture = api;
})();
