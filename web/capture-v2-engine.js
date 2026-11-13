"use strict";

// V2 retains the complete bounded microphone timeline. This module never
// detects the cue, decodes digits, or accesses the account credential database.
(() => {
  const CHUNK_BYTES = 262144;
  const MAX_SECONDS = 330;
  const RATES = [32000, 44100, 48000];
  const DATABASE = "sutd-attendance-recordings-v2";
  const MAX_QUEUED_BYTES = CHUNK_BYTES * 4;
  const hex = bytes => [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
  const id = () => hex(crypto.getRandomValues(new Uint8Array(16)));
  const hash = async bytes => hex(await crypto.subtle.digest("SHA-256", bytes));
  const validId = value => typeof value === "string" && /^[a-f0-9]{32}$/.test(value);

  function transactionDone(tx, result) {
    return new Promise((resolve, reject) => {
      tx.oncomplete = () => resolve(typeof result === "function" ? result() : result);
      tx.onabort = tx.onerror = () => reject(new Error("Recording storage failed. The microphone has been stopped; ask your lecturer for help."));
    });
  }

  class RecordingStore {
    async open() {
      return new Promise((resolve, reject) => {
        const req = indexedDB.open(DATABASE, 1);
        req.onupgradeneeded = () => {
          const records = req.result.createObjectStore("records", { keyPath: "id" });
          records.createIndex("accountRound", ["accountId", "roundId"], { unique: true });
          req.result.createObjectStore("chunks", { keyPath: ["recordingId", "index"] });
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(new Error("This browser cannot retain the full recording. Check private browsing or storage settings."));
        req.onblocked = () => reject(new Error("Close older attendance tabs before opening recording storage."));
      });
    }
    async create(record) {
      if (!validId(record.id) || !validId(record.roundId) || !RATES.includes(record.sampleRate)) throw new Error("Invalid local recording identity.");
      const db = await this.open();
      try {
        const tx = db.transaction("records", "readwrite"), store = tx.objectStore("records");
        let winner = record;
        const req = store.index("accountRound").get([record.accountId, record.roundId]);
        req.onsuccess = () => { if (req.result) winner = req.result; else store.add(record); };
        return await transactionDone(tx, () => winner);
      } finally { db.close(); }
    }
    async get(recordingId) {
      const db = await this.open();
      try { const tx = db.transaction("records", "readonly"), req = tx.objectStore("records").get(recordingId); return await transactionDone(tx, () => req.result || null); }
      finally { db.close(); }
    }
    async find(accountId, roundId) {
      const db = await this.open();
      try { const tx = db.transaction("records", "readonly"), req = tx.objectStore("records").index("accountRound").get([accountId, roundId]); return await transactionDone(tx, () => req.result || null); }
      finally { db.close(); }
    }
    async update(recordingId, patch) {
      const db = await this.open();
      try {
        const tx = db.transaction("records", "readwrite"), store = tx.objectStore("records");
        let value = null;
        const req = store.get(recordingId);
        req.onsuccess = () => { if (req.result) { value = { ...req.result, ...patch, id: recordingId }; store.put(value); } };
        return await transactionDone(tx, () => value);
      } finally { db.close(); }
    }
    async putChunk(recordingId, index, bytes, sha256) {
      const db = await this.open();
      try {
        const tx = db.transaction(["records", "chunks"], "readwrite"), records = tx.objectStore("records"), chunks = tx.objectStore("chunks");
        const req = records.get(recordingId);
        req.onsuccess = () => {
          if (!req.result || req.result.state !== "recording") { tx.abort(); return; }
          chunks.add({ recordingId, index, bytes, sha256 });
          records.put({ ...req.result, chunkCount: index + 1, updatedAt: Date.now() });
        };
        return await transactionDone(tx);
      } finally { db.close(); }
    }
    async chunk(recordingId, index) {
      const db = await this.open();
      try { const tx = db.transaction("chunks", "readonly"), req = tx.objectStore("chunks").get([recordingId, index]); return await transactionDone(tx, () => req.result || null); }
      finally { db.close(); }
    }
    async allChunks(recordingId) {
      const db = await this.open();
      try {
        const tx = db.transaction("chunks", "readonly");
        const req = tx.objectStore("chunks").getAll(IDBKeyRange.bound([recordingId, 0], [recordingId, Number.MAX_SAFE_INTEGER]));
        return await transactionDone(tx, () => (req.result || []).sort((a, b) => a.index - b.index));
      } finally { db.close(); }
    }
    async remove(recordingId) {
      const db = await this.open();
      try {
        const tx = db.transaction(["records", "chunks"], "readwrite");
        tx.objectStore("records").delete(recordingId);
        tx.objectStore("chunks").delete(IDBKeyRange.bound([recordingId, 0], [recordingId, Number.MAX_SAFE_INTEGER]));
        return await transactionDone(tx);
      } finally { db.close(); }
    }
    async list() {
      const db = await this.open();
      try { const tx = db.transaction("records", "readonly"), req = tx.objectStore("records").getAll(); return await transactionDone(tx, () => req.result || []); }
      finally { db.close(); }
    }
    async purge(predicate) { for (const record of await this.list()) if (predicate(record)) await this.remove(record.id); }
    async capacity(rate) {
      if (!navigator.storage?.estimate) return;
      const usage = await navigator.storage.estimate(), need = rate * MAX_SECONDS * 2 + 8 * 1024 * 1024;
      if (Number.isFinite(usage.quota) && Number.isFinite(usage.usage) && usage.quota - usage.usage < need) throw new Error("This browser does not have enough free space for the full waiting recording. Free storage or ask your lecturer for another arrangement.");
    }
  }

  class WholeTimeline {
    constructor(store, record, onFault = () => {}) {
      if (!validId(record.id) || !RATES.includes(record.sampleRate)) throw new Error("The recording needs a supported native sample rate and identity.");
      this.store = store; this.record = record; this.rate = record.sampleRate; this.onFault = onFault;
      this.total = 0; this.firstFrame = null; this.buffer = new Uint8Array(CHUNK_BYTES); this.used = 0;
      this.chunkCount = 0; this.hashes = []; this.pendingBytes = 0; this.chain = Promise.resolve();
      this.accepting = true; this.cancelled = false; this.error = null;
    }
    emit(bytes) {
      if (this.pendingBytes + bytes.byteLength > MAX_QUEUED_BYTES) {
        bytes.fill(0);
        throw new Error("Recording storage could not keep up. No audio was silently dropped; ask your lecturer for another round.");
      }
      const index = this.chunkCount++;
      this.pendingBytes += bytes.byteLength;
      this.chain = this.chain.then(async () => {
        try {
          if (this.cancelled || this.error) return;
          const digest = await hash(bytes);
          if (this.cancelled) return;
          await this.store.putChunk(this.record.id, index, bytes, digest);
          this.hashes[index] = digest;
        } finally { this.pendingBytes -= bytes.byteLength; bytes.fill(0); }
      }).catch(error => { if (!this.error && !this.cancelled) { this.error = error; const notify = this.accepting; this.accepting = false; if (notify) this.onFault(error); } });
    }
    push(samples, frameStart) {
      if (!this.accepting || this.cancelled) return { total: this.total, hardLimit: this.total >= this.rate * MAX_SECONDS };
      if (!(samples instanceof Float32Array) || !samples.length || !Number.isSafeInteger(frameStart) || frameStart < 0) throw new Error("The microphone did not provide valid audio frames.");
      if (this.firstFrame === null) this.firstFrame = frameStart;
      if (frameStart !== this.firstFrame + this.total) throw new Error("Microphone frames were interrupted. This recording cannot be repaired with invented samples.");
      for (const sample of samples) if (!Number.isFinite(sample)) throw new Error("The microphone returned non-finite audio samples.");
      const count = Math.min(samples.length, this.rate * MAX_SECONDS - this.total);
      for (let i = 0; i < count; i++) {
        const value = Math.max(-1, Math.min(1, samples[i]));
        const pcm = Math.round(value < 0 ? value * 32768 : value * 32767);
        this.buffer[this.used++] = pcm & 255; this.buffer[this.used++] = (pcm >> 8) & 255;
        if (this.used === CHUNK_BYTES) { const bytes = this.buffer; this.buffer = new Uint8Array(CHUNK_BYTES); this.used = 0; this.emit(bytes); }
      }
      this.total += count;
      return { total: this.total, hardLimit: this.total >= this.rate * MAX_SECONDS };
    }
    freeze(reason, normalTail) {
      if (!this.freezePromise) this.freezePromise = this.finish(reason, normalTail);
      return this.freezePromise;
    }
    async finish(reason, normalTail) {
      if (this.cancelled) throw new Error("Recording was cancelled.");
      this.accepting = false;
      await this.chain;
      if (this.error) throw this.error;
      if (this.cancelled) throw new Error("Recording was cancelled.");
      if (this.used) { const bytes = this.buffer.slice(0, this.used); this.buffer.fill(0); this.used = 0; this.emit(bytes); await this.chain; }
      if (this.error) throw this.error;
      if (this.cancelled || !this.total) throw new Error("No complete microphone recording is available.");
      // WebCrypto is deliberately used instead of a custom streaming hash. Only
      // bounded PCM16 bytes are assembled; no whole Float32 timeline is kept.
      let whole = new Uint8Array(this.total * 2);
      try {
        let offset = 0;
        const retained = typeof this.store.allChunks === "function" ? await this.store.allChunks(this.record.id) : null;
        for (let index = 0; index < this.chunkCount; index++) {
          if (this.cancelled) throw new Error("Recording was cancelled.");
          const chunk = retained ? (retained[index]?.index === index ? retained[index] : retained.find(c => c.index === index)) : await this.store.chunk(this.record.id, index);
          if (!chunk || chunk.sha256 !== this.hashes[index] || !chunk.bytes.byteLength || chunk.bytes.byteLength > CHUNK_BYTES || chunk.bytes.byteLength % 2 || (index < this.chunkCount - 1 && chunk.bytes.byteLength !== CHUNK_BYTES)) throw new Error("A retained audio chunk is missing or changed.");
          try {
            if (await hash(chunk.bytes) !== this.hashes[index]) throw new Error("A retained audio chunk changed before sealing.");
            if (this.cancelled) throw new Error("Recording was cancelled.");
            whole.set(chunk.bytes, offset); offset += chunk.bytes.byteLength;
          } finally { chunk.bytes.fill(0); }
        }
        if (offset !== whole.byteLength) throw new Error("The retained sample count does not match its chunks.");
        const pcmHash = await hash(whole);
        if (this.cancelled) throw new Error("Recording was cancelled.");
        const manifest = { sample_rate: this.rate, sample_count: this.total, pcm_sha256: pcmHash,
          chunk_size_bytes: CHUNK_BYTES, chunk_count: this.chunkCount, chunk_sha256: this.hashes.slice() };
        const record = await this.store.update(this.record.id, { state: "sealed_local", sampleCount: this.total, manifest,
          stopReason: reason, normalTail: Boolean(normalTail), updatedAt: Date.now() });
        if (!record) throw new Error("The local recording was discarded before sealing.");
        return record;
      } finally { whole?.fill(0); whole = null; this.buffer.fill(0); }
    }
    async cancel() {
      this.cancelled = true; this.accepting = false; this.buffer.fill(0);
      await this.chain.catch(() => {});
      await this.freezePromise?.catch(() => {});
      await this.store.remove(this.record.id);
    }
  }

  class WholeMicrophone {
    constructor(onFrames, onFault) { this.onFrames = onFrames; this.onFault = onFault; this.cancelled = false; }
    async prepare() {
      if (!globalThis.isSecureContext || !navigator.mediaDevices?.getUserMedia || !globalThis.AudioWorkletNode || !globalThis.indexedDB) throw new Error("Open the trusted HTTPS portal in a browser with microphone and local recording support.");
      this.context = new AudioContext(); await this.context.resume();
      if (this.cancelled) throw new Error("Microphone setup was cancelled.");
      if (!RATES.includes(this.context.sampleRate)) { this.stop(); throw new Error("This browser's native microphone rate is unsupported. Supported rates are 32, 44.1 and 48 kHz."); }
      return this.context.sampleRate;
    }
    async start() {
      if (this.cancelled) return;
      try {
        this.stream = await navigator.mediaDevices.getUserMedia({ audio: { channelCount: 1, echoCancellation: false, noiseSuppression: false, autoGainControl: false }, video: false });
        if (this.cancelled) { this.stop(); return; }
        await this.context.audioWorklet.addModule("/capture-worklet.js");
        if (this.cancelled) { this.stop(); return; }
        if (this.context.state !== "running") await this.context.resume();
        if (this.cancelled) { this.stop(); return; }
        this.node = new AudioWorkletNode(this.context, "attendance-microphone", { numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [1] });
        this.source = this.context.createMediaStreamSource(this.stream);
        this.node.port.onmessage = event => {
          if (this.cancelled) return;
          try { this.lastFrame = performance.now(); this.onFrames(event.data.samples, event.data.frameStart); }
          catch (error) { this.fail(error); }
        };
        this.node.onprocessorerror = () => this.fail(new Error("Microphone processing stopped. This recording needs a new round."));
        this.lastFrame = performance.now(); this.source.connect(this.node); this.node.connect(this.context.destination);
        for (const track of this.stream.getTracks()) track.addEventListener("ended", () => this.fail(new Error("Microphone access ended before the recording finished.")));
        this.watchdog = setInterval(() => { if (performance.now() - this.lastFrame > 5000) this.fail(new Error("Microphone frames stopped arriving. The recording has stopped.")); }, 1000);
      } catch (error) { this.stop(); throw error; }
    }
    fail(error) { if (this.cancelled) return; this.stop(); this.onFault(error); }
    stop() {
      this.cancelled = true; clearInterval(this.watchdog);
      if (this.node) { this.node.port.onmessage = null; try { this.node.disconnect(); } catch {} }
      try { this.source?.disconnect(); } catch {}
      this.stream?.getTracks().forEach(track => track.stop());
      if (this.context && this.context.state !== "closed") this.context.close().catch(() => {});
    }
  }

  class RoundTracker {
    constructor() { this.value = null; }
    update(value) {
      if (!value) { this.value = null; return null; }
      if (!validId(value.id) || value.protocol !== "sutd-capture-v2") throw new Error("The server returned a different recording protocol.");
      if (this.value?.id === value.id) {
        const previous = this.value, rank = { prepared: 0, started: 1, closed: 2 };
        if ((value.playback?.version ?? -1) < (previous.playback?.version ?? -1) || (rank[value.state] ?? -1) < (rank[previous.state] ?? -1)) return previous;
      }
      this.value = value; return value;
    }
  }

  class SequentialUpload {
    constructor(store, ctx, record, onProgress = () => {}) { this.store = store; this.ctx = ctx; this.record = record; this.onProgress = onProgress; }
    check() {
      if (!this.ctx.current() || this.ctx.account()?.id !== this.record.accountId) throw new Error("The recording account or page changed. Sending stopped.");
      if (this.ctx.remaining() <= 0 || this.ctx.sessionExpiresAt() !== this.record.sessionExpiry) throw new Error("The original recording session ended. Sending stopped.");
    }
    async requestWithRetry(path, method, body, options = {}) {
      for (let attempt = 0; ; attempt++) {
        this.check();
        try {
          return await this.ctx.request(path, method, body, options);
        } catch (error) {
          this.check();
          const transient = error?.status === 503 || error?.status === 429 || error?.status === 502 || error?.status === 504;
          if (!transient || attempt >= 5 || error?.name === "AbortError") throw error;
          const retryMs = Number.isFinite(error.retryAfterSeconds) ? error.retryAfterSeconds * 1000 : 0;
          const delayMs = Math.min(4500, Math.max(retryMs, 500 * Math.pow(1.6, attempt)) + Math.random() * 450);
          await new Promise(resolve => setTimeout(resolve, delayMs));
        }
      }
    }
    async run(round) {
      this.check();
      if (round?.id !== this.record.roundId || round.playback?.state !== "completed" || !Number.isFinite(round.playback.finished_at)) throw new Error("Wait for confirmed Pi playback completion before sending any audio.");
      const rid = this.record.id, manifest = this.record.manifest;
      if (!manifest || !RATES.includes(manifest.sample_rate) || manifest.sample_rate !== this.record.sampleRate || !Number.isSafeInteger(manifest.sample_count) || manifest.sample_count < 1 || manifest.sample_count > manifest.sample_rate * MAX_SECONDS || manifest.chunk_size_bytes !== CHUNK_BYTES || !Array.isArray(manifest.chunk_sha256) || manifest.chunk_count !== manifest.chunk_sha256.length || manifest.chunk_count !== Math.ceil(manifest.sample_count * 2 / CHUNK_BYTES) || !/^[a-f0-9]{64}$/.test(manifest.pcm_sha256) || manifest.chunk_sha256.some(value => !/^[a-f0-9]{64}$/.test(value))) throw new Error("The retained recording has no valid immutable manifest.");
      const status = await this.requestWithRetry(`/api/v2/recordings/${rid}`); this.check();
      const statusFetchedAt = performance.now();
      const baseServerNow = Number.isFinite(status.server_time) ? status.server_time : Date.now() / 1000;
      const liveServerNow = () => baseServerNow + (performance.now() - statusFetchedAt) / 1000;
      let remote = status.recording;
      if (remote?.id !== rid || remote.round_id !== this.record.roundId) throw new Error("The server returned a different recording.");
      if (["queued", "processing", "complete"].includes(remote.state)) return { recording: remote, reconciled: true };
      if (["cancelled", "expired"].includes(remote.state)) throw new Error("This recording is cancelled or expired. Ask your lecturer for another round.");
      const received = new Map();
      for (const part of remote.received_chunks || []) {
        const expected = Math.min(CHUNK_BYTES, manifest.sample_count * 2 - part.index * CHUNK_BYTES);
        if (!Number.isInteger(part.index) || part.index < 0 || part.index >= manifest.chunk_count || received.has(part.index) || part.bytes !== expected) throw new Error("The server's retained chunk list does not match this recording.");
        received.set(part.index, part.bytes);
      }
      let sent = [...received.values()].reduce((sum, bytes) => sum + bytes, 0);
      await this.store.update(rid, { state: "uploading_local", updatedAt: Date.now() }); this.check();
      this.onProgress(sent, manifest.sample_count * 2, "Uploading the retained recording");
      for (let index = 0; index < manifest.chunk_count; index++) {
        this.check(); if (received.has(index)) continue;
        const chunk = await this.store.chunk(rid, index); this.check();
        if (!chunk || chunk.sha256 !== manifest.chunk_sha256[index]) throw new Error("A retained recording chunk is missing.");
        try {
          const expected = Math.min(CHUNK_BYTES, manifest.sample_count * 2 - index * CHUNK_BYTES);
          if (chunk.bytes.byteLength !== expected || await hash(chunk.bytes) !== manifest.chunk_sha256[index]) throw new Error("A retained recording chunk changed. Sending stopped.");
          this.check();
          const acknowledgement = await this.requestWithRetry(`/api/v2/recordings/${rid}/chunks/${index}`, "PUT", chunk.bytes,
            { raw: true, contentType: "application/octet-stream", headers: { "X-Chunk-SHA256": manifest.chunk_sha256[index] }, timeoutMs: 15000 });
          this.check();
          if (acknowledgement.index !== index || acknowledgement.bytes !== expected) throw new Error("The server did not acknowledge the exact audio chunk.");
          sent += expected; this.onProgress(sent, manifest.sample_count * 2, "Uploading the retained recording");
        } finally { chunk.bytes.fill(0); }
      }
      this.check(); this.onProgress(sent, manifest.sample_count * 2, "Signing the immutable recording manifest");
      let saved = await this.store.get(rid); this.check();
      if (!saved) throw new Error("The local recording was discarded.");
      for (let sealAttempt = 0; sealAttempt < 2; sealAttempt++) {
        if (!saved.challenge || saved.challenge.expires_at <= liveServerNow() + 5) {
          const challenge = await this.requestWithRetry(`/api/v2/recordings/${rid}/seal-challenge`, "POST", manifest); this.check();
          saved = await this.store.update(rid, { challenge, signature: null, updatedAt: Date.now() }); this.check();
        }
        if (!saved) throw new Error("The local recording was discarded.");
        if (!saved.signature) {
          const signature = await this.ctx.sign(saved.challenge); this.check();
          saved = await this.store.update(rid, { signature, updatedAt: Date.now() }); this.check();
        }
        if (!saved) throw new Error("The local recording was discarded.");
        try {
          const result = await this.requestWithRetry(`/api/v2/recordings/${rid}/seal`, "POST", { challenge_id: saved.challenge.challenge_id, signature: saved.signature });
          this.check();
          if (result.recording?.id !== rid || !["queued", "processing", "complete"].includes(result.recording.state)) throw new Error("The server did not confirm the complete recording.");
          return result;
        } catch (error) {
          if (sealAttempt === 0 && error?.code === "seal_expired") {
            saved = await this.store.update(rid, { challenge: null, signature: null, updatedAt: Date.now() }); this.check();
            continue;
          }
          throw error;
        }
      }
    }
  }

  const api = { CHUNK_BYTES, MAX_SECONDS, RATES, DATABASE, RecordingStore, WholeTimeline, WholeMicrophone, RoundTracker, SequentialUpload, hash, id, validId };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else globalThis.AttendanceCaptureV2 = api;
})();
