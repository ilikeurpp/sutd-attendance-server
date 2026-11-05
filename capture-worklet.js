"use strict";
class AttendanceMicrophone extends AudioWorkletProcessor {
  constructor() {
    super();
    this.samples = new Float32Array(1024);
    this.used = 0;
    this.start = 0;
    this.expected = null;
  }
  process(inputs) {
    const channels = inputs[0];
    if (!channels?.length || !channels[0]?.length) return true;
    if (this.expected !== null && currentFrame !== this.expected) {
      this.used = 0; // The main receiver sees the frame gap and rejects it.
    }
    for (let index = 0; index < channels[0].length; index++) {
      if (!this.used) this.start = currentFrame + index;
      let value = 0;
      for (const channel of channels) value += channel[index] / channels.length;
      this.samples[this.used++] = value;
      if (this.used === this.samples.length) {
        this.port.postMessage({samples:this.samples,frameStart:this.start},[this.samples.buffer]);
        this.samples = new Float32Array(1024);
        this.used = 0;
      }
    }
    this.expected = currentFrame + channels[0].length;
    return true;
  }
}
registerProcessor("attendance-microphone", AttendanceMicrophone);
