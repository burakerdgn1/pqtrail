"use strict";
// A finished verifier must not be resumed. Go schedules a timeout, then
// wasmExit sets exited, and the timeout calls _resume. That throws
// "Go program has already exited", twice when the missed-timeout loop runs.
// Each verification instantiates a new Go. This guard drops a resume aimed
// at one that has already exited, and clears its timers so the loop stops.
(function () {
  if (typeof Go !== "function" || !Go.prototype._resume) {
    throw new Error("wasm_exec.js must load before restart.js");
  }
  var resume = Go.prototype._resume;
  Go.prototype._resume = function () {
    if (this.exited) {
      if (this._scheduledTimeouts) {
        this._scheduledTimeouts.clear();
      }
      return;
    }
    return resume.call(this);
  };
})();
