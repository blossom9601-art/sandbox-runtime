// Capability observations are bounded, shared between simultaneous readers,
// and never authorize or replay a workload operation.
export class RuntimeProbeCache {
  #cached = null;
  #pending = null;
  #failures = 0;
  #generation = 0;

  constructor({ clock = () => performance.now(), successMs = 30_000,
    failureMs = 5_000, maximumFailureMs = 60_000 } = {}) {
    if (![successMs, failureMs, maximumFailureMs].every(Number.isSafeInteger) ||
        successMs < 0 || successMs > 60_000 || failureMs < 1_000 ||
        maximumFailureMs < failureMs || maximumFailureMs > 300_000) {
      throw new TypeError("Runtime probe cache intervals are invalid.");
    }
    this.clock = clock;
    this.successMs = successMs;
    this.failureMs = failureMs;
    this.maximumFailureMs = maximumFailureMs;
  }

  invalidate() { this.#cached = null; this.#generation += 1; }

  async read(observe) {
    if (this.#pending) {
      const pending = this.#pending;
      const result = await pending.promise;
      return pending.generation === this.#generation ? result : await this.read(observe);
    }
    if (this.#cached && this.clock() < this.#cached.expiresAt) {
      return Object.freeze({ ...this.#cached.result, observation: Object.freeze({
        ...this.#cached.result.observation, cached: true,
        recheckAfterMs: Math.max(0, Math.ceil(this.#cached.expiresAt - this.clock())),
      }) });
    }
    const generation = this.#generation;
    const promise = (async () => {
      const result = await observe();
      if (typeof result?.available !== "boolean") {
        throw new TypeError("Runtime probe observation is invalid.");
      }
      this.#failures = result.available ? 0 : Math.min(16, this.#failures + 1);
      const interval = result.available ? this.successMs : Math.min(
        this.maximumFailureMs, this.failureMs * 2 ** (this.#failures - 1));
      const checkedAt = Date.now();
      const observed = Object.freeze({ ...result, observation: Object.freeze({
        checkedAt: new Date(checkedAt).toISOString(),
        validUntil: new Date(checkedAt + interval).toISOString(),
        recheckAfterMs: interval, cached: false,
      }) });
      if (generation === this.#generation) {
        this.#cached = { result: observed, expiresAt: this.clock() + interval };
      }
      return observed;
    })();
    this.#pending = { promise, generation };
    try { return await promise; }
    finally { if (this.#pending?.promise === promise) this.#pending = null; }
  }
}
