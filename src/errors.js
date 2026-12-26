export class SandboxError extends Error {
  constructor(message, { code = "SANDBOX_ERROR", exitCode = 1, details } = {}) {
    super(message);
    this.name = "SandboxError";
    this.code = code;
    this.exitCode = exitCode;
    this.details = details;
  }
}

export class ValidationError extends SandboxError {
  constructor(errors) {
    super("Sandbox specification is invalid.", {
      code: "INVALID_SPEC",
      exitCode: 2,
      details: errors,
    });
    this.name = "ValidationError";
  }
}
