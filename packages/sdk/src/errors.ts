/** Typed errors. Fail-closed: every refusal carries a machine-readable reason. */
export class NexiFuseError extends Error {
  readonly code: string;
  readonly detail?: unknown;
  constructor(code: string, message: string, detail?: unknown) {
    super(message);
    this.name = 'NexiFuseError';
    this.code = code;
    this.detail = detail;
  }
}

/** No valid consent grant covers the request (code `consent_denied`). */
export class ConsentError extends NexiFuseError {
  constructor(message: string, detail?: unknown) {
    super('consent_denied', message, detail);
  }
}
/** The policy denied the action, or a human-review obligation is not discharged (code `policy_denied`). */
export class PolicyError extends NexiFuseError {
  constructor(message: string, detail?: unknown) {
    super('policy_denied', message, detail);
  }
}
/** A receipt or input failed shape validation (code `bad_shape`). */
export class ShapeError extends NexiFuseError {
  constructor(message: string, detail?: unknown) {
    super('bad_shape', message, detail);
  }
}
/** The requested scope is missing, or exceeds what the grant allows (code `scope_denied`). */
export class ScopeError extends NexiFuseError {
  constructor(message: string, detail?: unknown) {
    super('scope_denied', message, detail);
  }
}
