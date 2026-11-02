import type { Role, ActionVerb, PurposeOfUse, ConsentMethod, Obligation } from '../schema/attestation.js';

/**
 * Policy engine. NexiFuse *consumes* policy; it does not author it (non-goal §11).
 * Evaluation is deny-overrides and fail-closed: unknown ⇒ deny, with a reason.
 *
 * Policies are plain JSON (no YAML dependency - supply-chain hygiene §5; the CLI
 * may add a YAML front-end later). High-risk actions and break-glass attach
 * obligations that must be discharged (human approval recorded) before a permit
 * counts as compliant - verify() step 7 enforces that.
 */

export interface ObligationDef {
  id: string;
  description: string;
  requiresHumanApproval?: boolean;
}

/**
 * One rule of a `Policy`. It matches a request when each list it sets (`roles`, `actions`,
 * `purposes`, `methods`) contains the request's value; an omitted list matches any value. A
 * matching rule contributes its `effect` and attaches its `obligations` ids.
 */
export interface PolicyRule {
  id: string;
  roles?: Role[];
  actions?: ActionVerb[];
  purposes?: PurposeOfUse[];
  methods?: ConsentMethod[];
  effect: 'permit' | 'deny';
  obligations?: string[];
}

/**
 * A versioned policy document (plain JSON). `evaluatePolicy` applies its `rules` deny-overrides
 * and falls back to `default` when no rule matches; `obligations` describes the obligation ids the
 * rules attach. A receipt names its policy by `id` and `version`, which `verify()` uses to reload
 * it from a `PolicyRegistry` and re-evaluate.
 */
export interface Policy {
  id: string;
  version: string;
  /** fail-closed default. */
  default: 'permit' | 'deny';
  rules: PolicyRule[];
  obligations?: ObligationDef[];
}

/** The input to `evaluatePolicy`: the actor's role, action, purpose and consent method. */
export interface PolicyRequest {
  role: Role;
  action: ActionVerb;
  purpose: PurposeOfUse;
  method: ConsentMethod;
  /** approvals already obtained (obligation ids that are discharged). */
  approvals?: string[];
}

/**
 * The output of `evaluatePolicy`: the decision, the obligations attached by matching rules (each
 * marked fulfilled or not), human-readable `reasons`, and the ids of the rules that matched.
 */
export interface PolicyResult {
  decision: 'permit' | 'deny';
  obligations: Obligation[];
  reasons: string[];
  matched: string[]; // rule ids that fired
}

function ruleMatches(rule: PolicyRule, req: PolicyRequest): boolean {
  if (rule.roles && !rule.roles.includes(req.role)) return false;
  if (rule.actions && !rule.actions.includes(req.action)) return false;
  if (rule.purposes && !rule.purposes.includes(req.purpose)) return false;
  if (rule.methods && !rule.methods.includes(req.method)) return false;
  return true;
}

/**
 * Decides `req` under `policy`, deny-overrides: a matching deny rule wins, else a matching permit
 * rule permits, else `policy.default` applies. A permit can still carry unfulfilled obligations: an
 * obligation defined with `requiresHumanApproval` is fulfilled only if its id is in
 * `req.approvals`; every other obligation, including ids the policy does not define, is fulfilled.
 */
export function evaluatePolicy(policy: Policy, req: PolicyRequest): PolicyResult {
  const matched: string[] = [];
  const reasons: string[] = [];
  const obligationIds = new Set<string>();
  let sawPermit = false;
  let sawDeny = false;

  for (const rule of policy.rules) {
    if (!ruleMatches(rule, req)) continue;
    matched.push(rule.id);
    if (rule.effect === 'deny') {
      sawDeny = true;
      reasons.push(`deny rule ${rule.id} matched`);
    } else {
      sawPermit = true;
      reasons.push(`permit rule ${rule.id} matched`);
    }
    for (const o of rule.obligations ?? []) obligationIds.add(o);
  }

  // deny-overrides; otherwise permit if a permit rule fired; otherwise fail closed.
  let decision: 'permit' | 'deny';
  if (sawDeny) decision = 'deny';
  else if (sawPermit) decision = 'permit';
  else {
    decision = policy.default;
    reasons.push(`no rule matched -> policy default (${policy.default})`);
  }

  const approvals = new Set(req.approvals ?? []);
  const defs = new Map((policy.obligations ?? []).map((o) => [o.id, o]));
  const obligations: Obligation[] = [...obligationIds].map((id) => {
    const def = defs.get(id);
    const requiresApproval = def?.requiresHumanApproval ?? false;
    const fulfilled = requiresApproval ? approvals.has(id) : true;
    return {
      id,
      fulfilled,
      note: requiresApproval && !fulfilled ? 'requires human approval (not yet recorded)' : def?.description,
    };
  });

  return { decision, obligations, reasons, matched };
}

/**
 * Default policy v3. Permits clinical reads/derivations; routes high-risk writes
 * and break-glass through human-approval obligations; denies everything else.
 */
export const DEFAULT_POLICY: Policy = {
  id: 'pol.default',
  version: '3',
  default: 'deny',
  obligations: [
    { id: 'obl.min-necessary', description: 'access limited to minimum-necessary scope' },
    { id: 'obl.human-approval', description: 'a human approved this high-risk action', requiresHumanApproval: true },
    { id: 'obl.breakglass-review', description: 'break-glass access logged for post-hoc review', requiresHumanApproval: true },
  ],
  rules: [
    // Break-glass: always allowed for clinical roles, but obligated to review.
    {
      id: 'r.breakglass',
      methods: ['break-glass'],
      roles: ['DOCTOR', 'NURSE', 'LAB_TECHNICIAN', 'PHARMACIST'],
      effect: 'permit',
      obligations: ['obl.breakglass-review'],
    },
    // High-risk mutations require human approval.
    {
      id: 'r.high-risk',
      actions: ['write', 'grant', 'revoke'],
      effect: 'permit',
      obligations: ['obl.human-approval'],
    },
    // Routine clinical read/derive.
    {
      id: 'r.clinical-read',
      roles: ['DOCTOR', 'NURSE', 'LAB_TECHNICIAN', 'PHARMACIST', 'AGENT'],
      actions: ['read', 'derive'],
      purposes: ['treatment', 'operations', 'research', 'patient-access'],
      effect: 'permit',
      obligations: ['obl.min-necessary'],
    },
    // Patients may always read their own data (subject == actor enforced upstream).
    {
      id: 'r.patient-access',
      roles: ['PATIENT'],
      actions: ['read', 'derive'],
      purposes: ['patient-access'],
      effect: 'permit',
    },
  ],
};

/**
 * Looks up a policy by `id` and `version`, or returns null. `verify()` uses it to reload the exact
 * policy a receipt names, and fails closed when it returns null.
 */
export interface PolicyRegistry {
  get(id: string, version: string): Policy | null;
}

/**
 * In-memory `PolicyRegistry` keyed by `id@version`. Holds only `DEFAULT_POLICY` when constructed
 * with no argument; `add` replaces any policy with the same id and version.
 */
export class InMemoryPolicyRegistry implements PolicyRegistry {
  #map = new Map<string, Policy>();
  constructor(policies: Policy[] = [DEFAULT_POLICY]) {
    for (const p of policies) this.add(p);
  }
  add(p: Policy): void {
    this.#map.set(`${p.id}@${p.version}`, p);
  }
  get(id: string, version: string): Policy | null {
    return this.#map.get(`${id}@${version}`) ?? null;
  }
}

/** One finding from `lintPolicy`; `path` locates it in the policy document (e.g. `rules[0].id`). */
export interface LintIssue {
  level: 'error' | 'warn';
  path: string;
  message: string;
}

/** Static validation for `nxf policy lint`. Catches misconfig before deploy. */
/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unsafe-member-access, @typescript-eslint/no-unsafe-argument, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-return -- walks an untrusted policy document; `any` is the honest type at this boundary. */
export function lintPolicy(obj: unknown): LintIssue[] {
  const issues: LintIssue[] = [];
  const err = (path: string, message: string) => issues.push({ level: 'error', path, message });
  const warn = (path: string, message: string) => issues.push({ level: 'warn', path, message });
  if (typeof obj !== 'object' || obj === null) return [{ level: 'error', path: '$', message: 'not an object' }];
  const p = obj as Record<string, any>;
  if (typeof p.id !== 'string') err('id', 'required string');
  if (typeof p.version !== 'string') err('version', 'required string');
  if (p.default !== 'permit' && p.default !== 'deny') err('default', 'must be permit|deny');
  if (p.default === 'permit') warn('default', 'default-permit violates fail-closed (tenet §5); prefer "deny"');
  if (!Array.isArray(p.rules)) {
    err('rules', 'must be an array');
    return issues;
  }
  const declaredObl = new Set((p.obligations ?? []).map((o: any) => o?.id));
  const seenRuleIds = new Set<string>();
  p.rules.forEach((rule: any, i: number) => {
    const at = `rules[${i}]`;
    if (typeof rule?.id !== 'string') err(`${at}.id`, 'required string');
    else if (seenRuleIds.has(rule.id)) err(`${at}.id`, `duplicate rule id "${rule.id}"`);
    else seenRuleIds.add(rule.id);
    if (rule?.effect !== 'permit' && rule?.effect !== 'deny') err(`${at}.effect`, 'must be permit|deny');
    for (const o of rule?.obligations ?? []) {
      if (!declaredObl.has(o)) warn(`${at}.obligations`, `obligation "${o}" is not declared in policy.obligations`);
    }
  });
  return issues;
}
