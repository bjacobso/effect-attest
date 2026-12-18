import { Effect, Schema } from "effect";
import { AttestationSpecError } from "./Diagnostic.js";

export const ScalarValue = Schema.Union([Schema.String, Schema.Finite, Schema.Boolean]);
export type ScalarValue = typeof ScalarValue.Type;

export const FileObject = Schema.Struct({
  name: Schema.String,
  sha256: Schema.String,
  mediaType: Schema.optional(Schema.String),
  bytes: Schema.optional(Schema.Int),
});
export type FileObject = typeof FileObject.Type;

export const FieldValue = Schema.Union([Schema.String, Schema.Finite, Schema.Boolean, FileObject]);
export type FieldValue = typeof FieldValue.Type;

export type FieldValues = Readonly<Record<string, FieldValue>>;

export type Expr =
  | { readonly op: "eq"; readonly field: string; readonly value: ScalarValue }
  | { readonly op: "neq"; readonly field: string; readonly value: ScalarValue }
  | { readonly op: "in"; readonly field: string; readonly values: ReadonlyArray<ScalarValue> }
  | { readonly op: "known"; readonly field: string }
  | { readonly op: "lt"; readonly field: string; readonly value: number | string }
  | { readonly op: "gt"; readonly field: string; readonly value: number | string }
  | { readonly op: "and"; readonly clauses: ReadonlyArray<Expr> }
  | { readonly op: "or"; readonly clauses: ReadonlyArray<Expr> }
  | { readonly op: "not"; readonly clause: Expr };

export const Expr: Schema.Codec<Expr> = Schema.suspend(() =>
  Schema.Union([
    Schema.Struct({ op: Schema.Literal("eq"), field: Schema.String, value: ScalarValue }),
    Schema.Struct({ op: Schema.Literal("neq"), field: Schema.String, value: ScalarValue }),
    Schema.Struct({
      op: Schema.Literal("in"),
      field: Schema.String,
      values: Schema.Array(ScalarValue),
    }),
    Schema.Struct({ op: Schema.Literal("known"), field: Schema.String }),
    Schema.Struct({
      op: Schema.Literal("lt"),
      field: Schema.String,
      value: Schema.Union([Schema.Finite, Schema.String]),
    }),
    Schema.Struct({
      op: Schema.Literal("gt"),
      field: Schema.String,
      value: Schema.Union([Schema.Finite, Schema.String]),
    }),
    Schema.Struct({ op: Schema.Literal("and"), clauses: Schema.Array(Expr) }),
    Schema.Struct({ op: Schema.Literal("or"), clauses: Schema.Array(Expr) }),
    Schema.Struct({ op: Schema.Literal("not"), clause: Expr }),
  ]),
);

export type TruthValue = "true" | "false" | "unknown";

const isValueKnown = (values: Readonly<Record<string, FieldValue | undefined>>, field: string) => {
  if (!Object.hasOwn(values, field)) return false;
  const val = values[field];
  if (val === undefined) return false;
  if (typeof val === "string" && val.trim().length === 0) return false;
  return true;
};

/**
 * Pure 3-valued Kleene evaluator for `Expr`.
 * Comparisons against an unprovided field evaluate to `"unknown"` rather than
 * falsely triggering `neq` before upstream steps have executed.
 */
export const evaluateExpr3 = (
  expr: Expr,
  values: Readonly<Record<string, FieldValue | undefined>>,
): TruthValue => {
  switch (expr.op) {
    case "known":
      return isValueKnown(values, expr.field) ? "true" : "false";
    case "eq": {
      if (!isValueKnown(values, expr.field)) return "unknown";
      return values[expr.field] === expr.value ? "true" : "false";
    }
    case "neq": {
      if (!isValueKnown(values, expr.field)) return "unknown";
      return values[expr.field] !== expr.value ? "true" : "false";
    }
    case "in": {
      if (!isValueKnown(values, expr.field)) return "unknown";
      const current = values[expr.field];
      return typeof current !== "object" && expr.values.includes(current as ScalarValue)
        ? "true"
        : "false";
    }
    case "lt": {
      if (!isValueKnown(values, expr.field)) return "unknown";
      const current = values[expr.field];
      if (typeof current === "number" && typeof expr.value === "number") {
        return current < expr.value ? "true" : "false";
      }
      if (typeof current === "string" && typeof expr.value === "string") {
        return current < expr.value ? "true" : "false";
      }
      return "false";
    }
    case "gt": {
      if (!isValueKnown(values, expr.field)) return "unknown";
      const current = values[expr.field];
      if (typeof current === "number" && typeof expr.value === "number") {
        return current > expr.value ? "true" : "false";
      }
      if (typeof current === "string" && typeof expr.value === "string") {
        return current > expr.value ? "true" : "false";
      }
      return "false";
    }
    case "not": {
      const inner = evaluateExpr3(expr.clause, values);
      return inner === "true" ? "false" : inner === "false" ? "true" : "unknown";
    }
    case "and": {
      let sawUnknown = false;
      for (const clause of expr.clauses) {
        const res = evaluateExpr3(clause, values);
        if (res === "false") return "false";
        if (res === "unknown") sawUnknown = true;
      }
      return sawUnknown ? "unknown" : "true";
    }
    case "or": {
      let sawUnknown = false;
      for (const clause of expr.clauses) {
        const res = evaluateExpr3(clause, values);
        if (res === "true") return "true";
        if (res === "unknown") sawUnknown = true;
      }
      return sawUnknown ? "unknown" : "false";
    }
  }
};

/**
 * Closed-world boolean evaluation of `Expr` (`"true"` -> `true`, `"false" | "unknown"` -> `false`).
 */
export const evaluateExpr = (
  expr: Expr,
  values: Readonly<Record<string, FieldValue | undefined>>,
): boolean => evaluateExpr3(expr, values) === "true";

export const exprFields = (expr: Expr): ReadonlySet<string> => {
  const acc = new Set<string>();
  const visit = (node: Expr): void => {
    switch (node.op) {
      case "eq":
      case "neq":
      case "in":
      case "known":
      case "lt":
      case "gt":
        acc.add(node.field);
        break;
      case "not":
        visit(node.clause);
        break;
      case "and":
      case "or":
        for (const clause of node.clauses) visit(clause);
        break;
    }
  };
  visit(expr);
  return acc;
};

const formatScalar = (value: ScalarValue): string =>
  typeof value === "string" ? `'${value}'` : String(value);

const describeNode = (expr: Expr, parentOp?: "and" | "or" | "not"): string => {
  switch (expr.op) {
    case "eq":
      return `${expr.field} is ${formatScalar(expr.value)}`;
    case "neq":
      return `${expr.field} is not ${formatScalar(expr.value)}`;
    case "in":
      return `${expr.field} is one of [${expr.values.map(formatScalar).join(", ")}]`;
    case "known":
      return `${expr.field} is provided`;
    case "lt":
      return `${expr.field} is less than ${formatScalar(expr.value)}`;
    case "gt":
      return `${expr.field} is greater than ${formatScalar(expr.value)}`;
    case "not":
      if (expr.clause.op === "known") {
        return `${expr.clause.field} is not provided`;
      }
      return `not (${describeNode(expr.clause, "not")})`;
    case "and": {
      const joined = expr.clauses.map((c) => describeNode(c, "and")).join(" and ");
      return parentOp === "not" ? `(${joined})` : joined;
    }
    case "or": {
      const joined = expr.clauses.map((c) => describeNode(c, "or")).join(" or ");
      return parentOp === "and" || parentOp === "not" ? `(${joined})` : joined;
    }
  }
};

/**
 * Renders a human-readable English description of a condition `Expr`,
 * optionally prefixed with a qualifier like `"required when"` or `"shown when"`.
 */
export const describeExpr = (expr: Expr, prefix?: string): string => {
  const body = describeNode(expr);
  return prefix !== undefined && prefix.length > 0 ? `${prefix} ${body}` : body;
};

export const RoleKind = Schema.Literals(["human", "agent", "connector"]);
export type RoleKind = typeof RoleKind.Type;

export const RoleSpec = Schema.Struct({
  id: Schema.String,
  kind: RoleKind,
  label: Schema.String,
});
export type RoleSpec = typeof RoleSpec.Type;

export const FieldType = Schema.Literals(["string", "number", "boolean", "date", "choice", "file"]);
export type FieldType = typeof FieldType.Type;

export const FieldSpec = Schema.Struct({
  id: Schema.String,
  type: FieldType,
  label: Schema.String,
  required: Schema.optional(Schema.Boolean),
  sensitive: Schema.optional(Schema.Boolean),
  choices: Schema.optional(Schema.Array(Schema.String)),
  showWhen: Schema.optional(Expr),
  requiredWhen: Schema.optional(Expr),
  pattern: Schema.optional(Schema.String),
});
export type FieldSpec = typeof FieldSpec.Type;

export const StepKind = Schema.Literals(["form", "review", "ai_check", "connector_call"]);
export type StepKind = typeof StepKind.Type;

export const StepSpec = Schema.Struct({
  id: Schema.String,
  role: Schema.String,
  kind: StepKind,
  fields: Schema.Array(Schema.String),
  after: Schema.Array(Schema.String),
  when: Schema.optional(Expr),
  requiresSignature: Schema.optional(Schema.Boolean),
  statement: Schema.optional(Schema.String),
  reworkTarget: Schema.optional(Schema.String),
});
export type StepSpec = typeof StepSpec.Type;

export const RuleSpec = Schema.Struct({
  code: Schema.String,
  message: Schema.String,
  field: Schema.optional(Schema.String),
  when: Schema.optional(Expr),
  require: Expr,
});
export type RuleSpec = typeof RuleSpec.Type;

export const AttestationSpec = Schema.Struct({
  id: Schema.String,
  version: Schema.String,
  title: Schema.String,
  roles: Schema.Array(RoleSpec),
  fields: Schema.Array(FieldSpec),
  steps: Schema.Array(StepSpec),
  rules: Schema.Array(RuleSpec),
});
export type AttestationSpec = typeof AttestationSpec.Type;

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/u;

const isValidIsoDate = (value: string): boolean => {
  if (!ISO_DATE_RE.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
};

export const isValidFieldValue = (field: FieldSpec, value: FieldValue): boolean => {
  switch (field.type) {
    case "string": {
      if (typeof value !== "string" || value.trim().length === 0) return false;
      if (field.pattern !== undefined) {
        try {
          const re = new RegExp(field.pattern, "u");
          if (!re.test(value)) return false;
        } catch {
          return false;
        }
      }
      return true;
    }
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "boolean":
      return typeof value === "boolean";
    case "date":
      return typeof value === "string" && isValidIsoDate(value);
    case "choice":
      return typeof value === "string" && (field.choices?.includes(value) ?? false);
    case "file": {
      if (typeof value === "string") return value.trim().length > 0;
      if (typeof value === "object" && value !== null) {
        return value.name.trim().length > 0 && /^[a-f0-9]{64}$/iu.test(value.sha256);
      }
      return false;
    }
  }
};

const expectedRoleKindForStep = (kind: StepKind): RoleKind => {
  switch (kind) {
    case "form":
    case "review":
      return "human";
    case "ai_check":
      return "agent";
    case "connector_call":
      return "connector";
  }
};

export const ancestorsOf = (spec: AttestationSpec, stepId: string): ReadonlySet<string> => {
  const byId = new Map(spec.steps.map((s) => [s.id, s]));
  const visited = new Set<string>();
  const visit = (id: string): void => {
    const step = byId.get(id);
    if (!step) return;
    for (const parent of step.after) {
      if (!visited.has(parent)) {
        visited.add(parent);
        visit(parent);
      }
    }
  };
  visit(stepId);
  return visited;
};

export const descendantsOf = (spec: AttestationSpec, stepId: string): ReadonlySet<string> => {
  const visited = new Set<string>();
  const visit = (current: string): void => {
    for (const candidate of spec.steps) {
      if (candidate.after.includes(current) && !visited.has(candidate.id)) {
        visited.add(candidate.id);
        visit(candidate.id);
      }
    }
  };
  visit(stepId);
  return visited;
};

export const topologicalSteps = (spec: AttestationSpec): ReadonlyArray<StepSpec> | undefined => {
  const byId = new Map(spec.steps.map((s) => [s.id, s]));
  const inDegree = new Map<string, number>();
  const dependents = new Map<string, Array<string>>();

  for (const step of spec.steps) {
    inDegree.set(step.id, 0);
    dependents.set(step.id, []);
  }

  for (const step of spec.steps) {
    for (const dep of step.after) {
      if (!byId.has(dep)) return undefined;
      inDegree.set(step.id, (inDegree.get(step.id) ?? 0) + 1);
      dependents.get(dep)?.push(step.id);
    }
  }

  const queue: Array<string> = [];
  for (const step of spec.steps) {
    if ((inDegree.get(step.id) ?? 0) === 0) {
      queue.push(step.id);
    }
  }

  const ordered: Array<StepSpec> = [];
  while (queue.length > 0) {
    const id = queue.shift()!;
    const step = byId.get(id);
    if (step) ordered.push(step);
    for (const child of dependents.get(id) ?? []) {
      const next = (inDegree.get(child) ?? 0) - 1;
      inDegree.set(child, next);
      if (next === 0) queue.push(child);
    }
  }

  return ordered.length === spec.steps.length ? ordered : undefined;
};

export const validateAttestationSpecIssues = (spec: AttestationSpec): ReadonlyArray<string> => {
  const issues: Array<string> = [];

  if (spec.id.trim().length === 0) issues.push("Attestation id must be non-empty.");
  if (spec.version.trim().length === 0) issues.push("Attestation version must be non-empty.");
  if (spec.title.trim().length === 0) issues.push("Attestation title must be non-empty.");
  if (spec.roles.length === 0) issues.push("Attestation must declare at least one role.");
  if (spec.steps.length === 0) issues.push("Attestation must declare at least one step.");

  const roleMap = new Map<string, RoleSpec>();
  for (const role of spec.roles) {
    if (roleMap.has(role.id)) {
      issues.push(`Duplicate role id '${role.id}'.`);
    } else {
      roleMap.set(role.id, role);
    }
  }

  const fieldMap = new Map<string, FieldSpec>();
  for (const field of spec.fields) {
    if (fieldMap.has(field.id)) {
      issues.push(`Duplicate field id '${field.id}'.`);
    } else {
      fieldMap.set(field.id, field);
    }
    if (field.type === "choice" && (!field.choices || field.choices.length === 0)) {
      issues.push(`Choice field '${field.id}' must specify non-empty choices.`);
    }
    if (field.pattern !== undefined) {
      try {
        new RegExp(field.pattern, "u");
      } catch {
        issues.push(`Field '${field.id}' has an invalid regex pattern '${field.pattern}'.`);
      }
    }
  }

  const checkExprRefs = (expr: Expr, context: string): void => {
    for (const ref of exprFields(expr)) {
      if (!fieldMap.has(ref)) {
        issues.push(`Unknown field '${ref}' referenced in ${context}.`);
      }
    }
  };

  for (const field of spec.fields) {
    if (field.showWhen) checkExprRefs(field.showWhen, `field '${field.id}' :show-when`);
    if (field.requiredWhen) checkExprRefs(field.requiredWhen, `field '${field.id}' :required-when`);
  }

  const stepMap = new Map<string, StepSpec>();
  for (const step of spec.steps) {
    if (stepMap.has(step.id)) {
      issues.push(`Duplicate step id '${step.id}'.`);
    } else {
      stepMap.set(step.id, step);
    }
  }

  for (const step of spec.steps) {
    const role = roleMap.get(step.role);
    if (!role) {
      issues.push(`Step '${step.id}' references unknown role '${step.role}'.`);
    } else {
      const expectedRoleKind = expectedRoleKindForStep(step.kind);
      if (role.kind !== expectedRoleKind) {
        issues.push(
          `Step '${step.id}' of kind '${step.kind}' requires a '${expectedRoleKind}' role, but '${role.id}' is '${role.kind}'.`,
        );
      }
    }

    for (const fieldId of step.fields) {
      if (!fieldMap.has(fieldId)) {
        issues.push(`Step '${step.id}' references unknown field '${fieldId}'.`);
      }
    }

    for (const dep of step.after) {
      if (dep === step.id) {
        issues.push(`Step '${step.id}' cannot depend on itself in :after.`);
      } else if (!stepMap.has(dep)) {
        issues.push(`Step '${step.id}' references unknown :after step '${dep}'.`);
      }
    }

    if (step.when) {
      checkExprRefs(step.when, `step '${step.id}' :when`);
    }

    if (step.requiresSignature && role && role.kind !== "human") {
      issues.push(`Step '${step.id}' requires a signature, which is only valid for human roles.`);
    }
  }

  const ordered = topologicalSteps(spec);
  if (ordered === undefined && issues.every((msg) => !msg.includes("unknown :after step"))) {
    issues.push("Step dependency graph contains a cycle in :after transitions.");
  }

  if (ordered !== undefined) {
    for (const step of spec.steps) {
      if (step.reworkTarget !== undefined) {
        if (!stepMap.has(step.reworkTarget)) {
          issues.push(
            `Step '${step.id}' references unknown :rework target '${step.reworkTarget}'.`,
          );
        } else {
          const ancestors = ancestorsOf(spec, step.id);
          if (!ancestors.has(step.reworkTarget)) {
            issues.push(
              `Step '${step.id}' :rework target '${step.reworkTarget}' must precede '${step.id}' in the :after DAG.`,
            );
          }
        }
      }
    }
  }

  const ruleCodes = new Set<string>();
  for (const rule of spec.rules) {
    if (ruleCodes.has(rule.code)) {
      issues.push(`Duplicate rule code '${rule.code}'.`);
    } else {
      ruleCodes.add(rule.code);
    }
    if (rule.field !== undefined && !fieldMap.has(rule.field)) {
      issues.push(`Rule '${rule.code}' references unknown field '${rule.field}'.`);
    }
    if (rule.when) checkExprRefs(rule.when, `rule '${rule.code}' :when`);
    checkExprRefs(rule.require, `rule '${rule.code}' :require`);
  }

  return issues;
};

export const validateAttestationSpec = (
  spec: AttestationSpec,
): Effect.Effect<AttestationSpec, AttestationSpecError> => {
  const issues = validateAttestationSpecIssues(spec);
  if (issues.length > 0) {
    return Effect.fail(
      new AttestationSpecError({
        message: `Invalid AttestationSpec '${spec.id}': ${issues.join(" ")}`,
        issues,
      }),
    );
  }
  return Effect.succeed(spec);
};
