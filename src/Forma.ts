import { Effect } from "effect";
import { type AttestationSpecError, FormaParseError, type SourceSpan } from "./Diagnostic.js";
import {
  type AttestationSpec,
  type Expr,
  type FieldSpec,
  type FieldType,
  type RoleKind,
  type RoleSpec,
  type RuleSpec,
  type ScalarValue,
  type StepKind,
  type StepSpec,
  validateAttestationSpec,
} from "./Ir.js";

export type SExpr =
  | { readonly _tag: "List"; readonly items: ReadonlyArray<SExpr>; readonly span: SourceSpan }
  | { readonly _tag: "Vector"; readonly items: ReadonlyArray<SExpr>; readonly span: SourceSpan }
  | { readonly _tag: "String"; readonly value: string; readonly span: SourceSpan }
  | { readonly _tag: "Keyword"; readonly name: string; readonly span: SourceSpan }
  | { readonly _tag: "Boolean"; readonly value: boolean; readonly span: SourceSpan }
  | { readonly _tag: "Number"; readonly value: number; readonly span: SourceSpan }
  | { readonly _tag: "Symbol"; readonly name: string; readonly span: SourceSpan };

interface ReaderState {
  readonly source: string;
  index: number;
  line: number;
  column: number;
}

const advance = (state: ReaderState): string => {
  const ch = state.source[state.index] ?? "";
  state.index += 1;
  if (ch === "\n") {
    state.line += 1;
    state.column = 1;
  } else {
    state.column += 1;
  }
  return ch;
};

const peek = (state: ReaderState): string => state.source[state.index] ?? "";

const isWhitespace = (ch: string): boolean =>
  ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === ",";

const isDelimiter = (ch: string): boolean =>
  ch.length === 0 ||
  isWhitespace(ch) ||
  ch === "(" ||
  ch === ")" ||
  ch === "[" ||
  ch === "]" ||
  ch === '"' ||
  ch === ";";

const skipTrivia = (state: ReaderState): void => {
  while (state.index < state.source.length) {
    const ch = peek(state);
    if (isWhitespace(ch)) {
      advance(state);
    } else if (ch === ";") {
      while (state.index < state.source.length && peek(state) !== "\n") {
        advance(state);
      }
    } else {
      break;
    }
  }
};

const readString = (state: ReaderState): SExpr => {
  const start = state.index;
  const line = state.line;
  const column = state.column;
  advance(state); // opening quote
  let value = "";

  while (state.index < state.source.length) {
    const ch = advance(state);
    if (ch === '"') {
      return {
        _tag: "String",
        value,
        span: { start, end: state.index, line, column },
      };
    }
    if (ch === "\\") {
      if (state.index >= state.source.length) {
        throw new FormaParseError({
          message: "Unterminated string escape in .forma source.",
          span: { start, end: state.index, line, column },
          source: state.source,
        });
      }
      const esc = advance(state);
      switch (esc) {
        case '"':
          value += '"';
          break;
        case "\\":
          value += "\\";
          break;
        case "n":
          value += "\n";
          break;
        case "r":
          value += "\r";
          break;
        case "t":
          value += "\t";
          break;
        default:
          value += esc;
          break;
      }
    } else {
      value += ch;
    }
  }

  throw new FormaParseError({
    message: "Unterminated string literal in .forma source.",
    span: { start, end: state.index, line, column },
    source: state.source,
  });
};

const readSequence = (state: ReaderState, closing: ")" | "]", tag: "List" | "Vector"): SExpr => {
  const start = state.index;
  const line = state.line;
  const column = state.column;
  advance(state); // opening delimiter
  const items: Array<SExpr> = [];

  while (true) {
    skipTrivia(state);
    if (state.index >= state.source.length) {
      throw new FormaParseError({
        message: `Expected closing '${closing}' before end of input.`,
        span: { start, end: state.index, line, column },
        source: state.source,
      });
    }
    const ch = peek(state);
    if (ch === closing) {
      advance(state);
      return {
        _tag: tag,
        items,
        span: { start, end: state.index, line, column },
      };
    }
    if (ch === ")" || ch === "]") {
      throw new FormaParseError({
        message: `Mismatched delimiter '${ch}', expected '${closing}'.`,
        span: { start: state.index, end: state.index + 1, line: state.line, column: state.column },
        source: state.source,
      });
    }
    items.push(readForm(state));
  }
};

const readAtom = (state: ReaderState): SExpr => {
  const start = state.index;
  const line = state.line;
  const column = state.column;
  let token = "";

  while (state.index < state.source.length && !isDelimiter(peek(state))) {
    token += advance(state);
  }

  const span: SourceSpan = { start, end: state.index, line, column };

  if (token === "true") {
    return { _tag: "Boolean", value: true, span };
  }
  if (token === "false") {
    return { _tag: "Boolean", value: false, span };
  }
  if (token.startsWith(":")) {
    const name = token.slice(1);
    if (name.length === 0) {
      throw new FormaParseError({
        message: "Empty keyword ':' in .forma source.",
        span,
        source: state.source,
      });
    }
    return { _tag: "Keyword", name, span };
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/u.test(token)) {
    const parsed = Number(token);
    if (Number.isFinite(parsed)) {
      return { _tag: "Number", value: parsed, span };
    }
  }
  return { _tag: "Symbol", name: token, span };
};

const readForm = (state: ReaderState): SExpr => {
  skipTrivia(state);
  const ch = peek(state);
  if (ch === "(") return readSequence(state, ")", "List");
  if (ch === "[") return readSequence(state, "]", "Vector");
  if (ch === '"') return readString(state);
  if (ch === ")" || ch === "]") {
    throw new FormaParseError({
      message: `Unexpected closing delimiter '${ch}'.`,
      span: { start: state.index, end: state.index + 1, line: state.line, column: state.column },
      source: state.source,
    });
  }
  return readAtom(state);
};

/**
 * Lossless S-expression reader for `.forma` specifications.
 */
export const parseFormaSExpr = (
  source: string,
): Effect.Effect<ReadonlyArray<SExpr>, FormaParseError> =>
  Effect.try({
    try: () => {
      const state: ReaderState = { source, index: 0, line: 1, column: 1 };
      const forms: Array<SExpr> = [];
      while (true) {
        skipTrivia(state);
        if (state.index >= state.source.length) break;
        forms.push(readForm(state));
      }
      return forms;
    },
    catch: (err) =>
      err instanceof FormaParseError
        ? err
        : new FormaParseError({
            message: err instanceof Error ? err.message : String(err),
            source,
          }),
  });

const failAt = (source: string, node: SExpr, message: string): never => {
  throw new FormaParseError({ message, span: node.span, source });
};

const expectIdentifier = (source: string, node: SExpr, label: string): string => {
  if (node._tag === "Symbol" || node._tag === "Keyword") {
    return node.name;
  }
  if (node._tag === "String") {
    return node.value;
  }
  return failAt(source, node, `Expected ${label} identifier, got ${node._tag}.`);
};

const expectString = (source: string, node: SExpr, label: string): string => {
  if (node._tag === "String") return node.value;
  return failAt(source, node, `Expected string for ${label}, got ${node._tag}.`);
};

const expectBoolean = (source: string, node: SExpr, label: string): boolean => {
  if (node._tag === "Boolean") return node.value;
  return failAt(source, node, `Expected boolean for ${label}, got ${node._tag}.`);
};

const expectScalar = (source: string, node: SExpr, label: string): ScalarValue => {
  if (node._tag === "String" || node._tag === "Boolean" || node._tag === "Number") {
    return node.value;
  }
  if (node._tag === "Keyword") {
    return node.name;
  }
  return failAt(source, node, `Expected scalar literal for ${label}, got ${node._tag}.`);
};

const expectVector = (source: string, node: SExpr, label: string): ReadonlyArray<SExpr> => {
  if (node._tag === "Vector") return node.items;
  return failAt(source, node, `Expected vector '[...]' for ${label}, got ${node._tag}.`);
};

const compileExpr = (source: string, node: SExpr): Expr => {
  if (node._tag !== "List" || node.items.length === 0) {
    return failAt(source, node, 'Expected condition expression list, e.g. (= status "ACTIVE").');
  }
  const head = node.items[0]!;
  if (head._tag !== "Symbol") {
    return failAt(source, head, "Expected operator symbol at start of condition expression.");
  }

  switch (head.name) {
    case "=":
    case "eq": {
      if (node.items.length !== 3) {
        return failAt(
          source,
          node,
          `'${head.name}' expects (field scalar), got ${node.items.length - 1} args.`,
        );
      }
      return {
        op: "eq",
        field: expectIdentifier(source, node.items[1]!, "field"),
        value: expectScalar(source, node.items[2]!, "comparison value"),
      };
    }
    case "!=":
    case "neq": {
      if (node.items.length !== 3) {
        return failAt(
          source,
          node,
          `'${head.name}' expects (field scalar), got ${node.items.length - 1} args.`,
        );
      }
      return {
        op: "neq",
        field: expectIdentifier(source, node.items[1]!, "field"),
        value: expectScalar(source, node.items[2]!, "comparison value"),
      };
    }
    case "in": {
      if (node.items.length !== 3) {
        return failAt(source, node, `'in' expects (in field [values...]).`);
      }
      const field = expectIdentifier(source, node.items[1]!, "field");
      const vec = expectVector(source, node.items[2]!, "in values");
      return {
        op: "in",
        field,
        values: vec.map((item) => expectScalar(source, item, "in element")),
      };
    }
    case "known":
    case "present": {
      if (node.items.length !== 2) {
        return failAt(source, node, `'${head.name}' expects a single field argument.`);
      }
      return {
        op: "known",
        field: expectIdentifier(source, node.items[1]!, "field"),
      };
    }
    case "<":
    case "lt": {
      if (node.items.length !== 3) {
        return failAt(source, node, `'${head.name}' expects (field number|string).`);
      }
      const val = expectScalar(source, node.items[2]!, "lt threshold");
      if (typeof val === "boolean") {
        return failAt(source, node.items[2]!, `'${head.name}' requires a number or string value.`);
      }
      return {
        op: "lt",
        field: expectIdentifier(source, node.items[1]!, "field"),
        value: val,
      };
    }
    case ">":
    case "gt": {
      if (node.items.length !== 3) {
        return failAt(source, node, `'${head.name}' expects (field number|string).`);
      }
      const val = expectScalar(source, node.items[2]!, "gt threshold");
      if (typeof val === "boolean") {
        return failAt(source, node.items[2]!, `'${head.name}' requires a number or string value.`);
      }
      return {
        op: "gt",
        field: expectIdentifier(source, node.items[1]!, "field"),
        value: val,
      };
    }
    case "and": {
      if (node.items.length < 2) {
        return failAt(source, node, `'and' requires at least one clause.`);
      }
      return {
        op: "and",
        clauses: node.items.slice(1).map((item) => compileExpr(source, item)),
      };
    }
    case "or": {
      if (node.items.length < 2) {
        return failAt(source, node, `'or' requires at least one clause.`);
      }
      return {
        op: "or",
        clauses: node.items.slice(1).map((item) => compileExpr(source, item)),
      };
    }
    case "not": {
      if (node.items.length !== 2) {
        return failAt(source, node, `'not' expects exactly one clause.`);
      }
      return {
        op: "not",
        clause: compileExpr(source, node.items[1]!),
      };
    }
    default:
      return failAt(source, head, `Unknown expression operator '${head.name}'.`);
  }
};

const readKeywordPairs = (
  source: string,
  items: ReadonlyArray<SExpr>,
  startIndex: number,
  ownerNode: SExpr,
): Map<string, SExpr> => {
  const map = new Map<string, SExpr>();
  let idx = startIndex;
  while (idx < items.length) {
    const keyNode = items[idx]!;
    if (keyNode._tag !== "Keyword") {
      return failAt(
        source,
        keyNode,
        `Expected keyword attribute (e.g. :label), got ${keyNode._tag}.`,
      );
    }
    if (idx + 1 >= items.length) {
      return failAt(source, ownerNode, `Missing value for keyword ':${keyNode.name}'.`);
    }
    if (map.has(keyNode.name)) {
      return failAt(source, keyNode, `Duplicate keyword attribute ':${keyNode.name}'.`);
    }
    map.set(keyNode.name, items[idx + 1]!);
    idx += 2;
  }
  return map;
};

const ROLE_KINDS = new Set<string>(["human", "agent", "connector"]);
const FIELD_TYPES = new Set<string>(["string", "number", "boolean", "date", "choice", "file"]);
const STEP_KINDS = new Set<string>(["form", "review", "ai_check", "connector_call"]);

const compileRole = (source: string, node: SExpr & { readonly _tag: "List" }): RoleSpec => {
  if (node.items.length < 2) {
    return failAt(source, node, "(role <id> ...) requires a role id.");
  }
  const id = expectIdentifier(source, node.items[1]!, "role id");
  const attrs = readKeywordPairs(source, node.items, 2, node);

  for (const key of attrs.keys()) {
    if (key !== "kind" && key !== "label") {
      return failAt(source, node, `Unknown role attribute ':${key}'.`);
    }
  }

  const kindNode = attrs.get("kind");
  if (!kindNode) return failAt(source, node, `Role '${id}' is missing required :kind.`);
  const kindName = expectIdentifier(source, kindNode, ":kind");
  if (!ROLE_KINDS.has(kindName)) {
    return failAt(
      source,
      kindNode,
      `Invalid role :kind '${kindName}'. Expected :human, :agent, or :connector.`,
    );
  }

  const labelNode = attrs.get("label");
  const label = labelNode ? expectString(source, labelNode, ":label") : id;

  return {
    id,
    kind: kindName as RoleKind,
    label,
  };
};

const compileField = (source: string, node: SExpr & { readonly _tag: "List" }): FieldSpec => {
  if (node.items.length < 2) {
    return failAt(source, node, "(field <id> ...) requires a field id.");
  }
  const id = expectIdentifier(source, node.items[1]!, "field id");
  const attrs = readKeywordPairs(source, node.items, 2, node);

  const allowed = new Set([
    "type",
    "label",
    "required",
    "sensitive",
    "choices",
    "show-when",
    "required-when",
    "pattern",
  ]);
  for (const key of attrs.keys()) {
    if (!allowed.has(key)) {
      return failAt(source, node, `Unknown field attribute ':${key}' on field '${id}'.`);
    }
  }

  const typeNode = attrs.get("type");
  if (!typeNode) return failAt(source, node, `Field '${id}' is missing required :type.`);
  const typeName = expectIdentifier(source, typeNode, ":type");
  if (!FIELD_TYPES.has(typeName)) {
    return failAt(
      source,
      typeNode,
      `Invalid field :type '${typeName}'. Expected one of :string, :number, :boolean, :date, :choice, :file.`,
    );
  }

  const labelNode = attrs.get("label");
  const label = labelNode ? expectString(source, labelNode, ":label") : id;

  const requiredNode = attrs.get("required");
  const sensitiveNode = attrs.get("sensitive");
  const choicesNode = attrs.get("choices");
  const showWhenNode = attrs.get("show-when");
  const requiredWhenNode = attrs.get("required-when");
  const patternNode = attrs.get("pattern");

  return {
    id,
    type: typeName as FieldType,
    label,
    ...(requiredNode ? { required: expectBoolean(source, requiredNode, ":required") } : {}),
    ...(sensitiveNode ? { sensitive: expectBoolean(source, sensitiveNode, ":sensitive") } : {}),
    ...(choicesNode
      ? {
          choices: expectVector(source, choicesNode, ":choices").map((item) =>
            expectString(source, item, "choice option"),
          ),
        }
      : {}),
    ...(showWhenNode ? { showWhen: compileExpr(source, showWhenNode) } : {}),
    ...(requiredWhenNode ? { requiredWhen: compileExpr(source, requiredWhenNode) } : {}),
    ...(patternNode ? { pattern: expectString(source, patternNode, ":pattern") } : {}),
  };
};

const compileStep = (source: string, node: SExpr & { readonly _tag: "List" }): StepSpec => {
  if (node.items.length < 2) {
    return failAt(source, node, "(step <id> ...) requires a step id.");
  }
  const id = expectIdentifier(source, node.items[1]!, "step id");
  const attrs = readKeywordPairs(source, node.items, 2, node);

  const allowed = new Set([
    "role",
    "kind",
    "fields",
    "after",
    "when",
    "sign",
    "requires-signature",
    "statement",
    "rework",
  ]);
  for (const key of attrs.keys()) {
    if (!allowed.has(key)) {
      return failAt(source, node, `Unknown step attribute ':${key}' on step '${id}'.`);
    }
  }

  const roleNode = attrs.get("role");
  if (!roleNode) return failAt(source, node, `Step '${id}' is missing required :role.`);
  const role = expectIdentifier(source, roleNode, ":role");

  const kindNode = attrs.get("kind");
  if (!kindNode) return failAt(source, node, `Step '${id}' is missing required :kind.`);
  const kindRaw = expectIdentifier(source, kindNode, ":kind").replaceAll("-", "_");
  if (!STEP_KINDS.has(kindRaw)) {
    return failAt(
      source,
      kindNode,
      `Invalid step :kind '${kindRaw}'. Expected :form, :review, :ai_check, or :connector_call.`,
    );
  }

  const fieldsNode = attrs.get("fields");
  const fields = fieldsNode
    ? expectVector(source, fieldsNode, ":fields").map((item) =>
        expectIdentifier(source, item, "field ref"),
      )
    : [];

  const afterNode = attrs.get("after");
  const after = afterNode
    ? expectVector(source, afterNode, ":after").map((item) =>
        expectIdentifier(source, item, "step ref"),
      )
    : [];

  const whenNode = attrs.get("when");
  const signNode = attrs.get("sign");
  const requiresSigNode = attrs.get("requires-signature");
  const statementNode = attrs.get("statement");
  const reworkNode = attrs.get("rework");

  let requiresSignature: boolean | undefined;
  let statement: string | undefined;

  if (signNode) {
    if (signNode._tag === "String") {
      requiresSignature = true;
      statement = signNode.value;
    } else if (signNode._tag === "Boolean") {
      requiresSignature = signNode.value;
    } else {
      return failAt(source, signNode, `:sign expects an attestation string or boolean.`);
    }
  }
  if (requiresSigNode) {
    requiresSignature = expectBoolean(source, requiresSigNode, ":requires-signature");
  }
  if (statementNode) {
    statement = expectString(source, statementNode, ":statement");
  }

  return {
    id,
    role,
    kind: kindRaw as StepKind,
    fields,
    after,
    ...(whenNode ? { when: compileExpr(source, whenNode) } : {}),
    ...(requiresSignature !== undefined ? { requiresSignature } : {}),
    ...(statement !== undefined ? { statement } : {}),
    ...(reworkNode ? { reworkTarget: expectIdentifier(source, reworkNode, ":rework") } : {}),
  };
};

const compileRule = (source: string, node: SExpr & { readonly _tag: "List" }): RuleSpec => {
  if (node.items.length < 2) {
    return failAt(source, node, "(rule <code> ...) requires a rule code.");
  }
  const code = expectIdentifier(source, node.items[1]!, "rule code");
  const attrs = readKeywordPairs(source, node.items, 2, node);

  const allowed = new Set(["message", "field", "when", "require"]);
  for (const key of attrs.keys()) {
    if (!allowed.has(key)) {
      return failAt(source, node, `Unknown rule attribute ':${key}' on rule '${code}'.`);
    }
  }

  const messageNode = attrs.get("message");
  if (!messageNode) return failAt(source, node, `Rule '${code}' is missing required :message.`);
  const requireNode = attrs.get("require");
  if (!requireNode) return failAt(source, node, `Rule '${code}' is missing required :require.`);

  const fieldNode = attrs.get("field");
  const whenNode = attrs.get("when");

  return {
    code,
    message: expectString(source, messageNode, ":message"),
    ...(fieldNode ? { field: expectIdentifier(source, fieldNode, ":field") } : {}),
    ...(whenNode ? { when: compileExpr(source, whenNode) } : {}),
    require: compileExpr(source, requireNode),
  };
};

/**
 * Compiles a `.forma` attestation specification into a validated `AttestationSpec` IR.
 */
export const compileAttestationForma = (
  source: string,
): Effect.Effect<AttestationSpec, FormaParseError | AttestationSpecError> =>
  Effect.gen(function* () {
    const forms = yield* parseFormaSExpr(source);
    if (forms.length !== 1) {
      return yield* Effect.fail(
        new FormaParseError({
          message: `Expected exactly one top-level (attestation ...) form, found ${forms.length}.`,
          source,
        }),
      );
    }

    const root = forms[0]!;
    if (root._tag !== "List" || root.items.length < 2) {
      return yield* Effect.fail(
        new FormaParseError({
          message: "Top-level form must be (attestation <id> ...).",
          span: root.span,
          source,
        }),
      );
    }

    const head = root.items[0]!;
    if (head._tag !== "Symbol" || head.name !== "attestation") {
      return yield* Effect.fail(
        new FormaParseError({
          message: "Top-level form must begin with 'attestation'.",
          span: head.span,
          source,
        }),
      );
    }

    const rawSpec = yield* Effect.try({
      try: (): AttestationSpec => {
        const id = expectIdentifier(source, root.items[1]!, "attestation id");
        let version = "1.0.0";
        let title = id;
        const roles: Array<RoleSpec> = [];
        const fields: Array<FieldSpec> = [];
        const steps: Array<StepSpec> = [];
        const rules: Array<RuleSpec> = [];

        let idx = 2;
        while (idx < root.items.length && root.items[idx]!._tag === "Keyword") {
          const kw = root.items[idx] as SExpr & { readonly _tag: "Keyword" };
          if (idx + 1 >= root.items.length) {
            failAt(source, kw, `Missing value for attestation header ':${kw.name}'.`);
          }
          const val = root.items[idx + 1]!;
          if (kw.name === "version") {
            version = expectString(source, val, ":version");
          } else if (kw.name === "title") {
            title = expectString(source, val, ":title");
          } else {
            failAt(source, kw, `Unknown attestation header attribute ':${kw.name}'.`);
          }
          idx += 2;
        }

        while (idx < root.items.length) {
          const child = root.items[idx]!;
          if (
            child._tag !== "List" ||
            child.items.length === 0 ||
            child.items[0]!._tag !== "Symbol"
          ) {
            failAt(
              source,
              child,
              "Expected (role ...), (field ...), (step ...), or (rule ...) form.",
            );
          }
          const listChild = child as SExpr & { readonly _tag: "List" };
          const tag = (listChild.items[0] as SExpr & { readonly _tag: "Symbol" }).name;
          switch (tag) {
            case "role":
              roles.push(compileRole(source, listChild));
              break;
            case "field":
              fields.push(compileField(source, listChild));
              break;
            case "step":
              steps.push(compileStep(source, listChild));
              break;
            case "rule":
              rules.push(compileRule(source, listChild));
              break;
            default:
              failAt(
                source,
                listChild.items[0]!,
                `Unknown declaration '(${tag} ...)' in attestation.`,
              );
          }
          idx += 1;
        }

        return { id, version, title, roles, fields, steps, rules };
      },
      catch: (err) =>
        err instanceof FormaParseError
          ? err
          : new FormaParseError({
              message: err instanceof Error ? err.message : String(err),
              source,
            }),
    });

    return yield* validateAttestationSpec(rawSpec);
  });

const formatFormaScalar = (val: ScalarValue): string =>
  typeof val === "string" ? JSON.stringify(val) : String(val);

export const formatExprForma = (expr: Expr): string => {
  switch (expr.op) {
    case "eq":
      return `(= ${expr.field} ${formatFormaScalar(expr.value)})`;
    case "neq":
      return `(!= ${expr.field} ${formatFormaScalar(expr.value)})`;
    case "in":
      return `(in ${expr.field} [${expr.values.map(formatFormaScalar).join(" ")}])`;
    case "known":
      return `(known ${expr.field})`;
    case "lt":
      return `(< ${expr.field} ${formatFormaScalar(expr.value)})`;
    case "gt":
      return `(> ${expr.field} ${formatFormaScalar(expr.value)})`;
    case "not":
      return `(not ${formatExprForma(expr.clause)})`;
    case "and":
      return `(and ${expr.clauses.map(formatExprForma).join(" ")})`;
    case "or":
      return `(or ${expr.clauses.map(formatExprForma).join(" ")})`;
  }
};

/**
 * Formats an `AttestationSpec` back into canonical `.forma` S-expression source.
 */
export const formatAttestationForma = (spec: AttestationSpec): string => {
  const lines: Array<string> = [
    `(attestation ${spec.id}`,
    `  :version ${JSON.stringify(spec.version)}`,
    `  :title ${JSON.stringify(spec.title)}`,
  ];

  for (const role of spec.roles) {
    lines.push(`  (role ${role.id} :kind :${role.kind} :label ${JSON.stringify(role.label)})`);
  }

  for (const field of spec.fields) {
    const parts = [
      `  (field ${field.id}`,
      `:type :${field.type}`,
      `:label ${JSON.stringify(field.label)}`,
    ];
    if (field.sensitive) parts.push(":sensitive true");
    if (field.required) parts.push(":required true");
    if (field.choices && field.choices.length > 0) {
      parts.push(`:choices [${field.choices.map((c) => JSON.stringify(c)).join(" ")}]`);
    }
    if (field.pattern !== undefined) {
      parts.push(`:pattern ${JSON.stringify(field.pattern)}`);
    }
    if (field.showWhen) {
      parts.push(`:show-when ${formatExprForma(field.showWhen)}`);
    }
    if (field.requiredWhen) {
      parts.push(`:required-when ${formatExprForma(field.requiredWhen)}`);
    }
    lines.push(`${parts.join(" ")})`);
  }

  for (const step of spec.steps) {
    const parts = [`  (step ${step.id}`, `:role ${step.role}`, `:kind :${step.kind}`];
    if (step.after.length > 0) {
      parts.push(`:after [${step.after.join(" ")}]`);
    }
    if (step.when) {
      parts.push(`:when ${formatExprForma(step.when)}`);
    }
    parts.push(`:fields [${step.fields.join(" ")}]`);
    if (step.reworkTarget !== undefined) {
      parts.push(`:rework ${step.reworkTarget}`);
    }
    if (step.requiresSignature) {
      if (step.statement !== undefined) {
        parts.push(`:sign ${JSON.stringify(step.statement)}`);
      } else {
        parts.push(":sign true");
      }
    }
    lines.push(`${parts.join(" ")})`);
  }

  for (const rule of spec.rules) {
    const parts = [`  (rule ${rule.code}`, `:message ${JSON.stringify(rule.message)}`];
    if (rule.field !== undefined) parts.push(`:field ${rule.field}`);
    if (rule.when) parts.push(`:when ${formatExprForma(rule.when)}`);
    parts.push(`:require ${formatExprForma(rule.require)}`);
    lines.push(`${parts.join(" ")})`);
  }

  const lastIdx = lines.length - 1;
  lines[lastIdx] = `${lines[lastIdx]})`;
  return `${lines.join("\n")}\n`;
};

const toPascalCase = (input: string): string => {
  const words = input.split(/[^a-zA-Z0-9]+/u).filter((part) => part.length > 0);
  const joined = words.map((word) => word[0]!.toUpperCase() + word.slice(1)).join("");
  return /^[0-9]/u.test(joined) ? `Attestation${joined}` : joined || "Generated";
};

const toCamelCase = (input: string): string => {
  const pascal = toPascalCase(input);
  return pascal[0]!.toLowerCase() + pascal.slice(1);
};

const fieldSchemaExpr = (field: FieldSpec): string => {
  let base: string;
  switch (field.type) {
    case "string":
    case "date":
      base = "Schema.String";
      break;
    case "number":
      base = "Schema.Finite";
      break;
    case "boolean":
      base = "Schema.Boolean";
      break;
    case "choice":
      base = `Schema.Literals([${(field.choices ?? []).map((c) => JSON.stringify(c)).join(", ")}])`;
      break;
    case "file":
      base =
        "Schema.Union([Schema.String, Schema.Struct({ name: Schema.String, sha256: Schema.String, mediaType: Schema.optional(Schema.String), bytes: Schema.optional(Schema.Int) })])";
      break;
  }

  const unconditionallyRequired =
    field.required === true && field.showWhen === undefined && field.requiredWhen === undefined;
  return unconditionallyRequired ? base : `Schema.optional(${base})`;
};

/**
 * Emits a standalone Effect v4 TypeScript module (`Effect.Schema` + typed `AttestationSpec`)
 * from a compiled `AttestationSpec`, demonstrating the `.forma -> TypeScript -> npm` distribution pipeline.
 */
export const generateEffectModule = (spec: AttestationSpec): string => {
  const pascal = toPascalCase(spec.id);
  const camel = toCamelCase(spec.id);

  const roleLiterals = spec.roles.map((r) => JSON.stringify(r.id)).join(", ");
  const stepLiterals = spec.steps.map((s) => JSON.stringify(s.id)).join(", ");
  const fieldEntries = spec.fields
    .map((field) => `  ${JSON.stringify(field.id)}: ${fieldSchemaExpr(field)},`)
    .join("\n");

  const serializedSpec = JSON.stringify(spec, null, 2);

  return [
    "// Generated by effect-attest/Forma — DO NOT EDIT MANUALLY",
    'import { Schema } from "effect";',
    'import type { AttestationSpec } from "effect-attest/Ir";',
    "",
    `export const ${pascal}RoleId = Schema.Literals([${roleLiterals}]);`,
    `export type ${pascal}RoleId = typeof ${pascal}RoleId.Type;`,
    "",
    `export const ${pascal}StepId = Schema.Literals([${stepLiterals}]);`,
    `export type ${pascal}StepId = typeof ${pascal}StepId.Type;`,
    "",
    `export const ${pascal}Fields = Schema.Struct({`,
    fieldEntries,
    "});",
    `export type ${pascal}Fields = typeof ${pascal}Fields.Type;`,
    "",
    `export const ${camel}AttestationSpec: AttestationSpec = ${serializedSpec};`,
    "",
  ].join("\n");
};
