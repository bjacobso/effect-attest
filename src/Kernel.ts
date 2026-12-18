import { Result, Schema } from "effect";
import { AttestationDecisionRefusal, type Refusal } from "./Diagnostic.js";
import {
  ancestorsOf,
  AttestationSpec,
  descendantsOf,
  describeExpr,
  evaluateExpr,
  exprFields,
  type FieldSpec,
  FieldValue,
  type FieldValues,
  isValidFieldValue,
  type RoleSpec,
  type StepSpec,
  topologicalSteps,
} from "./Ir.js";

export const MASKED_SENSITIVE_VALUE = "***REDACTED***" as const;

export const AiTrace = Schema.Struct({
  model: Schema.String,
  promptDigest: Schema.String,
  confidence: Schema.Finite,
});
export type AiTrace = typeof AiTrace.Type;

export const ConnectorStatus = Schema.Literals(["observed", "uncertain"]);
export type ConnectorStatus = typeof ConnectorStatus.Type;

export const ConnectorTrace = Schema.Struct({
  provider: Schema.String,
  requestId: Schema.String,
  status: ConnectorStatus,
});
export type ConnectorTrace = typeof ConnectorTrace.Type;

export const EsignConsent = Schema.Struct({
  accepted: Schema.Boolean,
  disclosure: Schema.String,
  acceptedAt: Schema.String,
});
export type EsignConsent = typeof EsignConsent.Type;

export const SealedArtifact = Schema.Struct({
  name: Schema.String,
  mediaType: Schema.String,
  sha256: Schema.String,
  bytes: Schema.Int,
});
export type SealedArtifact = typeof SealedArtifact.Type;

export const AttestationOpenedPayload = Schema.Struct({
  _tag: Schema.Literal("AttestationOpened"),
  specId: Schema.String,
  specVersion: Schema.String,
  specHash: Schema.String,
  actorId: Schema.String,
});

export const TurnSubmittedPayload = Schema.Struct({
  _tag: Schema.Literal("TurnSubmitted"),
  stepId: Schema.String,
  roleId: Schema.String,
  actorId: Schema.String,
  outcome: Schema.Literals(["observed", "uncertain"]),
  fields: Schema.Array(Schema.String),
  commitments: Schema.Record(Schema.String, Schema.String),
  aiTrace: Schema.optional(AiTrace),
  connector: Schema.optional(ConnectorTrace),
});

export const ReworkRequestedPayload = Schema.Struct({
  _tag: Schema.Literal("ReworkRequested"),
  fromStepId: Schema.String,
  targetStepId: Schema.String,
  roleId: Schema.String,
  actorId: Schema.String,
  reason: Schema.String,
  invalidatedSteps: Schema.Array(Schema.String),
});

export const TurnSignedPayload = Schema.Struct({
  _tag: Schema.Literal("TurnSigned"),
  stepId: Schema.String,
  roleId: Schema.String,
  actorId: Schema.String,
  turnSeq: Schema.Int,
  turnEventHash: Schema.String,
  commitments: Schema.Record(Schema.String, Schema.String),
  statement: Schema.String,
  consent: EsignConsent,
  consentHash: Schema.String,
  keyId: Schema.String,
  publicKeyHex: Schema.String,
  signatureHex: Schema.String,
  signedAt: Schema.String,
});

export const AttestationSealedPayload = Schema.Struct({
  _tag: Schema.Literal("AttestationSealed"),
  actorId: Schema.String,
  sealedAt: Schema.String,
  artifacts: Schema.Array(SealedArtifact),
});

export const AttestationEventPayload = Schema.Union([
  AttestationOpenedPayload,
  TurnSubmittedPayload,
  ReworkRequestedPayload,
  TurnSignedPayload,
  AttestationSealedPayload,
]);
export type AttestationEventPayload = typeof AttestationEventPayload.Type;

export const AttestationEvent = Schema.Struct({
  attestationId: Schema.String,
  seq: Schema.Int,
  prevHash: Schema.String,
  timestamp: Schema.String,
  payload: AttestationEventPayload,
  eventHash: Schema.String,
});
export type AttestationEvent = typeof AttestationEvent.Type;

export const DisclosedFieldOpening = Schema.Struct({
  redacted: Schema.optional(Schema.Literal(false)),
  value: FieldValue,
  salt: Schema.String,
  commitment: Schema.String,
});
export type DisclosedFieldOpening = typeof DisclosedFieldOpening.Type;

export const RedactedFieldOpening = Schema.Struct({
  redacted: Schema.Literal(true),
  commitment: Schema.String,
});
export type RedactedFieldOpening = typeof RedactedFieldOpening.Type;

export const FieldDisclosure = Schema.Union([DisclosedFieldOpening, RedactedFieldOpening]);
export type FieldDisclosure = typeof FieldDisclosure.Type;

export type TurnDisclosures = Readonly<Record<string, Readonly<Record<string, FieldDisclosure>>>>;

export interface RoleDraft {
  readonly roleId: string;
  readonly actorId: string;
  readonly values: FieldValues;
  readonly updatedAt: string;
}

export type RecordedStepPhase = "pending" | "uncertain" | "awaiting_signature" | "completed";

export type EffectiveStepStatus =
  | "blocked"
  | "ready"
  | "uncertain"
  | "awaiting_signature"
  | "completed"
  | "skipped";

export interface StepExecutionRecord {
  readonly phase: RecordedStepPhase;
  readonly lastTurnSeq?: number | undefined;
  readonly lastTurnEventHash?: string | undefined;
  readonly commitments: Readonly<Record<string, string>>;
  readonly signatureSeq?: number | undefined;
  readonly reworkReason?: string | undefined;
  readonly aiTrace?: AiTrace | undefined;
  readonly connector?: ConnectorTrace | undefined;
}

export interface RecordedSignature {
  readonly seq: number;
  readonly stepId: string;
  readonly roleId: string;
  readonly actorId: string;
  readonly turnSeq: number;
  readonly turnEventHash: string;
  readonly commitments: Readonly<Record<string, string>>;
  readonly statement: string;
  readonly consent: EsignConsent;
  readonly consentHash: string;
  readonly keyId: string;
  readonly publicKeyHex: string;
  readonly signatureHex: string;
  readonly signedAt: string;
  readonly superseded: boolean;
}

export interface AttestationState {
  readonly attestationId: string;
  readonly specId: string;
  readonly specVersion: string;
  readonly specHash: string;
  readonly genesisHash: string;
  readonly headHash: string;
  readonly status: "open" | "sealed";
  readonly values: FieldValues;
  readonly commitments: Readonly<Record<string, string>>;
  readonly stepRecords: Readonly<Record<string, StepExecutionRecord>>;
  readonly signatures: ReadonlyArray<RecordedSignature>;
  readonly drafts: Readonly<Record<string, RoleDraft>>;
  readonly events: ReadonlyArray<AttestationEvent>;
  readonly disclosures: TurnDisclosures;
  readonly sealedArtifacts: ReadonlyArray<SealedArtifact>;
  readonly sealedAt?: string | undefined;
}

export const TrustedPublicKey = Schema.Struct({
  keyId: Schema.String,
  publicKeyHex: Schema.String,
  roleId: Schema.optional(Schema.String),
  actorId: Schema.optional(Schema.String),
});
export type TrustedPublicKey = typeof TrustedPublicKey.Type;

export const AttestationSnapshot = Schema.Struct({
  status: Schema.Literals(["open", "sealed"]),
  completedSteps: Schema.Array(Schema.String),
  skippedSteps: Schema.Array(Schema.String),
  disclosedValues: Schema.Record(Schema.String, FieldValue),
  redactedFields: Schema.Array(Schema.String),
  commitments: Schema.Record(Schema.String, Schema.String),
  sealedArtifacts: Schema.Array(SealedArtifact),
  sealedAt: Schema.optional(Schema.String),
});
export type AttestationSnapshot = typeof AttestationSnapshot.Type;

export const AttestationBundle = Schema.Struct({
  format: Schema.Literal("effect-attest-bundle-v1"),
  attestationId: Schema.String,
  specHash: Schema.String,
  genesisHash: Schema.String,
  headHash: Schema.String,
  exportedAt: Schema.String,
  spec: AttestationSpec,
  events: Schema.Array(AttestationEvent),
  disclosures: Schema.Record(Schema.String, Schema.Record(Schema.String, FieldDisclosure)),
  publicKeys: Schema.Array(TrustedPublicKey),
  snapshot: AttestationSnapshot,
});
export type AttestationBundle = typeof AttestationBundle.Type;

export const EvidenceBundle = AttestationBundle;
export type EvidenceBundle = AttestationBundle;

// --- Pure Commands ---

export interface OpenAttestationCommand {
  readonly _tag: "OpenAttestation";
  readonly attestationId: string;
  readonly specHash: string;
  readonly genesisHash: string;
  readonly actorId: string;
  readonly timestamp: string;
}

export interface SaveDraftCommand {
  readonly _tag: "SaveDraft";
  readonly roleId: string;
  readonly actorId: string;
  readonly values: FieldValues;
  readonly updatedAt: string;
}

export interface SubmitTurnCommand {
  readonly _tag: "SubmitTurn";
  readonly stepId: string;
  readonly roleId: string;
  readonly actorId: string;
  readonly values: FieldValues;
  readonly timestamp: string;
  readonly dryRun?: boolean | undefined;
  readonly aiTrace?: AiTrace | undefined;
  readonly connector?: ConnectorTrace | undefined;
}

export interface RequestReworkCommand {
  readonly _tag: "RequestRework";
  readonly stepId: string;
  readonly targetStepId?: string | undefined;
  readonly roleId: string;
  readonly actorId: string;
  readonly reason: string;
  readonly timestamp: string;
  readonly dryRun?: boolean | undefined;
}

export interface SignTurnCommand {
  readonly _tag: "SignTurn";
  readonly stepId: string;
  readonly roleId: string;
  readonly actorId: string;
  readonly keyId: string;
  readonly publicKeyHex: string;
  readonly signatureHex: string;
  readonly consent: EsignConsent;
  readonly consentHash: string;
  readonly statement?: string | undefined;
  readonly signedAt: string;
  readonly dryRun?: boolean | undefined;
}

export interface SealAttestationCommand {
  readonly _tag: "SealAttestation";
  readonly actorId: string;
  readonly sealedAt: string;
  readonly artifacts?: ReadonlyArray<SealedArtifact> | undefined;
  readonly dryRun?: boolean | undefined;
}

export type AttestationCommand =
  | OpenAttestationCommand
  | SaveDraftCommand
  | SubmitTurnCommand
  | RequestReworkCommand
  | SignTurnCommand
  | SealAttestationCommand;

export type ValidatedPlan =
  | {
      readonly _tag: "OpenPlan";
      readonly attestationId: string;
      readonly specHash: string;
      readonly genesisHash: string;
      readonly timestamp: string;
      readonly payload: typeof AttestationOpenedPayload.Type;
    }
  | {
      readonly _tag: "DraftPlan";
      readonly nextState: AttestationState;
    }
  | {
      readonly _tag: "SubmitPlan";
      readonly dryRun: boolean;
      readonly step: StepSpec;
      readonly timestamp: string;
      readonly actorId: string;
      readonly roleId: string;
      readonly outcome: "observed" | "uncertain";
      readonly acceptedValues: FieldValues;
      readonly aiTrace?: AiTrace | undefined;
      readonly connector?: ConnectorTrace | undefined;
    }
  | {
      readonly _tag: "ReworkPlan";
      readonly dryRun: boolean;
      readonly timestamp: string;
      readonly payload: typeof ReworkRequestedPayload.Type;
    }
  | {
      readonly _tag: "SignPlan";
      readonly dryRun: boolean;
      readonly timestamp: string;
      readonly payload: typeof TurnSignedPayload.Type;
    }
  | {
      readonly _tag: "SealPlan";
      readonly dryRun: boolean;
      readonly timestamp: string;
      readonly payload: typeof AttestationSealedPayload.Type;
    };

const makeRefusalError = (refusals: ReadonlyArray<Refusal>): AttestationDecisionRefusal =>
  new AttestationDecisionRefusal({
    message: refusals.map((r) => `[${r.code}] ${r.message}`).join("; "),
    refusals,
  });

const defaultStepRecords = (spec: AttestationSpec): Record<string, StepExecutionRecord> => {
  const records: Record<string, StepExecutionRecord> = {};
  for (const step of spec.steps) {
    records[step.id] = {
      phase: "pending",
      commitments: {},
    };
  }
  return records;
};

export const createEmptyState = (
  spec: AttestationSpec,
  init: {
    readonly attestationId: string;
    readonly specHash: string;
    readonly genesisHash: string;
  },
): AttestationState => ({
  attestationId: init.attestationId,
  specId: spec.id,
  specVersion: spec.version,
  specHash: init.specHash,
  genesisHash: init.genesisHash,
  headHash: init.genesisHash,
  status: "open",
  values: {},
  commitments: {},
  stepRecords: defaultStepRecords(spec),
  signatures: [],
  drafts: {},
  events: [],
  disclosures: {},
  sealedArtifacts: [],
});

/**
 * Computes effective DAG statuses (`blocked`, `ready`, `uncertain`, `awaiting_signature`, `completed`, `skipped`)
 * for all steps in topological order.
 */
export const computeStepStatuses = (
  spec: AttestationSpec,
  state: AttestationState,
): Readonly<Record<string, EffectiveStepStatus>> => {
  const ordered = topologicalSteps(spec) ?? spec.steps;
  const statuses: Record<string, EffectiveStepStatus> = {};

  for (const step of ordered) {
    const rec = state.stepRecords[step.id];
    if (rec?.phase === "completed") {
      statuses[step.id] = "completed";
      continue;
    }
    if (rec?.phase === "awaiting_signature") {
      statuses[step.id] = "awaiting_signature";
      continue;
    }

    const parentsResolved = step.after.every((dep) => {
      const parentStatus = statuses[dep];
      return parentStatus === "completed" || parentStatus === "skipped";
    });

    if (!parentsResolved) {
      statuses[step.id] = "blocked";
      continue;
    }

    if (step.when !== undefined && !evaluateExpr(step.when, state.values)) {
      statuses[step.id] = "skipped";
      continue;
    }

    statuses[step.id] = rec?.phase === "uncertain" ? "uncertain" : "ready";
  }

  return statuses;
};

export const canSealAttestation = (spec: AttestationSpec, state: AttestationState): boolean => {
  if (state.status === "sealed") return false;
  const statuses = computeStepStatuses(spec, state);
  return spec.steps.every((s) => {
    const st = statuses[s.id];
    return st === "completed" || st === "skipped";
  });
};

/**
 * Pure ephemeral draft saver: automatically strips `:sensitive` and unknown fields
 * and never appends to the cryptographic hash chain.
 */
export const saveDraft = (
  spec: AttestationSpec,
  state: AttestationState,
  command: SaveDraftCommand,
): Result.Result<AttestationState, AttestationDecisionRefusal> => {
  if (state.status === "sealed") {
    return Result.fail(
      makeRefusalError([
        { code: "ATTESTATION_SEALED", message: "Cannot save draft on a sealed attestation." },
      ]),
    );
  }
  const role = spec.roles.find((r) => r.id === command.roleId);
  if (!role) {
    return Result.fail(
      makeRefusalError([{ code: "UNKNOWN_ROLE", message: `Unknown role '${command.roleId}'.` }]),
    );
  }

  const fieldById = new Map(spec.fields.map((f) => [f.id, f]));
  const roleFieldIds = new Set(
    spec.steps.filter((s) => s.role === command.roleId).flatMap((s) => s.fields),
  );

  const sanitized: Record<string, FieldValue> = {
    ...state.drafts[command.roleId]?.values,
  };

  for (const [fieldId, value] of Object.entries(command.values)) {
    const fieldSpec = fieldById.get(fieldId);
    if (!fieldSpec || !roleFieldIds.has(fieldId)) continue;
    // Automatically drop `:sensitive` fields from ephemeral drafts
    if (fieldSpec.sensitive === true) continue;
    sanitized[fieldId] = value;
  }

  const nextDrafts: Record<string, RoleDraft> = {
    ...state.drafts,
    [command.roleId]: {
      roleId: command.roleId,
      actorId: command.actorId,
      values: sanitized,
      updatedAt: command.updatedAt,
    },
  };

  return Result.succeed({
    ...state,
    drafts: nextDrafts,
  });
};

/**
 * Pure, zero-I/O command validation and planning kernel.
 * Supports `dryRun: true` across mutating commands to return structured `Refusal`s
 * without mutating state or appending events.
 */
export const decide = (
  spec: AttestationSpec,
  state: AttestationState | undefined,
  command: AttestationCommand,
): Result.Result<ValidatedPlan, AttestationDecisionRefusal> => {
  if (command._tag === "OpenAttestation") {
    if (state !== undefined) {
      return Result.fail(
        makeRefusalError([
          {
            code: "ATTESTATION_ALREADY_OPEN",
            message: `Attestation '${command.attestationId}' is already open.`,
          },
        ]),
      );
    }
    if (command.attestationId.trim().length === 0 || command.actorId.trim().length === 0) {
      return Result.fail(
        makeRefusalError([
          { code: "INVALID_OPEN", message: "attestationId and actorId must be non-empty." },
        ]),
      );
    }
    return Result.succeed({
      _tag: "OpenPlan",
      attestationId: command.attestationId,
      specHash: command.specHash,
      genesisHash: command.genesisHash,
      timestamp: command.timestamp,
      payload: {
        _tag: "AttestationOpened",
        specId: spec.id,
        specVersion: spec.version,
        specHash: command.specHash,
        actorId: command.actorId,
      },
    });
  }

  if (state === undefined) {
    return Result.fail(
      makeRefusalError([
        { code: "ATTESTATION_NOT_OPEN", message: "Attestation has not been opened." },
      ]),
    );
  }

  if (command._tag === "SaveDraft") {
    const saved = saveDraft(spec, state, command);
    if (Result.isFailure(saved)) return Result.fail(saved.failure);
    return Result.succeed({ _tag: "DraftPlan", nextState: saved.success });
  }

  if (state.status === "sealed") {
    return Result.fail(
      makeRefusalError([
        {
          code: "ATTESTATION_SEALED",
          message: `Attestation '${state.attestationId}' is already sealed.`,
        },
      ]),
    );
  }

  const statuses = computeStepStatuses(spec, state);

  switch (command._tag) {
    case "SubmitTurn": {
      const step = spec.steps.find((s) => s.id === command.stepId);
      if (!step) {
        return Result.fail(
          makeRefusalError([
            {
              code: "UNKNOWN_STEP",
              step: command.stepId,
              message: `Unknown step '${command.stepId}'.`,
            },
          ]),
        );
      }
      if (step.role !== command.roleId) {
        return Result.fail(
          makeRefusalError([
            {
              code: "ROLE_MISMATCH",
              step: step.id,
              message: `Step '${step.id}' belongs to role '${step.role}', not '${command.roleId}'.`,
            },
          ]),
        );
      }

      const role = spec.roles.find((r) => r.id === command.roleId);
      if (!role) {
        return Result.fail(
          makeRefusalError([
            { code: "UNKNOWN_ROLE", step: step.id, message: `Unknown role '${command.roleId}'.` },
          ]),
        );
      }

      const currentStatus = statuses[step.id];
      if (currentStatus !== "ready" && currentStatus !== "uncertain") {
        return Result.fail(
          makeRefusalError([
            {
              code: "STEP_NOT_READY",
              step: step.id,
              message: `Step '${step.id}' cannot accept turns while '${currentStatus ?? "blocked"}'.`,
            },
          ]),
        );
      }

      const refusals: Array<Refusal> = [];

      if (role.kind === "agent") {
        if (!command.aiTrace) {
          refusals.push({
            code: "AI_TRACE_REQUIRED",
            step: step.id,
            message: `Agent step '${step.id}' requires an aiTrace ({ model, promptDigest, confidence }).`,
          });
        } else if (
          command.aiTrace.model.trim().length === 0 ||
          command.aiTrace.promptDigest.trim().length === 0 ||
          command.aiTrace.confidence < 0 ||
          command.aiTrace.confidence > 1
        ) {
          refusals.push({
            code: "INVALID_AI_TRACE",
            step: step.id,
            message: `Agent step '${step.id}' aiTrace must have non-empty model/promptDigest and confidence in [0, 1].`,
          });
        }
      }

      if (role.kind === "connector") {
        if (!command.connector) {
          refusals.push({
            code: "CONNECTOR_TRACE_REQUIRED",
            step: step.id,
            message: `Connector step '${step.id}' requires connector provenance ({ provider, requestId, status }).`,
          });
        } else if (
          command.connector.provider.trim().length === 0 ||
          command.connector.requestId.trim().length === 0
        ) {
          refusals.push({
            code: "INVALID_CONNECTOR_TRACE",
            step: step.id,
            message: `Connector step '${step.id}' requires non-empty provider and requestId.`,
          });
        }
      }

      if (refusals.length > 0) {
        return Result.fail(makeRefusalError(refusals));
      }

      // Enforce Ack != Observation: an uncertain external acknowledgment can NEVER commit final observations.
      if (role.kind === "connector" && command.connector?.status === "uncertain") {
        if (Object.keys(command.values).length > 0) {
          return Result.fail(
            makeRefusalError([
              {
                code: "UNCERTAIN_CONNECTOR_OBSERVATION",
                step: step.id,
                message: `External acknowledgment ('uncertain') on step '${step.id}' cannot assert final field observations.`,
              },
            ]),
          );
        }
        return Result.succeed({
          _tag: "SubmitPlan",
          dryRun: command.dryRun === true,
          step,
          timestamp: command.timestamp,
          actorId: command.actorId,
          roleId: command.roleId,
          outcome: "uncertain",
          acceptedValues: {},
          connector: command.connector,
        });
      }

      const fieldMap = new Map(spec.fields.map((f) => [f.id, f]));
      const draftValues = state.drafts[command.roleId]?.values ?? {};
      const candidateInput: Record<string, FieldValue> = {
        ...draftValues,
        ...command.values,
      };
      const merged: Record<string, FieldValue> = {
        ...state.values,
        ...candidateInput,
      };

      for (const providedKey of Object.keys(command.values)) {
        if (!step.fields.includes(providedKey)) {
          refusals.push({
            code: "FIELD_NOT_IN_STEP",
            field: providedKey,
            step: step.id,
            message: `Field '${providedKey}' does not belong to step '${step.id}'.`,
          });
          continue;
        }
        const fSpec = fieldMap.get(providedKey);
        if (fSpec?.showWhen !== undefined && !evaluateExpr(fSpec.showWhen, merged)) {
          refusals.push({
            code: "FIELD_HIDDEN",
            field: providedKey,
            step: step.id,
            message: `Field '${providedKey}' is not visible under current conditions.`,
          });
        }
      }

      const acceptedValues: Record<string, FieldValue> = {};

      for (const fieldId of step.fields) {
        const fSpec = fieldMap.get(fieldId);
        if (!fSpec) continue;
        const visible = fSpec.showWhen === undefined || evaluateExpr(fSpec.showWhen, merged);
        if (!visible) continue;

        const required =
          fSpec.required === true ||
          (fSpec.requiredWhen !== undefined && evaluateExpr(fSpec.requiredWhen, merged));

        const hasInput = Object.hasOwn(candidateInput, fieldId);
        const val = hasInput ? candidateInput[fieldId] : state.values[fieldId];

        if (val === undefined || (typeof val === "string" && val.trim().length === 0)) {
          if (required) {
            const reasonSuffix =
              fSpec.requiredWhen !== undefined
                ? ` (${describeExpr(fSpec.requiredWhen, "required when")})`
                : "";
            refusals.push({
              code: "FIELD_REQUIRED",
              field: fieldId,
              step: step.id,
              message: `Field '${fSpec.label}' (${fieldId}) is required${reasonSuffix}.`,
            });
          }
          continue;
        }

        if (!isValidFieldValue(fSpec, val)) {
          refusals.push({
            code: "FIELD_INVALID",
            field: fieldId,
            step: step.id,
            message: `Field '${fSpec.label}' (${fieldId}) has an invalid ${fSpec.type} value.`,
          });
          continue;
        }

        if (hasInput || !Object.hasOwn(state.values, fieldId)) {
          acceptedValues[fieldId] = val;
        }
      }

      // Evaluate cross-field invariant rules whose referenced fields are in scope
      const inScopeFields = new Set<string>(step.fields);
      for (const otherStep of spec.steps) {
        if (statuses[otherStep.id] === "completed") {
          for (const f of otherStep.fields) inScopeFields.add(f);
        }
      }

      const postTurnValues: Record<string, FieldValue> = {
        ...state.values,
        ...acceptedValues,
      };

      for (const rule of spec.rules) {
        const referenced = new Set<string>([
          ...(rule.when ? exprFields(rule.when) : []),
          ...exprFields(rule.require),
        ]);
        let allInScope = true;
        for (const f of referenced) {
          if (!inScopeFields.has(f)) {
            allInScope = false;
            break;
          }
        }
        if (!allInScope) continue;

        const applies = rule.when === undefined || evaluateExpr(rule.when, postTurnValues);
        if (applies && !evaluateExpr(rule.require, postTurnValues)) {
          refusals.push({
            code: rule.code,
            message: rule.message,
            ...(rule.field !== undefined ? { field: rule.field } : {}),
            step: step.id,
          });
        }
      }

      if (refusals.length > 0) {
        return Result.fail(makeRefusalError(refusals));
      }

      return Result.succeed({
        _tag: "SubmitPlan",
        dryRun: command.dryRun === true,
        step,
        timestamp: command.timestamp,
        actorId: command.actorId,
        roleId: command.roleId,
        outcome: "observed",
        acceptedValues,
        ...(command.aiTrace ? { aiTrace: command.aiTrace } : {}),
        ...(command.connector ? { connector: command.connector } : {}),
      });
    }

    case "RequestRework": {
      const step = spec.steps.find((s) => s.id === command.stepId);
      if (!step) {
        return Result.fail(
          makeRefusalError([
            {
              code: "UNKNOWN_STEP",
              step: command.stepId,
              message: `Unknown step '${command.stepId}'.`,
            },
          ]),
        );
      }
      if (step.role !== command.roleId) {
        return Result.fail(
          makeRefusalError([
            {
              code: "ROLE_MISMATCH",
              step: step.id,
              message: `Step '${step.id}' belongs to role '${step.role}', not '${command.roleId}'.`,
            },
          ]),
        );
      }
      const st = statuses[step.id];
      if (
        st !== "ready" &&
        st !== "uncertain" &&
        st !== "awaiting_signature" &&
        st !== "completed"
      ) {
        return Result.fail(
          makeRefusalError([
            {
              code: "REWORK_NOT_ALLOWED",
              step: step.id,
              message: `Step '${step.id}' cannot initiate rework while '${st ?? "blocked"}'.`,
            },
          ]),
        );
      }

      const targetStepId = command.targetStepId ?? step.reworkTarget;
      if (!targetStepId) {
        return Result.fail(
          makeRefusalError([
            {
              code: "NO_REWORK_TARGET",
              step: step.id,
              message: `Step '${step.id}' has no configured reworkTarget.`,
            },
          ]),
        );
      }

      const ancestors = ancestorsOf(spec, step.id);
      if (!ancestors.has(targetStepId)) {
        return Result.fail(
          makeRefusalError([
            {
              code: "INVALID_REWORK_TARGET",
              step: step.id,
              message: `Rework target '${targetStepId}' must precede '${step.id}' in the DAG.`,
            },
          ]),
        );
      }

      const reason = command.reason.trim();
      if (reason.length === 0) {
        return Result.fail(
          makeRefusalError([
            {
              code: "REWORK_REASON_REQUIRED",
              step: step.id,
              message: "Rework request requires a non-empty reason.",
            },
          ]),
        );
      }

      const invalidated = [targetStepId, ...descendantsOf(spec, targetStepId)];

      return Result.succeed({
        _tag: "ReworkPlan",
        dryRun: command.dryRun === true,
        timestamp: command.timestamp,
        payload: {
          _tag: "ReworkRequested",
          fromStepId: step.id,
          targetStepId,
          roleId: command.roleId,
          actorId: command.actorId,
          reason,
          invalidatedSteps: invalidated,
        },
      });
    }

    case "SignTurn": {
      const step = spec.steps.find((s) => s.id === command.stepId);
      if (!step) {
        return Result.fail(
          makeRefusalError([
            {
              code: "UNKNOWN_STEP",
              step: command.stepId,
              message: `Unknown step '${command.stepId}'.`,
            },
          ]),
        );
      }
      if (step.role !== command.roleId) {
        return Result.fail(
          makeRefusalError([
            {
              code: "ROLE_MISMATCH",
              step: step.id,
              message: `Step '${step.id}' belongs to role '${step.role}', not '${command.roleId}'.`,
            },
          ]),
        );
      }
      if (!step.requiresSignature) {
        return Result.fail(
          makeRefusalError([
            {
              code: "SIGNATURE_NOT_REQUIRED",
              step: step.id,
              message: `Step '${step.id}' does not require a signature.`,
            },
          ]),
        );
      }

      const rec = state.stepRecords[step.id];
      if (
        statuses[step.id] !== "awaiting_signature" ||
        !rec ||
        rec.lastTurnSeq === undefined ||
        rec.lastTurnEventHash === undefined
      ) {
        return Result.fail(
          makeRefusalError([
            {
              code: "STEP_NOT_AWAITING_SIGNATURE",
              step: step.id,
              message: `Step '${step.id}' must have an accepted turn before signing.`,
            },
          ]),
        );
      }

      if (!command.consent.accepted || command.consent.disclosure.trim().length === 0) {
        return Result.fail(
          makeRefusalError([
            {
              code: "ESIGN_CONSENT_REQUIRED",
              step: step.id,
              message:
                "Electronic signature requires explicit ESIGN consent acceptance and disclosure.",
            },
          ]),
        );
      }

      const expectedStatement = step.statement ?? `I attest to step '${step.id}'.`;
      const statement = command.statement ?? expectedStatement;
      if (step.statement !== undefined && statement !== step.statement) {
        return Result.fail(
          makeRefusalError([
            {
              code: "STATEMENT_MISMATCH",
              step: step.id,
              message: `Signature statement does not match required attestation for '${step.id}'.`,
            },
          ]),
        );
      }

      return Result.succeed({
        _tag: "SignPlan",
        dryRun: command.dryRun === true,
        timestamp: command.signedAt,
        payload: {
          _tag: "TurnSigned",
          stepId: step.id,
          roleId: command.roleId,
          actorId: command.actorId,
          turnSeq: rec.lastTurnSeq,
          turnEventHash: rec.lastTurnEventHash,
          commitments: rec.commitments,
          statement,
          consent: command.consent,
          consentHash: command.consentHash,
          keyId: command.keyId,
          publicKeyHex: command.publicKeyHex,
          signatureHex: command.signatureHex,
          signedAt: command.signedAt,
        },
      });
    }

    case "SealAttestation": {
      const incomplete = spec.steps.filter((s) => {
        const st = statuses[s.id];
        return st !== "completed" && st !== "skipped";
      });

      if (incomplete.length > 0) {
        return Result.fail(
          makeRefusalError(
            incomplete.map((s) => ({
              code: "STEP_INCOMPLETE",
              step: s.id,
              message: `Step '${s.id}' is '${statuses[s.id] ?? "blocked"}' and must complete before sealing.`,
            })),
          ),
        );
      }

      const ruleRefusals: Array<Refusal> = [];
      for (const rule of spec.rules) {
        const applies = rule.when === undefined || evaluateExpr(rule.when, state.values);
        if (applies && !evaluateExpr(rule.require, state.values)) {
          ruleRefusals.push({
            code: rule.code,
            message: rule.message,
            ...(rule.field !== undefined ? { field: rule.field } : {}),
          });
        }
      }
      if (ruleRefusals.length > 0) {
        return Result.fail(makeRefusalError(ruleRefusals));
      }

      return Result.succeed({
        _tag: "SealPlan",
        dryRun: command.dryRun === true,
        timestamp: command.sealedAt,
        payload: {
          _tag: "AttestationSealed",
          actorId: command.actorId,
          sealedAt: command.sealedAt,
          artifacts: [...(command.artifacts ?? [])],
        },
      });
    }
  }
};

/**
 * Pure deterministic single-event reducer. Used identically by the live runtime and by offline bundle verification.
 */
export const evolve = (
  spec: AttestationSpec,
  state: AttestationState,
  event: AttestationEvent,
  turnDisclosures?: Readonly<Record<string, FieldDisclosure>>,
): AttestationState => {
  const payload = event.payload;
  const nextEvents = [...state.events, event];
  const nextDisclosures: TurnDisclosures =
    turnDisclosures && Object.keys(turnDisclosures).length > 0
      ? { ...state.disclosures, [String(event.seq)]: turnDisclosures }
      : state.disclosures;

  switch (payload._tag) {
    case "AttestationOpened":
      return {
        ...state,
        headHash: event.eventHash,
        events: nextEvents,
      };

    case "TurnSubmitted": {
      const step = spec.steps.find((s) => s.id === payload.stepId);
      if (payload.outcome === "uncertain") {
        const prevRec = state.stepRecords[payload.stepId];
        return {
          ...state,
          headHash: event.eventHash,
          events: nextEvents,
          stepRecords: {
            ...state.stepRecords,
            [payload.stepId]: {
              phase: "uncertain",
              lastTurnSeq: event.seq,
              lastTurnEventHash: event.eventHash,
              commitments: prevRec?.commitments ?? {},
              ...(payload.connector ? { connector: payload.connector } : {}),
            },
          },
        };
      }

      const nextValues: Record<string, FieldValue> = { ...state.values };
      if (turnDisclosures) {
        for (const [fieldId, disclosure] of Object.entries(turnDisclosures)) {
          if (disclosure.redacted !== true) {
            nextValues[fieldId] = disclosure.value;
          }
        }
      }

      const nextCommitments: Record<string, string> = {
        ...state.commitments,
        ...payload.commitments,
      };

      const requiresSig = step?.requiresSignature === true;
      const nextDrafts = { ...state.drafts };
      delete nextDrafts[payload.roleId];

      return {
        ...state,
        headHash: event.eventHash,
        events: nextEvents,
        disclosures: nextDisclosures,
        values: nextValues,
        commitments: nextCommitments,
        drafts: nextDrafts,
        stepRecords: {
          ...state.stepRecords,
          [payload.stepId]: {
            phase: requiresSig ? "awaiting_signature" : "completed",
            lastTurnSeq: event.seq,
            lastTurnEventHash: event.eventHash,
            commitments: payload.commitments,
            ...(payload.aiTrace ? { aiTrace: payload.aiTrace } : {}),
            ...(payload.connector ? { connector: payload.connector } : {}),
          },
        },
      };
    }

    case "ReworkRequested": {
      const invalidatedSet = new Set(payload.invalidatedSteps);
      const nextStepRecords: Record<string, StepExecutionRecord> = { ...state.stepRecords };

      for (const stepId of invalidatedSet) {
        nextStepRecords[stepId] = {
          phase: "pending",
          commitments: {},
          ...(stepId === payload.targetStepId ? { reworkReason: payload.reason } : {}),
        };
      }

      // Clear downstream values from steps strictly after targetStepId so stale AI/connector fields are re-evaluated
      const downstreamOnly = new Set(
        payload.invalidatedSteps.filter((id) => id !== payload.targetStepId),
      );
      const upstreamFields = new Set(
        spec.steps.filter((s) => !downstreamOnly.has(s.id)).flatMap((s) => s.fields),
      );

      const nextValues: Record<string, FieldValue> = {};
      for (const [k, v] of Object.entries(state.values)) {
        if (upstreamFields.has(k)) {
          nextValues[k] = v;
        }
      }

      const nextCommitments: Record<string, string> = {};
      for (const [k, c] of Object.entries(state.commitments)) {
        if (upstreamFields.has(k)) {
          nextCommitments[k] = c;
        }
      }

      const nextSignatures = state.signatures.map((sig) =>
        invalidatedSet.has(sig.stepId) ? { ...sig, superseded: true } : sig,
      );

      return {
        ...state,
        headHash: event.eventHash,
        events: nextEvents,
        values: nextValues,
        commitments: nextCommitments,
        stepRecords: nextStepRecords,
        signatures: nextSignatures,
      };
    }

    case "TurnSigned": {
      const prevRec = state.stepRecords[payload.stepId];
      const recordedSig: RecordedSignature = {
        seq: event.seq,
        stepId: payload.stepId,
        roleId: payload.roleId,
        actorId: payload.actorId,
        turnSeq: payload.turnSeq,
        turnEventHash: payload.turnEventHash,
        commitments: payload.commitments,
        statement: payload.statement,
        consent: payload.consent,
        consentHash: payload.consentHash,
        keyId: payload.keyId,
        publicKeyHex: payload.publicKeyHex,
        signatureHex: payload.signatureHex,
        signedAt: payload.signedAt,
        superseded: false,
      };

      return {
        ...state,
        headHash: event.eventHash,
        events: nextEvents,
        signatures: [...state.signatures, recordedSig],
        stepRecords: {
          ...state.stepRecords,
          [payload.stepId]: {
            phase: "completed",
            lastTurnSeq: prevRec?.lastTurnSeq ?? payload.turnSeq,
            lastTurnEventHash: prevRec?.lastTurnEventHash ?? payload.turnEventHash,
            commitments: payload.commitments,
            signatureSeq: event.seq,
            ...(prevRec?.aiTrace ? { aiTrace: prevRec.aiTrace } : {}),
            ...(prevRec?.connector ? { connector: prevRec.connector } : {}),
          },
        },
      };
    }

    case "AttestationSealed":
      return {
        ...state,
        status: "sealed",
        headHash: event.eventHash,
        events: nextEvents,
        sealedArtifacts: [...payload.artifacts],
        sealedAt: payload.sealedAt,
      };
  }
};

/**
 * Pure deterministic event-chain folder from genesis over an entire sequence of `AttestationEvent`s.
 */
export const foldEvents = (
  spec: AttestationSpec,
  init: {
    readonly attestationId: string;
    readonly specHash: string;
    readonly genesisHash: string;
  },
  events: ReadonlyArray<AttestationEvent>,
  disclosures?: TurnDisclosures,
): AttestationState => {
  let state = createEmptyState(spec, init);
  for (const event of events) {
    state = evolve(spec, state, event, disclosures?.[String(event.seq)]);
  }
  return state;
};

// --- Role Projection ---

export interface FieldProjection {
  readonly id: string;
  readonly type: FieldSpec["type"];
  readonly label: string;
  readonly sensitive: boolean;
  readonly choices?: ReadonlyArray<string> | undefined;
  readonly visible: boolean;
  readonly required: boolean;
  readonly value: FieldValue | typeof MASKED_SENSITIVE_VALUE | undefined;
  readonly committed: boolean;
  readonly visibilityDescription?: string | undefined;
  readonly requiredDescription?: string | undefined;
}

export interface StepProjection {
  readonly id: string;
  readonly kind: StepSpec["kind"];
  readonly status: EffectiveStepStatus;
  readonly requiresSignature: boolean;
  readonly statement?: string | undefined;
  readonly reworkTarget?: string | undefined;
  readonly reworkReason?: string | undefined;
  readonly whenDescription?: string | undefined;
  readonly fields: ReadonlyArray<FieldProjection>;
}

export interface RuleProjection {
  readonly code: string;
  readonly message: string;
  readonly field?: string | undefined;
  readonly description: string;
  readonly applicable: boolean;
  readonly satisfied: boolean;
}

export interface RoleProjection {
  readonly attestationId: string;
  readonly attestationStatus: AttestationState["status"];
  readonly role: RoleSpec;
  readonly activeSteps: ReadonlyArray<StepProjection>;
  readonly steps: ReadonlyArray<StepProjection>;
  readonly fields: ReadonlyArray<FieldProjection>;
  readonly rules: ReadonlyArray<RuleProjection>;
}

/**
 * Computes a role-scoped view of the attestation: active/eligible steps, `:show-when` field visibility,
 * `:required-when` dynamic requiredness, masked `:sensitive` values, and plain-English rule descriptions.
 */
export const projectForRole = (
  spec: AttestationSpec,
  state: AttestationState,
  roleId: string,
  draft?: FieldValues,
): Result.Result<RoleProjection, AttestationDecisionRefusal> => {
  const role = spec.roles.find((r) => r.id === roleId);
  if (!role) {
    return Result.fail(
      makeRefusalError([{ code: "UNKNOWN_ROLE", message: `Unknown role '${roleId}'.` }]),
    );
  }

  const statuses = computeStepStatuses(spec, state);
  const fieldMap = new Map(spec.fields.map((f) => [f.id, f]));
  const storedDraft = state.drafts[roleId]?.values ?? {};

  // Merge stored draft and ephemeral draft (stripping sensitive fields from drafts)
  const sanitizedDraft: Record<string, FieldValue> = { ...storedDraft };
  if (draft) {
    for (const [k, v] of Object.entries(draft)) {
      const f = fieldMap.get(k);
      if (f && f.sensitive !== true) {
        sanitizedDraft[k] = v;
      }
    }
  }

  const evalContext: Record<string, FieldValue> = {
    ...state.values,
    ...sanitizedDraft,
  };

  const projectField = (fieldId: string): FieldProjection | undefined => {
    const f = fieldMap.get(fieldId);
    if (!f) return undefined;

    const visible = f.showWhen === undefined || evaluateExpr(f.showWhen, evalContext);
    const required =
      visible &&
      (f.required === true ||
        (f.requiredWhen !== undefined && evaluateExpr(f.requiredWhen, evalContext)));

    const isCommitted = Object.hasOwn(state.commitments, f.id);
    const hasPlainValue = Object.hasOwn(evalContext, f.id);

    const projectedValue: FieldValue | typeof MASKED_SENSITIVE_VALUE | undefined =
      f.sensitive === true
        ? isCommitted || hasPlainValue
          ? MASKED_SENSITIVE_VALUE
          : undefined
        : evalContext[f.id];

    return {
      id: f.id,
      type: f.type,
      label: f.label,
      sensitive: f.sensitive === true,
      ...(f.choices ? { choices: f.choices } : {}),
      visible,
      required,
      value: projectedValue,
      committed: isCommitted,
      ...(f.showWhen ? { visibilityDescription: describeExpr(f.showWhen, "shown when") } : {}),
      ...(f.requiredWhen
        ? { requiredDescription: describeExpr(f.requiredWhen, "required when") }
        : f.required
          ? { requiredDescription: "always required" }
          : {}),
    };
  };

  const roleSteps = spec.steps.filter((s) => s.role === roleId);
  const stepProjections: Array<StepProjection> = roleSteps.map((step) => {
    const rec = state.stepRecords[step.id];
    const projectedFields = step.fields
      .map(projectField)
      .filter((fp): fp is FieldProjection => fp !== undefined);

    return {
      id: step.id,
      kind: step.kind,
      status: statuses[step.id] ?? "blocked",
      requiresSignature: step.requiresSignature === true,
      ...(step.statement !== undefined ? { statement: step.statement } : {}),
      ...(step.reworkTarget !== undefined ? { reworkTarget: step.reworkTarget } : {}),
      ...(rec?.reworkReason !== undefined ? { reworkReason: rec.reworkReason } : {}),
      ...(step.when ? { whenDescription: describeExpr(step.when, "active when") } : {}),
      fields: projectedFields,
    };
  });

  const activeSteps = stepProjections.filter(
    (s) => s.status === "ready" || s.status === "uncertain" || s.status === "awaiting_signature",
  );

  const seenFields = new Set<string>();
  const flatFields: Array<FieldProjection> = [];
  for (const sp of stepProjections) {
    for (const fp of sp.fields) {
      if (!seenFields.has(fp.id)) {
        seenFields.add(fp.id);
        flatFields.push(fp);
      }
    }
  }

  const roleFieldSet = new Set(roleSteps.flatMap((s) => s.fields));
  const rules: Array<RuleProjection> = spec.rules
    .filter((rule) => {
      if (rule.field !== undefined && roleFieldSet.has(rule.field)) return true;
      for (const f of exprFields(rule.require)) {
        if (roleFieldSet.has(f)) return true;
      }
      return false;
    })
    .map((rule) => {
      const applicable = rule.when === undefined || evaluateExpr(rule.when, evalContext);
      const satisfied = !applicable || evaluateExpr(rule.require, evalContext);
      const description =
        rule.when !== undefined
          ? `${describeExpr(rule.require, "requires")} ${describeExpr(rule.when, "when")}`
          : describeExpr(rule.require, "requires");

      return {
        code: rule.code,
        message: rule.message,
        ...(rule.field !== undefined ? { field: rule.field } : {}),
        description,
        applicable,
        satisfied,
      };
    });

  return Result.succeed({
    attestationId: state.attestationId,
    attestationStatus: state.status,
    role,
    activeSteps,
    steps: stepProjections,
    fields: flatFields,
    rules,
  });
};
