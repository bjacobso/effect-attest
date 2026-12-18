import { Context, Effect, Layer, Option, Result } from "effect";
import {
  buildAttestationBundle,
  buildTurnSigningPayload,
  commitValue,
  computeGenesisHash,
  type Ed25519KeyPair,
  generateSaltHex,
  hashCanonicalJson,
  hashConsent,
  makeAttestationEvent,
  redactSensitive,
  sha256Hex,
  signCanonicalPayload,
} from "./Chain.js";
import {
  type AttestationCryptoError,
  AttestationDecisionRefusal,
  AttestationNotFoundError,
  type AttestationSpecError,
} from "./Diagnostic.js";
import {
  type AttestationSpec,
  type FieldValues,
  type StepSpec,
  validateAttestationSpec,
} from "./Ir.js";
import {
  type AiTrace,
  type AttestationBundle,
  type AttestationState,
  computeStepStatuses,
  type ConnectorTrace,
  createEmptyState,
  decide,
  type EsignConsent,
  evolve,
  type FieldDisclosure,
  projectForRole,
  type RoleProjection,
  type SealedArtifact,
} from "./Kernel.js";

const textEncoder = new TextEncoder();

const fromResult = <A, E>(result: Result.Result<A, E>): Effect.Effect<A, E> =>
  Result.isSuccess(result) ? Effect.succeed(result.success) : Effect.fail(result.failure);

const nowIso = (): string => new Date().toISOString();

// --- AttestationStore Port ---

export interface StoredAttestation {
  readonly spec: AttestationSpec;
  readonly state: AttestationState;
}

export interface AttestationStoreService {
  readonly get: (
    attestationId: string,
  ) => Effect.Effect<StoredAttestation, AttestationNotFoundError>;
  readonly find: (attestationId: string) => Effect.Effect<StoredAttestation | undefined>;
  readonly save: (record: StoredAttestation) => Effect.Effect<void>;
  readonly list: () => Effect.Effect<ReadonlyArray<StoredAttestation>>;
}

export class AttestationStore extends Context.Service<AttestationStore, AttestationStoreService>()(
  "effect-attest/AttestationStore",
) {
  static readonly layerMemory: Layer.Layer<AttestationStore> = Layer.effect(
    AttestationStore,
    Effect.sync(() => {
      const store = new Map<string, StoredAttestation>();
      return {
        get: (attestationId) =>
          Effect.suspend(() => {
            const found = store.get(attestationId);
            return found !== undefined
              ? Effect.succeed(found)
              : Effect.fail(
                  new AttestationNotFoundError({
                    message: `Attestation '${attestationId}' was not found.`,
                    attestationId,
                  }),
                );
          }),
        find: (attestationId) => Effect.sync(() => store.get(attestationId)),
        save: (record) =>
          Effect.sync(() => {
            store.set(record.state.attestationId, record);
          }),
        list: () => Effect.sync(() => [...store.values()]),
      };
    }),
  );
}

// --- AgentTurnRunner Port ---

export interface AgentTurnContext {
  readonly attestationId: string;
  readonly spec: AttestationSpec;
  readonly step: StepSpec;
  readonly state: AttestationState;
}

export interface AgentTurnOutput {
  readonly actorId?: string | undefined;
  readonly values: FieldValues;
  readonly aiTrace: AiTrace;
  readonly rework?:
    | {
        readonly reason: string;
        readonly targetStepId?: string | undefined;
      }
    | undefined;
}

export interface AgentTurnRunnerService {
  readonly run: (
    ctx: AgentTurnContext,
  ) => Effect.Effect<AgentTurnOutput, AttestationDecisionRefusal | AttestationCryptoError>;
}

export class AgentTurnRunner extends Context.Service<AgentTurnRunner, AgentTurnRunnerService>()(
  "effect-attest/AgentTurnRunner",
) {
  static readonly layer = (run: AgentTurnRunnerService["run"]): Layer.Layer<AgentTurnRunner> =>
    Layer.succeed(AgentTurnRunner, { run });
}

// --- ConnectorTurnRunner Port ---

export interface ConnectorTurnContext {
  readonly attestationId: string;
  readonly idempotencyKey: string;
  readonly spec: AttestationSpec;
  readonly step: StepSpec;
  readonly state: AttestationState;
}

export interface ConnectorTurnOutput {
  readonly actorId?: string | undefined;
  readonly values: FieldValues;
  readonly connector: ConnectorTrace;
}

export interface ConnectorTurnRunnerService {
  readonly run: (
    ctx: ConnectorTurnContext,
  ) => Effect.Effect<ConnectorTurnOutput, AttestationDecisionRefusal | AttestationCryptoError>;
}

export class ConnectorTurnRunner extends Context.Service<
  ConnectorTurnRunner,
  ConnectorTurnRunnerService
>()("effect-attest/ConnectorTurnRunner") {
  static readonly layer = (
    run: ConnectorTurnRunnerService["run"],
  ): Layer.Layer<ConnectorTurnRunner> => Layer.succeed(ConnectorTurnRunner, { run });
}

// --- ArtifactRenderer Port ---

export interface ArtifactRenderContext {
  readonly attestationId: string;
  readonly spec: AttestationSpec;
  readonly state: AttestationState;
}

export interface RenderedArtifact {
  readonly name: string;
  readonly mediaType: string;
  readonly bytes: Uint8Array | string;
}

export interface ArtifactRendererService {
  readonly render: (
    ctx: ArtifactRenderContext,
  ) => Effect.Effect<ReadonlyArray<RenderedArtifact>, AttestationCryptoError>;
}

export class ArtifactRenderer extends Context.Service<ArtifactRenderer, ArtifactRendererService>()(
  "effect-attest/ArtifactRenderer",
) {
  static readonly layer = (
    render: ArtifactRendererService["render"],
  ): Layer.Layer<ArtifactRenderer> => Layer.succeed(ArtifactRenderer, { render });

  static readonly layerNone: Layer.Layer<ArtifactRenderer> = Layer.succeed(ArtifactRenderer, {
    render: () => Effect.succeed([]),
  });
}

// --- Main Attestations Service ---

export interface OpenAttestationInput {
  readonly attestationId: string;
  readonly spec: AttestationSpec;
  readonly actorId: string;
  readonly timestamp?: string | undefined;
}

export interface DraftTurnInput {
  readonly attestationId: string;
  readonly roleId: string;
  readonly actorId: string;
  readonly values: FieldValues;
  readonly updatedAt?: string | undefined;
}

export interface ProjectRoleInput {
  readonly attestationId: string;
  readonly roleId: string;
  readonly draft?: FieldValues | undefined;
}

export interface SubmitTurnInput {
  readonly attestationId: string;
  readonly stepId: string;
  readonly roleId: string;
  readonly actorId: string;
  readonly values: FieldValues;
  readonly aiTrace?: AiTrace | undefined;
  readonly connector?: ConnectorTrace | undefined;
  readonly dryRun?: boolean | undefined;
  readonly timestamp?: string | undefined;
}

export interface ReworkTurnInput {
  readonly attestationId: string;
  readonly stepId: string;
  readonly targetStepId?: string | undefined;
  readonly roleId: string;
  readonly actorId: string;
  readonly reason: string;
  readonly dryRun?: boolean | undefined;
  readonly timestamp?: string | undefined;
}

export interface DetachedSignatureInput {
  readonly keyId: string;
  readonly publicKeyHex: string;
  readonly signatureHex: string;
}

export interface SignTurnInput {
  readonly attestationId: string;
  readonly stepId: string;
  readonly roleId: string;
  readonly actorId: string;
  readonly consent: EsignConsent;
  readonly keyPair?: Ed25519KeyPair | undefined;
  readonly signature?: DetachedSignatureInput | undefined;
  readonly statement?: string | undefined;
  readonly dryRun?: boolean | undefined;
  readonly signedAt?: string | undefined;
}

export interface RunAutoTurnsInput {
  readonly attestationId: string;
  readonly maxIterations?: number | undefined;
  readonly timestamp?: string | undefined;
}

export interface AutoTurnSummary {
  readonly state: AttestationState;
  readonly executedSteps: ReadonlyArray<string>;
  readonly triggeredReworks: ReadonlyArray<{
    readonly fromStepId: string;
    readonly targetStepId: string;
    readonly reason: string;
  }>;
}

export interface SealAttestationInput {
  readonly attestationId: string;
  readonly actorId: string;
  readonly artifacts?: ReadonlyArray<SealedArtifact> | undefined;
  readonly dryRun?: boolean | undefined;
  readonly sealedAt?: string | undefined;
}

export interface ExportBundleInput {
  readonly attestationId: string;
  readonly redactSensitive?: boolean | undefined;
  readonly exportedAt?: string | undefined;
}

export interface AttestationsService {
  readonly open: (
    input: OpenAttestationInput,
  ) => Effect.Effect<
    AttestationState,
    AttestationSpecError | AttestationDecisionRefusal | AttestationCryptoError
  >;
  readonly get: (
    attestationId: string,
  ) => Effect.Effect<AttestationState, AttestationNotFoundError>;
  readonly draft: (
    input: DraftTurnInput,
  ) => Effect.Effect<AttestationState, AttestationNotFoundError | AttestationDecisionRefusal>;
  readonly project: (
    input: ProjectRoleInput,
  ) => Effect.Effect<RoleProjection, AttestationNotFoundError | AttestationDecisionRefusal>;
  readonly submit: (
    input: SubmitTurnInput,
  ) => Effect.Effect<
    AttestationState,
    AttestationNotFoundError | AttestationDecisionRefusal | AttestationCryptoError
  >;
  readonly rework: (
    input: ReworkTurnInput,
  ) => Effect.Effect<
    AttestationState,
    AttestationNotFoundError | AttestationDecisionRefusal | AttestationCryptoError
  >;
  readonly sign: (
    input: SignTurnInput,
  ) => Effect.Effect<
    AttestationState,
    AttestationNotFoundError | AttestationDecisionRefusal | AttestationCryptoError
  >;
  readonly runAutoTurns: (
    input: RunAutoTurnsInput,
  ) => Effect.Effect<
    AutoTurnSummary,
    AttestationNotFoundError | AttestationDecisionRefusal | AttestationCryptoError
  >;
  readonly seal: (
    input: SealAttestationInput,
  ) => Effect.Effect<
    AttestationState,
    AttestationNotFoundError | AttestationDecisionRefusal | AttestationCryptoError
  >;
  readonly exportBundle: (
    input: ExportBundleInput,
  ) => Effect.Effect<AttestationBundle, AttestationNotFoundError>;
}

export class Attestations extends Context.Service<Attestations, AttestationsService>()(
  "effect-attest/Attestations",
) {
  static readonly layer: Layer.Layer<Attestations, never, AttestationStore> = Layer.effect(
    Attestations,
    Effect.gen(function* () {
      const store = yield* AttestationStore;
      const layerAgentRunner = Option.getOrUndefined(yield* Effect.serviceOption(AgentTurnRunner));
      const layerConnectorRunner = Option.getOrUndefined(
        yield* Effect.serviceOption(ConnectorTurnRunner),
      );
      const layerArtifactRenderer = Option.getOrUndefined(
        yield* Effect.serviceOption(ArtifactRenderer),
      );

      const open: AttestationsService["open"] = (input) =>
        Effect.gen(function* () {
          const validSpec = yield* validateAttestationSpec(input.spec);
          const existing = yield* store.find(input.attestationId);
          const specHash = yield* hashCanonicalJson(validSpec);
          const genesisHash = yield* computeGenesisHash(input.attestationId, specHash);
          const timestamp = input.timestamp ?? nowIso();

          const plan = yield* fromResult(
            decide(validSpec, existing?.state, {
              _tag: "OpenAttestation",
              attestationId: input.attestationId,
              specHash,
              genesisHash,
              actorId: input.actorId,
              timestamp,
            }),
          );

          if (plan._tag !== "OpenPlan") {
            return yield* Effect.die(new Error("Unexpected plan from OpenAttestation"));
          }

          const empty = createEmptyState(validSpec, {
            attestationId: input.attestationId,
            specHash,
            genesisHash,
          });

          const openEvent = yield* makeAttestationEvent({
            attestationId: input.attestationId,
            seq: 1,
            prevHash: genesisHash,
            timestamp,
            payload: plan.payload,
          });

          const nextState = evolve(validSpec, empty, openEvent);
          yield* store.save({ spec: validSpec, state: nextState });
          return nextState;
        });

      const get: AttestationsService["get"] = (attestationId) =>
        Effect.map(store.get(attestationId), (record) => record.state);

      const draft: AttestationsService["draft"] = (input) =>
        Effect.gen(function* () {
          const record = yield* store.get(input.attestationId);
          const plan = yield* fromResult(
            decide(record.spec, record.state, {
              _tag: "SaveDraft",
              roleId: input.roleId,
              actorId: input.actorId,
              values: input.values,
              updatedAt: input.updatedAt ?? nowIso(),
            }),
          );
          if (plan._tag !== "DraftPlan") {
            return yield* Effect.die(new Error("Unexpected plan from SaveDraft"));
          }
          yield* store.save({ spec: record.spec, state: plan.nextState });
          return plan.nextState;
        });

      const project: AttestationsService["project"] = (input) =>
        Effect.gen(function* () {
          const record = yield* store.get(input.attestationId);
          return yield* fromResult(
            projectForRole(record.spec, record.state, input.roleId, input.draft),
          );
        });

      const submit: AttestationsService["submit"] = (input) =>
        Effect.gen(function* () {
          const record = yield* store.get(input.attestationId);
          const timestamp = input.timestamp ?? nowIso();
          const plan = yield* fromResult(
            decide(record.spec, record.state, {
              _tag: "SubmitTurn",
              stepId: input.stepId,
              roleId: input.roleId,
              actorId: input.actorId,
              values: input.values,
              timestamp,
              ...(input.dryRun !== undefined ? { dryRun: input.dryRun } : {}),
              ...(input.aiTrace !== undefined ? { aiTrace: input.aiTrace } : {}),
              ...(input.connector !== undefined ? { connector: input.connector } : {}),
            }),
          );

          if (plan._tag !== "SubmitPlan") {
            return yield* Effect.die(new Error("Unexpected plan from SubmitTurn"));
          }
          if (plan.dryRun) {
            return record.state;
          }

          const sortedFields = Object.keys(plan.acceptedValues).sort();
          const commitments: Record<string, string> = {};
          const disclosures: Record<string, FieldDisclosure> = {};

          if (plan.outcome === "observed") {
            for (const fieldId of sortedFields) {
              const val = plan.acceptedValues[fieldId]!;
              const salt = yield* generateSaltHex(16);
              const commitment = yield* commitValue(fieldId, val, salt);
              commitments[fieldId] = commitment;
              disclosures[fieldId] = {
                value: val,
                salt,
                commitment,
              };
            }
          }

          const nextSeq = record.state.events.length + 1;
          const event = yield* makeAttestationEvent({
            attestationId: record.state.attestationId,
            seq: nextSeq,
            prevHash: record.state.headHash,
            timestamp: plan.timestamp,
            payload: {
              _tag: "TurnSubmitted",
              stepId: plan.step.id,
              roleId: plan.roleId,
              actorId: plan.actorId,
              outcome: plan.outcome,
              fields: plan.outcome === "observed" ? sortedFields : [],
              commitments: plan.outcome === "observed" ? commitments : {},
              ...(plan.aiTrace ? { aiTrace: plan.aiTrace } : {}),
              ...(plan.connector ? { connector: plan.connector } : {}),
            },
          });

          const nextState = evolve(record.spec, record.state, event, disclosures);
          yield* store.save({ spec: record.spec, state: nextState });
          return nextState;
        });

      const rework: AttestationsService["rework"] = (input) =>
        Effect.gen(function* () {
          const record = yield* store.get(input.attestationId);
          const timestamp = input.timestamp ?? nowIso();
          const plan = yield* fromResult(
            decide(record.spec, record.state, {
              _tag: "RequestRework",
              stepId: input.stepId,
              ...(input.targetStepId !== undefined ? { targetStepId: input.targetStepId } : {}),
              roleId: input.roleId,
              actorId: input.actorId,
              reason: input.reason,
              timestamp,
              ...(input.dryRun !== undefined ? { dryRun: input.dryRun } : {}),
            }),
          );

          if (plan._tag !== "ReworkPlan") {
            return yield* Effect.die(new Error("Unexpected plan from RequestRework"));
          }
          if (plan.dryRun) {
            return record.state;
          }

          const event = yield* makeAttestationEvent({
            attestationId: record.state.attestationId,
            seq: record.state.events.length + 1,
            prevHash: record.state.headHash,
            timestamp: plan.timestamp,
            payload: plan.payload,
          });

          const nextState = evolve(record.spec, record.state, event);
          yield* store.save({ spec: record.spec, state: nextState });
          return nextState;
        });

      const sign: AttestationsService["sign"] = (input) =>
        Effect.gen(function* () {
          const record = yield* store.get(input.attestationId);
          const signedAt = input.signedAt ?? nowIso();
          const step = record.spec.steps.find((s) => s.id === input.stepId);
          const stepRec = record.state.stepRecords[input.stepId];
          const consentHash = yield* hashConsent(input.consent);
          const statement =
            input.statement ?? step?.statement ?? `I attest to step '${input.stepId}'.`;

          let keyId: string;
          let publicKeyHex: string;
          let signatureHex: string;

          if (input.keyPair !== undefined) {
            keyId = input.keyPair.keyId;
            publicKeyHex = input.keyPair.publicKeyHex;
            if (
              stepRec &&
              stepRec.lastTurnSeq !== undefined &&
              stepRec.lastTurnEventHash !== undefined
            ) {
              const payload = buildTurnSigningPayload({
                attestationId: record.state.attestationId,
                specHash: record.state.specHash,
                stepId: input.stepId,
                roleId: input.roleId,
                actorId: input.actorId,
                turnSeq: stepRec.lastTurnSeq,
                turnEventHash: stepRec.lastTurnEventHash,
                commitments: stepRec.commitments,
                statement,
                consentHash,
                signedAt,
              });
              signatureHex = yield* signCanonicalPayload(payload, input.keyPair.privateKeyPkcs8Hex);
            } else {
              signatureHex = "";
            }
          } else if (input.signature !== undefined) {
            keyId = input.signature.keyId;
            publicKeyHex = input.signature.publicKeyHex;
            signatureHex = input.signature.signatureHex;
          } else {
            return yield* Effect.fail(
              new AttestationDecisionRefusal({
                message: "[SIGNING_KEY_REQUIRED] Provide either keyPair or detached signature.",
                refusals: [
                  {
                    code: "SIGNING_KEY_REQUIRED",
                    step: input.stepId,
                    message: "Provide either keyPair or detached signature.",
                  },
                ],
              }),
            );
          }

          const plan = yield* fromResult(
            decide(record.spec, record.state, {
              _tag: "SignTurn",
              stepId: input.stepId,
              roleId: input.roleId,
              actorId: input.actorId,
              keyId,
              publicKeyHex,
              signatureHex,
              consent: input.consent,
              consentHash,
              statement,
              signedAt,
              ...(input.dryRun !== undefined ? { dryRun: input.dryRun } : {}),
            }),
          );

          if (plan._tag !== "SignPlan") {
            return yield* Effect.die(new Error("Unexpected plan from SignTurn"));
          }
          if (plan.dryRun) {
            return record.state;
          }

          const event = yield* makeAttestationEvent({
            attestationId: record.state.attestationId,
            seq: record.state.events.length + 1,
            prevHash: record.state.headHash,
            timestamp: plan.timestamp,
            payload: plan.payload,
          });

          const nextState = evolve(record.spec, record.state, event);
          yield* store.save({ spec: record.spec, state: nextState });
          return nextState;
        });

      const runAutoTurns: AttestationsService["runAutoTurns"] = (input) =>
        Effect.gen(function* () {
          const callAgentRunner =
            Option.getOrUndefined(yield* Effect.serviceOption(AgentTurnRunner)) ?? layerAgentRunner;
          const callConnectorRunner =
            Option.getOrUndefined(yield* Effect.serviceOption(ConnectorTurnRunner)) ??
            layerConnectorRunner;

          const maxIterations = input.maxIterations ?? 32;
          const executedSteps: Array<string> = [];
          const triggeredReworks: Array<{
            readonly fromStepId: string;
            readonly targetStepId: string;
            readonly reason: string;
          }> = [];
          const attemptedUncertainInPass = new Set<string>();

          let currentRecord = yield* store.get(input.attestationId);

          for (let iter = 0; iter < maxIterations; iter++) {
            if (currentRecord.state.status === "sealed") break;

            const statuses = computeStepStatuses(currentRecord.spec, currentRecord.state);
            let progressed = false;

            for (const step of currentRecord.spec.steps) {
              const st = statuses[step.id];

              if (step.kind === "ai_check" && st === "ready" && callAgentRunner !== undefined) {
                const output = yield* callAgentRunner.run({
                  attestationId: input.attestationId,
                  spec: currentRecord.spec,
                  step,
                  state: currentRecord.state,
                });

                const actorId = output.actorId ?? `agent:${step.role}`;
                const ts = input.timestamp ?? nowIso();

                yield* submit({
                  attestationId: input.attestationId,
                  stepId: step.id,
                  roleId: step.role,
                  actorId,
                  values: output.values,
                  aiTrace: output.aiTrace,
                  timestamp: ts,
                });
                executedSteps.push(step.id);

                if (output.rework !== undefined) {
                  const targetStepId = output.rework.targetStepId ?? step.reworkTarget;
                  if (targetStepId !== undefined) {
                    yield* rework({
                      attestationId: input.attestationId,
                      stepId: step.id,
                      targetStepId,
                      roleId: step.role,
                      actorId,
                      reason: output.rework.reason,
                      timestamp: ts,
                    });
                    triggeredReworks.push({
                      fromStepId: step.id,
                      targetStepId,
                      reason: output.rework.reason,
                    });
                  }
                }

                currentRecord = yield* store.get(input.attestationId);
                progressed = true;
                break;
              }

              if (
                step.kind === "connector_call" &&
                (st === "ready" || st === "uncertain") &&
                !attemptedUncertainInPass.has(step.id) &&
                callConnectorRunner !== undefined
              ) {
                const priorSubmissions = currentRecord.state.events.filter(
                  (e) => e.payload._tag === "TurnSubmitted" && e.payload.stepId === step.id,
                ).length;
                const idempotencyKey = `${input.attestationId}:${step.id}:attempt-${priorSubmissions + 1}`;

                const output = yield* callConnectorRunner.run({
                  attestationId: input.attestationId,
                  idempotencyKey,
                  spec: currentRecord.spec,
                  step,
                  state: currentRecord.state,
                });

                const actorId = output.actorId ?? `connector:${step.role}`;
                const ts = input.timestamp ?? nowIso();

                yield* submit({
                  attestationId: input.attestationId,
                  stepId: step.id,
                  roleId: step.role,
                  actorId,
                  values: output.values,
                  connector: output.connector,
                  timestamp: ts,
                });
                executedSteps.push(step.id);

                if (output.connector.status === "uncertain") {
                  attemptedUncertainInPass.add(step.id);
                }

                currentRecord = yield* store.get(input.attestationId);
                progressed = true;
                break;
              }
            }

            if (!progressed) break;
          }

          return {
            state: currentRecord.state,
            executedSteps,
            triggeredReworks,
          };
        });

      const seal: AttestationsService["seal"] = (input) =>
        Effect.gen(function* () {
          const record = yield* store.get(input.attestationId);
          const sealedAt = input.sealedAt ?? nowIso();
          const callRenderer =
            Option.getOrUndefined(yield* Effect.serviceOption(ArtifactRenderer)) ??
            layerArtifactRenderer;

          // Validate seal readiness first (especially before invoking ArtifactRenderer)
          const preCheck = yield* fromResult(
            decide(record.spec, record.state, {
              _tag: "SealAttestation",
              actorId: input.actorId,
              sealedAt,
              artifacts: input.artifacts,
              dryRun: input.dryRun,
            }),
          );
          if (preCheck._tag !== "SealPlan") {
            return yield* Effect.die(new Error("Unexpected plan from SealAttestation"));
          }
          if (preCheck.dryRun) {
            return record.state;
          }

          const allArtifacts: Array<SealedArtifact> = [...(input.artifacts ?? [])];
          if (callRenderer !== undefined) {
            const rendered = yield* callRenderer.render({
              attestationId: record.state.attestationId,
              spec: record.spec,
              state: record.state,
            });
            for (const item of rendered) {
              const rawBytes =
                typeof item.bytes === "string" ? textEncoder.encode(item.bytes) : item.bytes;
              const digest = yield* sha256Hex(rawBytes);
              allArtifacts.push({
                name: item.name,
                mediaType: item.mediaType,
                sha256: digest,
                bytes: rawBytes.byteLength,
              });
            }
          }

          const event = yield* makeAttestationEvent({
            attestationId: record.state.attestationId,
            seq: record.state.events.length + 1,
            prevHash: record.state.headHash,
            timestamp: sealedAt,
            payload: {
              _tag: "AttestationSealed",
              actorId: input.actorId,
              sealedAt,
              artifacts: allArtifacts,
            },
          });

          const nextState = evolve(record.spec, record.state, event);
          yield* store.save({ spec: record.spec, state: nextState });
          return nextState;
        });

      const exportBundle: AttestationsService["exportBundle"] = (input) =>
        Effect.gen(function* () {
          const record = yield* store.get(input.attestationId);
          const bundle = buildAttestationBundle(
            record.spec,
            record.state,
            input.exportedAt ?? nowIso(),
          );
          return input.redactSensitive === true ? redactSensitive(bundle) : bundle;
        });

      return {
        open,
        get,
        draft,
        project,
        submit,
        rework,
        sign,
        runAutoTurns,
        seal,
        exportBundle,
      };
    }),
  );

  static readonly layerMemory: Layer.Layer<Attestations | AttestationStore> = Layer.provideMerge(
    Attestations.layer,
    AttestationStore.layerMemory,
  );
}
