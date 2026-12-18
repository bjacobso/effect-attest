import { Effect, Schema } from "effect";
import {
  buildTurnSigningPayload,
  canonicalJson,
  commitValue,
  computeEventHash,
  computeGenesisHash,
  deriveKeyId,
  hashCanonicalJson,
  hashConsent,
  sha256Hex,
  verifyCanonicalPayload,
} from "./Chain.js";
import { type AttestationCryptoError, AttestationVerificationError } from "./Diagnostic.js";
import { isValidFieldValue, validateAttestationSpecIssues } from "./Ir.js";
import {
  AttestationBundle,
  computeStepStatuses,
  createEmptyState,
  evolve,
  type TrustedPublicKey,
} from "./Kernel.js";

const HEX_64_RE = /^[0-9a-f]{64}$/u;

export interface VerifyBundleOptions {
  /** Expected head hash pinned out-of-band (e.g. from an audit anchor or certificate). */
  readonly expectedHeadHash?: string | undefined;
  /** Expected AttestationSpec canonical SHA-256 hash. */
  readonly expectedSpecHash?: string | undefined;
  /**
   * Zero-trust public key registry. When provided, signatures are verified strictly
   * against these keys instead of `bundle.publicKeys`.
   */
  readonly trustedKeys?: ReadonlyArray<TrustedPublicKey> | undefined;
  /**
   * Optional raw artifact bytes (keyed by `artifact.name`) to verify against sealed SHA-256 digests.
   */
  readonly artifactBytes?: Readonly<Record<string, Uint8Array | string>> | undefined;
  /** Require attestation status to be `"sealed"`. */
  readonly requireSealed?: boolean | undefined;
}

export interface VerificationReport {
  readonly valid: true;
  readonly attestationId: string;
  readonly specId: string;
  readonly specHash: string;
  readonly genesisHash: string;
  readonly headHash: string;
  readonly status: "open" | "sealed";
  readonly eventCount: number;
  readonly verifiedSignatures: number;
  readonly activeSignatures: number;
  readonly supersededSignatures: number;
  readonly verifiedDisclosures: number;
  readonly verifiedBlindedCommitments: number;
  readonly verifiedArtifacts: number;
}

const failVerify = (
  issues: ReadonlyArray<string>,
  seq?: number,
): Effect.Effect<never, AttestationVerificationError> =>
  Effect.fail(
    new AttestationVerificationError({
      message: issues.join(" "),
      issues,
      ...(seq !== undefined ? { seq } : {}),
    }),
  );

/**
 * Offline zero-trust verifier for an `AttestationBundle` (disclosed or PII-redacted).
 * Verifies genesis -> head hash chain continuity, canonical event digests, salted value commitments,
 * intact blinded commitments for redacted `:sensitive` fields, Ed25519 signatures, and sealed artifacts.
 */
export const verifyBundle = (
  input: unknown,
  options?: VerifyBundleOptions,
): Effect.Effect<VerificationReport, AttestationVerificationError | AttestationCryptoError> =>
  Effect.gen(function* () {
    const bundle = yield* Schema.decodeUnknownEffect(AttestationBundle)(input).pipe(
      Effect.mapError(
        (err) =>
          new AttestationVerificationError({
            message: `Malformed AttestationBundle schema: ${err.message}`,
            issues: [err.message],
          }),
      ),
    );

    const specIssues = validateAttestationSpecIssues(bundle.spec);
    if (specIssues.length > 0) {
      return yield* failVerify(
        specIssues.map((issue) => `Invalid embedded AttestationSpec: ${issue}`),
      );
    }

    const computedSpecHash = yield* hashCanonicalJson(bundle.spec);
    if (!HEX_64_RE.test(bundle.specHash) || bundle.specHash !== computedSpecHash) {
      return yield* failVerify([
        `Bundle specHash mismatch: expected '${computedSpecHash}', got '${bundle.specHash}'.`,
      ]);
    }
    if (options?.expectedSpecHash !== undefined && options.expectedSpecHash !== bundle.specHash) {
      return yield* failVerify([
        `Pinned expectedSpecHash '${options.expectedSpecHash}' does not match bundle specHash '${bundle.specHash}'.`,
      ]);
    }

    const computedGenesis = yield* computeGenesisHash(bundle.attestationId, computedSpecHash);
    if (!HEX_64_RE.test(bundle.genesisHash) || bundle.genesisHash !== computedGenesis) {
      return yield* failVerify([
        `Bundle genesisHash mismatch: expected '${computedGenesis}', got '${bundle.genesisHash}'.`,
      ]);
    }

    if (bundle.events.length === 0) {
      return yield* failVerify(["Bundle contains zero events."]);
    }

    if (options?.expectedHeadHash !== undefined && options.expectedHeadHash !== bundle.headHash) {
      return yield* failVerify([
        `Pinned expectedHeadHash '${options.expectedHeadHash}' does not match bundle headHash '${bundle.headHash}'.`,
      ]);
    }

    const keySource = options?.trustedKeys ?? bundle.publicKeys;
    const trustedKeyMap = new Map<string, TrustedPublicKey>();
    for (const key of keySource) {
      if (trustedKeyMap.has(key.keyId)) {
        return yield* failVerify([`Duplicate public key id '${key.keyId}' in key registry.`]);
      }
      const derivedId = yield* deriveKeyId(key.publicKeyHex);
      if (derivedId !== key.keyId) {
        return yield* failVerify([
          `Public key id '${key.keyId}' does not match derived key id '${derivedId}'.`,
        ]);
      }
      trustedKeyMap.set(key.keyId, key);
    }

    const fieldMap = new Map(bundle.spec.fields.map((f) => [f.id, f]));
    const stepMap = new Map(bundle.spec.steps.map((s) => [s.id, s]));

    let replayState = createEmptyState(bundle.spec, {
      attestationId: bundle.attestationId,
      specHash: computedSpecHash,
      genesisHash: computedGenesis,
    });

    let expectedPrevHash = computedGenesis;
    let verifiedSignatures = 0;
    let verifiedDisclosures = 0;
    let verifiedBlindedCommitments = 0;
    let verifiedArtifacts = 0;
    let sawSeal = false;
    const seenObservedTurnSeqs = new Set<string>();

    for (let i = 0; i < bundle.events.length; i++) {
      const event = bundle.events[i]!;
      const expectedSeq = i + 1;

      if (sawSeal) {
        return yield* failVerify(
          [`No events may appear after AttestationSealed (found event at seq ${expectedSeq}).`],
          expectedSeq,
        );
      }

      if (event.seq !== expectedSeq) {
        return yield* failVerify(
          [`Event sequence discontinuity: expected seq ${expectedSeq}, got ${event.seq}.`],
          expectedSeq,
        );
      }
      if (event.attestationId !== bundle.attestationId) {
        return yield* failVerify(
          [
            `Event attestationId '${event.attestationId}' does not match bundle attestationId '${bundle.attestationId}'.`,
          ],
          expectedSeq,
        );
      }
      if (event.prevHash !== expectedPrevHash) {
        return yield* failVerify(
          [
            `Hash chain broken at seq ${expectedSeq}: expected prevHash '${expectedPrevHash}', got '${event.prevHash}'.`,
          ],
          expectedSeq,
        );
      }

      const computedHash = yield* computeEventHash(event);
      if (!HEX_64_RE.test(event.eventHash) || computedHash !== event.eventHash) {
        return yield* failVerify(
          [
            `Event digest mismatch at seq ${expectedSeq}: expected '${computedHash}', got '${event.eventHash}'.`,
          ],
          expectedSeq,
        );
      }

      const payload = event.payload;
      if ((expectedSeq === 1) !== (payload._tag === "AttestationOpened")) {
        return yield* failVerify(
          [`Sequence 1 must be AttestationOpened (and AttestationOpened cannot appear later).`],
          expectedSeq,
        );
      }

      const seqKey = String(expectedSeq);
      const turnDisclosures = bundle.disclosures[seqKey];

      switch (payload._tag) {
        case "AttestationOpened": {
          if (
            payload.specId !== bundle.spec.id ||
            payload.specVersion !== bundle.spec.version ||
            payload.specHash !== computedSpecHash
          ) {
            return yield* failVerify(
              [
                `AttestationOpened metadata does not match embedded AttestationSpec at seq ${expectedSeq}.`,
              ],
              expectedSeq,
            );
          }
          break;
        }

        case "TurnSubmitted": {
          const step = stepMap.get(payload.stepId);
          if (!step || step.role !== payload.roleId) {
            return yield* failVerify(
              [
                `TurnSubmitted references invalid step/role '${payload.stepId}'/'${payload.roleId}'.`,
              ],
              expectedSeq,
            );
          }

          const statuses = computeStepStatuses(bundle.spec, replayState);
          const currentSt = statuses[step.id];
          if (currentSt !== "ready" && currentSt !== "uncertain") {
            return yield* failVerify(
              [`TurnSubmitted on step '${step.id}' invalid while step status is '${currentSt}'.`],
              expectedSeq,
            );
          }

          if (payload.outcome === "uncertain") {
            if (payload.fields.length > 0 || Object.keys(payload.commitments).length > 0) {
              return yield* failVerify(
                [
                  `Uncertain turn at seq ${expectedSeq} must not carry committed field observations.`,
                ],
                expectedSeq,
              );
            }
            break;
          }

          seenObservedTurnSeqs.add(seqKey);
          const commitmentKeys = Object.keys(payload.commitments);
          if (
            commitmentKeys.length !== payload.fields.length ||
            new Set(payload.fields).size !== payload.fields.length
          ) {
            return yield* failVerify(
              [
                `TurnSubmitted commitments keys do not match declared fields at seq ${expectedSeq}.`,
              ],
              expectedSeq,
            );
          }

          const disclosuresForSeq = turnDisclosures ?? {};
          if (Object.keys(disclosuresForSeq).length !== payload.fields.length) {
            return yield* failVerify(
              [`Disclosure field count mismatch at seq ${expectedSeq}.`],
              expectedSeq,
            );
          }

          for (const fieldId of payload.fields) {
            const fSpec = fieldMap.get(fieldId);
            if (!fSpec || !step.fields.includes(fieldId)) {
              return yield* failVerify(
                [`Field '${fieldId}' is not permitted in step '${step.id}' at seq ${expectedSeq}.`],
                expectedSeq,
              );
            }
            const committedHash = payload.commitments[fieldId];
            if (!committedHash || !HEX_64_RE.test(committedHash)) {
              return yield* failVerify(
                [
                  `Missing or malformed commitment hash for field '${fieldId}' at seq ${expectedSeq}.`,
                ],
                expectedSeq,
              );
            }
            const disclosure = disclosuresForSeq[fieldId];
            if (!disclosure) {
              return yield* failVerify(
                [`Missing field disclosure entry for '${fieldId}' at seq ${expectedSeq}.`],
                expectedSeq,
              );
            }

            if (disclosure.redacted === true) {
              if (fSpec.sensitive !== true) {
                return yield* failVerify(
                  [
                    `Non-sensitive field '${fieldId}' cannot be redacted in AttestationBundle at seq ${expectedSeq}.`,
                  ],
                  expectedSeq,
                );
              }
              if (disclosure.commitment !== committedHash) {
                return yield* failVerify(
                  [
                    `Redacted commitment mismatch for sensitive field '${fieldId}' at seq ${expectedSeq}.`,
                  ],
                  expectedSeq,
                );
              }
              verifiedBlindedCommitments += 1;
            } else {
              if (!isValidFieldValue(fSpec, disclosure.value)) {
                return yield* failVerify(
                  [`Disclosed value for '${fieldId}' violates field spec at seq ${expectedSeq}.`],
                  expectedSeq,
                );
              }
              const recomputed = yield* commitValue(fieldId, disclosure.value, disclosure.salt);
              if (recomputed !== committedHash || disclosure.commitment !== committedHash) {
                return yield* failVerify(
                  [
                    `Value commitment mismatch for field '${fieldId}' at seq ${expectedSeq}: field value or salt was tampered.`,
                  ],
                  expectedSeq,
                );
              }
              verifiedDisclosures += 1;
            }
          }
          break;
        }

        case "ReworkRequested": {
          const step = stepMap.get(payload.fromStepId);
          if (!step || step.role !== payload.roleId) {
            return yield* failVerify(
              [`ReworkRequested references invalid step/role at seq ${expectedSeq}.`],
              expectedSeq,
            );
          }
          break;
        }

        case "TurnSigned": {
          const step = stepMap.get(payload.stepId);
          const stepRec = replayState.stepRecords[payload.stepId];
          if (
            !step ||
            !step.requiresSignature ||
            step.role !== payload.roleId ||
            !stepRec ||
            stepRec.phase !== "awaiting_signature" ||
            stepRec.lastTurnSeq !== payload.turnSeq ||
            stepRec.lastTurnEventHash !== payload.turnEventHash
          ) {
            return yield* failVerify(
              [`TurnSigned at seq ${expectedSeq} does not match an awaiting-signature turn.`],
              expectedSeq,
            );
          }

          if (canonicalJson(payload.commitments) !== canonicalJson(stepRec.commitments)) {
            return yield* failVerify(
              [`TurnSigned commitments do not match turn commitments at seq ${expectedSeq}.`],
              expectedSeq,
            );
          }

          if (step.statement !== undefined && payload.statement !== step.statement) {
            return yield* failVerify(
              [
                `TurnSigned statement does not match required step statement at seq ${expectedSeq}.`,
              ],
              expectedSeq,
            );
          }

          if (!payload.consent.accepted || payload.consent.disclosure.trim().length === 0) {
            return yield* failVerify(
              [`TurnSigned missing accepted ESIGN consent at seq ${expectedSeq}.`],
              expectedSeq,
            );
          }
          const expectedConsentHash = yield* hashConsent(payload.consent);
          if (expectedConsentHash !== payload.consentHash) {
            return yield* failVerify(
              [`TurnSigned consentHash mismatch at seq ${expectedSeq}.`],
              expectedSeq,
            );
          }

          const trustedKey = trustedKeyMap.get(payload.keyId);
          if (!trustedKey || trustedKey.publicKeyHex !== payload.publicKeyHex) {
            return yield* failVerify(
              [`Untrusted or mismatched signing key '${payload.keyId}' at seq ${expectedSeq}.`],
              expectedSeq,
            );
          }
          if (trustedKey.roleId !== undefined && trustedKey.roleId !== payload.roleId) {
            return yield* failVerify(
              [`Signing key '${payload.keyId}' is not authorized for role '${payload.roleId}'.`],
              expectedSeq,
            );
          }
          if (trustedKey.actorId !== undefined && trustedKey.actorId !== payload.actorId) {
            return yield* failVerify(
              [`Signing key '${payload.keyId}' is not bound to actor '${payload.actorId}'.`],
              expectedSeq,
            );
          }

          const signingPayload = buildTurnSigningPayload({
            attestationId: bundle.attestationId,
            specHash: computedSpecHash,
            stepId: payload.stepId,
            roleId: payload.roleId,
            actorId: payload.actorId,
            turnSeq: payload.turnSeq,
            turnEventHash: payload.turnEventHash,
            commitments: payload.commitments,
            statement: payload.statement,
            consentHash: payload.consentHash,
            signedAt: payload.signedAt,
          });

          const sigOk = yield* verifyCanonicalPayload(
            signingPayload,
            payload.signatureHex,
            trustedKey.publicKeyHex,
          );
          if (!sigOk) {
            return yield* failVerify(
              [`Ed25519 signature cryptographic verification failed at seq ${expectedSeq}.`],
              expectedSeq,
            );
          }
          verifiedSignatures += 1;
          break;
        }

        case "AttestationSealed": {
          const preSealStatuses = computeStepStatuses(bundle.spec, replayState);
          const unsealed = bundle.spec.steps.filter((s) => {
            const st = preSealStatuses[s.id];
            return st !== "completed" && st !== "skipped";
          });
          if (unsealed.length > 0) {
            return yield* failVerify(
              [
                `AttestationSealed at seq ${expectedSeq} occurred while steps were incomplete: ${unsealed.map((s) => s.id).join(", ")}.`,
              ],
              expectedSeq,
            );
          }

          for (const artifact of payload.artifacts) {
            if (!HEX_64_RE.test(artifact.sha256) || artifact.bytes < 0) {
              return yield* failVerify(
                [`Malformed sealed artifact digest '${artifact.name}' at seq ${expectedSeq}.`],
                expectedSeq,
              );
            }
            if (
              options?.artifactBytes !== undefined &&
              Object.hasOwn(options.artifactBytes, artifact.name)
            ) {
              const raw = options.artifactBytes[artifact.name]!;
              const actualDigest = yield* sha256Hex(raw);
              if (actualDigest !== artifact.sha256) {
                return yield* failVerify(
                  [
                    `Sealed artifact '${artifact.name}' SHA-256 mismatch: expected '${artifact.sha256}', got '${actualDigest}'.`,
                  ],
                  expectedSeq,
                );
              }
            }
            verifiedArtifacts += 1;
          }
          sawSeal = true;
          break;
        }
      }

      replayState = evolve(bundle.spec, replayState, event, turnDisclosures);
      expectedPrevHash = event.eventHash;
    }

    // Ensure no extra unreferenced disclosure sequences were injected into `bundle.disclosures`
    for (const seqKey of Object.keys(bundle.disclosures)) {
      if (!seenObservedTurnSeqs.has(seqKey)) {
        return yield* failVerify([`Unexpected unreferenced disclosure entry for seq '${seqKey}'.`]);
      }
    }

    if (bundle.headHash !== replayState.headHash) {
      return yield* failVerify([
        `Bundle headHash '${bundle.headHash}' does not match final eventHash '${replayState.headHash}'.`,
      ]);
    }

    if (options?.requireSealed === true && replayState.status !== "sealed") {
      return yield* failVerify([
        `Expected attestation to be 'sealed', but verified status is '${replayState.status}'.`,
      ]);
    }

    // Verify snapshot integrity against deterministic replay
    const finalStatuses = computeStepStatuses(bundle.spec, replayState);
    const expectedCompleted = bundle.spec.steps
      .filter((s) => finalStatuses[s.id] === "completed")
      .map((s) => s.id);
    const expectedSkipped = bundle.spec.steps
      .filter((s) => finalStatuses[s.id] === "skipped")
      .map((s) => s.id);

    const expectedRedacted = bundle.spec.fields
      .filter(
        (f) =>
          f.sensitive === true &&
          Object.hasOwn(replayState.commitments, f.id) &&
          !Object.hasOwn(replayState.values, f.id),
      )
      .map((f) => f.id)
      .sort();

    const expectedSnapshot = {
      status: replayState.status,
      completedSteps: expectedCompleted,
      skippedSteps: expectedSkipped,
      disclosedValues: replayState.values,
      redactedFields: expectedRedacted,
      commitments: replayState.commitments,
      sealedArtifacts: replayState.sealedArtifacts,
      ...(replayState.sealedAt !== undefined ? { sealedAt: replayState.sealedAt } : {}),
    };

    if (canonicalJson(bundle.snapshot) !== canonicalJson(expectedSnapshot)) {
      return yield* failVerify([
        "Bundle snapshot does not match deterministic replay of the verified event chain.",
      ]);
    }

    const activeSignatures = replayState.signatures.filter((s) => !s.superseded).length;
    const supersededSignatures = replayState.signatures.filter((s) => s.superseded).length;

    return {
      valid: true,
      attestationId: bundle.attestationId,
      specId: bundle.spec.id,
      specHash: computedSpecHash,
      genesisHash: computedGenesis,
      headHash: replayState.headHash,
      status: replayState.status,
      eventCount: bundle.events.length,
      verifiedSignatures,
      activeSignatures,
      supersededSignatures,
      verifiedDisclosures,
      verifiedBlindedCommitments,
      verifiedArtifacts,
    };
  });
