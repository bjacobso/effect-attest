import { Effect, Exit, Layer } from "effect";
import { describe, expect, it } from "vitest";
import {
  AgentTurnRunner,
  ArtifactRenderer,
  AttestationDecisionRefusal,
  Attestations,
  AttestationSpecError,
  AttestationVerificationError,
  Chain,
  ConnectorTurnRunner,
  FormaParseError,
  MASKED_SENSITIVE_VALUE,
  canonicalJson,
  compileAttestationForma,
  describeExpr,
  evaluateExpr,
  evaluateExpr3,
  foldEvents,
  formatAttestationForma,
  generateEd25519KeyPair,
  generateEffectModule,
  redactSensitive,
  signCanonicalPayload,
  verifyBundle,
} from "../src/index.js";

const CA_RN_FORMA = `
(attestation ca-rn-license-check
  :version "1.0.0"
  :title "California RN License Verification"
  (role nurse :kind :human :label "Registered Nurse")
  (role vision-qc :kind :agent :label "License OCR & Legibility Check")
  (role nursys :kind :connector :label "Nursys Registry")
  (role compliance :kind :human :label "Compliance Officer")
  (field license-number :type :string :label "RN License Number" :required true)
  (field ssn :type :string :label "SSN" :sensitive true :required true)
  (field license-photo :type :file :label "License Photo" :required true)
  (field ocr-legible :type :boolean :label "Photo Legible")
  (field ocr-confidence :type :number :label "OCR Confidence")
  (field nursys-status :type :choice :choices ["ACTIVE" "EXPIRED" "NOT_FOUND"] :label "Nursys Status")
  (field review-notes :type :string :label "Compliance Notes" :show-when (!= nursys-status "ACTIVE") :required-when (!= nursys-status "ACTIVE"))
  (step submit-license :role nurse :kind :form :fields [license-number ssn license-photo] :sign "I attest this license belongs to me.")
  (step check-photo :role vision-qc :kind :ai_check :after [submit-license] :fields [ocr-legible ocr-confidence] :rework submit-license)
  (step verify-registry :role nursys :kind :connector_call :after [check-photo] :when (= ocr-legible true) :fields [nursys-status])
  (step manual-escalation :role compliance :kind :review :after [verify-registry] :when (!= nursys-status "ACTIVE") :fields [review-notes] :sign "Reviewed exception."))
`;

const I9_SECTION_1_FORMA = `
(attestation i9-section-1
  :version "2.0.0"
  :title "Form I-9 Employment Eligibility Verification"
  (role employee :kind :human :label "Employee")
  (field full-name :type :string :label "Full Legal Name" :required true)
  (field citizenship-status :type :choice :choices ["citizen" "noncitizen_national" "lpr" "authorized_alien"] :label "Citizenship Status" :required true)
  (field alien-number :type :string :label "Alien Registration / USCIS Number" :show-when (in citizenship-status ["lpr" "authorized_alien"]) :required-when (= citizenship-status "lpr") :pattern "^A[0-9]{7,9}$")
  (field work-auth-expiry :type :date :label "Work Authorization Expiration" :show-when (= citizenship-status "authorized_alien"))
  (step attest-eligibility :role employee :kind :form :fields [full-name citizenship-status alien-number work-auth-expiry] :sign "I attest, under penalty of perjury, to my citizenship or immigration status.")
  (rule authorized-alien-requires-expiry
    :field work-auth-expiry
    :message "Aliens authorized to work must provide a work authorization expiration date."
    :when (= citizenship-status "authorized_alien")
    :require (known work-auth-expiry))
  (rule lpr-requires-alien-number
    :field alien-number
    :message "Lawful Permanent Residents must provide an Alien Registration Number."
    :when (= citizenship-status "lpr")
    :require (known alien-number)))
`;

const ESIGN_CONSENT = {
  accepted: true,
  disclosure: "I consent to use electronic records and signatures for this attested ceremony.",
  acceptedAt: "2026-12-18T05:00:00.000Z",
} as const;

describe("effect-attest", () => {
  describe("1. Forma prelude compiler, static validation, and TypeScript codegen", () => {
    it("compiles .forma source into a validated AttestationSpec, round-trips .forma, and emits an Effect TypeScript module", async () => {
      const spec = await Effect.runPromise(compileAttestationForma(CA_RN_FORMA));

      expect(spec.id).toBe("ca-rn-license-check");
      expect(spec.version).toBe("1.0.0");
      expect(spec.roles).toHaveLength(4);
      expect(spec.fields).toHaveLength(7);
      expect(spec.steps).toHaveLength(4);
      expect(spec.steps[0]?.requiresSignature).toBe(true);
      expect(spec.steps[0]?.statement).toBe("I attest this license belongs to me.");
      expect(spec.steps[1]?.reworkTarget).toBe("submit-license");

      // Lossless semantic round-trip via formatAttestationForma -> compileAttestationForma
      const formatted = formatAttestationForma(spec);
      expect(formatted.startsWith("(attestation ca-rn-license-check\n")).toBe(true);
      const roundTripped = await Effect.runPromise(compileAttestationForma(formatted));
      expect(canonicalJson(roundTripped)).toBe(canonicalJson(spec));

      // Emit TypeScript module (Effect.Schema + typed AttestationSpec)
      const generatedTs = generateEffectModule(spec);
      expect(generatedTs).toContain('import { Schema } from "effect";');
      expect(generatedTs).toContain('import type { AttestationSpec } from "effect-attest/Ir";');
      expect(generatedTs).toContain("export const CaRnLicenseCheckRoleId = Schema.Literals([");
      expect(generatedTs).toContain("export const CaRnLicenseCheckStepId = Schema.Literals([");
      expect(generatedTs).toContain("export const CaRnLicenseCheckFields = Schema.Struct({");
      expect(generatedTs).toContain(
        '"nursys-status": Schema.optional(Schema.Literals(["ACTIVE", "EXPIRED", "NOT_FOUND"]))',
      );
      expect(generatedTs).toContain(
        "export const caRnLicenseCheckAttestationSpec: AttestationSpec =",
      );
    });

    it("rejects DAG cycles, unknown role/field refs, and forward rework targets with AttestationSpecError", async () => {
      const cyclicForma = `
        (attestation bad-cycle
          :version "1.0.0"
          :title "Cyclic Attestation"
          (role worker :kind :human :label "Worker")
          (field note :type :string :label "Note")
          (step step-a :role worker :kind :form :after [step-b] :fields [note])
          (step step-b :role worker :kind :review :after [step-a] :fields [note]))
      `;
      const cycleExit = await Effect.runPromiseExit(compileAttestationForma(cyclicForma));
      expect(Exit.isFailure(cycleExit)).toBe(true);
      if (Exit.isFailure(cycleExit)) {
        const err = cycleExit.cause.reasons[0];
        expect(err?._tag).toBe("Fail");
        if (err?._tag === "Fail") {
          expect(err.error).toBeInstanceOf(AttestationSpecError);
          if (err.error instanceof AttestationSpecError) {
            expect(err.error.issues.some((i) => i.includes("cycle"))).toBe(true);
          }
        }
      }

      const badRefsAndReworkForma = `
        (attestation bad-refs
          :version "1.0.0"
          :title "Bad References"
          (role worker :kind :human :label "Worker")
          (field note :type :string :label "Note")
          (step step-1 :role worker :kind :form :fields [note missing-field] :rework step-2)
          (step step-2 :role ghost-role :kind :review :after [step-1] :fields [note]))
      `;
      const refsExit = await Effect.runPromiseExit(compileAttestationForma(badRefsAndReworkForma));
      expect(Exit.isFailure(refsExit)).toBe(true);
      if (Exit.isFailure(refsExit)) {
        const reason = refsExit.cause.reasons[0];
        if (reason?._tag === "Fail" && reason.error instanceof AttestationSpecError) {
          expect(reason.error.issues.some((i) => i.includes("unknown field 'missing-field'"))).toBe(
            true,
          );
          expect(reason.error.issues.some((i) => i.includes("unknown role 'ghost-role'"))).toBe(
            true,
          );
          expect(
            reason.error.issues.some((i) => i.includes("must precede 'step-1' in the :after DAG")),
          ).toBe(true);
        }
      }

      const syntaxExit = await Effect.runPromiseExit(
        compileAttestationForma("(attestation broken [)"),
      );
      expect(Exit.isFailure(syntaxExit)).toBe(true);
      if (Exit.isFailure(syntaxExit)) {
        const reason = syntaxExit.cause.reasons[0];
        if (reason?._tag === "Fail") {
          expect(reason.error).toBeInstanceOf(FormaParseError);
        }
      }
    });
  });

  describe("2. End-to-end Travel Nurse RN License flow (rework + AI trace + connector + PDF seal + offline verify)", () => {
    it("runs full multi-party rework loop, skips manual-escalation on ACTIVE, seals PDF artifact, and verifies offline", async () => {
      const sealedPdfContent = "%PDF-1.7\n% Sealed California RN Verification Certificate\n%%EOF";
      const dispatchedIdempotencyKeys: Array<string> = [];
      let agentAttempt = 0;

      const agentLayer = AgentTurnRunner.layer(({ state }) =>
        Effect.sync(() => {
          agentAttempt += 1;
          const photo = state.values["license-photo"];
          if (photo === "blob:sha256:blurry-photo" || agentAttempt === 1) {
            return {
              values: {
                "ocr-legible": false,
                "ocr-confidence": 0.42,
              },
              aiTrace: {
                model: "gemini-3-flash-vision",
                promptDigest: "sha256:prompt-v1-ocr",
                confidence: 0.42,
              },
              rework: {
                reason:
                  "License photo is blurry (confidence 0.42 < 0.85); please upload a clear photo.",
              },
            };
          }
          return {
            values: {
              "ocr-legible": true,
              "ocr-confidence": 0.99,
            },
            aiTrace: {
              model: "gemini-3-flash-vision",
              promptDigest: "sha256:prompt-v1-ocr",
              confidence: 0.99,
            },
          };
        }),
      );

      const connectorLayer = ConnectorTurnRunner.layer(({ idempotencyKey }) =>
        Effect.sync(() => {
          dispatchedIdempotencyKeys.push(idempotencyKey);
          return {
            values: {
              "nursys-status": "ACTIVE",
            },
            connector: {
              provider: "nursys-api-v2",
              requestId: "nursys_req_9001",
              status: "observed",
            },
          };
        }),
      );

      const rendererLayer = ArtifactRenderer.layer(({ attestationId, state }) =>
        Effect.succeed([
          {
            name: `${attestationId}-certificate.pdf`,
            mediaType: "application/pdf",
            bytes: `${sealedPdfContent}\nHEAD:${state.headHash}`,
          },
        ]),
      );

      const runtimeLayer = Layer.mergeAll(
        Attestations.layerMemory,
        agentLayer,
        connectorLayer,
        rendererLayer,
      );

      const program = Effect.gen(function* () {
        const spec = yield* compileAttestationForma(CA_RN_FORMA);
        const attestations = yield* Attestations;
        const nurseKeys = yield* generateEd25519KeyPair();

        const opened = yield* attestations.open({
          attestationId: "att_rn_001",
          spec,
          actorId: "system:onboarding",
          timestamp: "2026-12-18T05:00:00.000Z",
        });
        expect(opened.events).toHaveLength(1);

        // Ephemeral draft automatically drops `:sensitive` SSN and never appends to chain
        const afterDraft = yield* attestations.draft({
          attestationId: "att_rn_001",
          roleId: "nurse",
          actorId: "party:nurse_alice",
          values: {
            "license-number": "RN-948271",
            ssn: "123-45-6789",
          },
          updatedAt: "2026-12-18T05:01:00.000Z",
        });
        expect(afterDraft.events).toHaveLength(1);
        expect(afterDraft.drafts["nurse"]?.values).toEqual({ "license-number": "RN-948271" });
        expect(afterDraft.drafts["nurse"]?.values["ssn"]).toBeUndefined();

        // Nurse submits initial (blurry) turn + signs
        yield* attestations.submit({
          attestationId: "att_rn_001",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_alice",
          values: {
            "license-number": "RN-948271",
            ssn: "123-45-6789",
            "license-photo": "blob:sha256:blurry-photo",
          },
          timestamp: "2026-12-18T05:02:00.000Z",
        });

        // Projection masks sensitive SSN value
        const nurseViewBeforeSign = yield* attestations.project({
          attestationId: "att_rn_001",
          roleId: "nurse",
        });
        const ssnProjection = nurseViewBeforeSign.fields.find((f) => f.id === "ssn");
        expect(ssnProjection?.value).toBe(MASKED_SENSITIVE_VALUE);
        expect(nurseViewBeforeSign.activeSteps[0]?.status).toBe("awaiting_signature");

        yield* attestations.sign({
          attestationId: "att_rn_001",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_alice",
          keyPair: nurseKeys,
          consent: ESIGN_CONSENT,
          signedAt: "2026-12-18T05:03:00.000Z",
        });

        // First auto-turn pass: vision-qc runs low-confidence AI check & triggers rework back to submit-license!
        const firstAuto = yield* attestations.runAutoTurns({
          attestationId: "att_rn_001",
          timestamp: "2026-12-18T05:04:00.000Z",
        });
        expect(firstAuto.executedSteps).toEqual(["check-photo"]);
        expect(firstAuto.triggeredReworks).toHaveLength(1);
        expect(firstAuto.triggeredReworks[0]?.targetStepId).toBe("submit-license");

        // Nurse projection shows submit-license reopened with reworkReason
        const nurseReworkView = yield* attestations.project({
          attestationId: "att_rn_001",
          roleId: "nurse",
        });
        expect(nurseReworkView.activeSteps[0]?.id).toBe("submit-license");
        expect(nurseReworkView.activeSteps[0]?.status).toBe("ready");
        expect(nurseReworkView.activeSteps[0]?.reworkReason).toContain("blurry");

        // Nurse re-submits clear photo & re-signs
        yield* attestations.submit({
          attestationId: "att_rn_001",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_alice",
          values: {
            "license-number": "RN-948271",
            ssn: "123-45-6789",
            "license-photo": "blob:sha256:clear-hi-res-photo",
          },
          timestamp: "2026-12-18T05:05:00.000Z",
        });
        yield* attestations.sign({
          attestationId: "att_rn_001",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_alice",
          keyPair: nurseKeys,
          consent: ESIGN_CONSENT,
          signedAt: "2026-12-18T05:06:00.000Z",
        });

        // Second auto-turn pass: vision-qc passes (0.99 confidence) -> nursys connector observes ACTIVE
        const secondAuto = yield* attestations.runAutoTurns({
          attestationId: "att_rn_001",
          timestamp: "2026-12-18T05:07:00.000Z",
        });
        expect(secondAuto.executedSteps).toEqual(["check-photo", "verify-registry"]);
        expect(secondAuto.triggeredReworks).toHaveLength(0);
        expect(dispatchedIdempotencyKeys).toEqual(["att_rn_001:verify-registry:attempt-1"]);

        // Compliance manual-escalation step is automatically skipped because nursys-status == "ACTIVE"
        const complianceView = yield* attestations.project({
          attestationId: "att_rn_001",
          roleId: "compliance",
        });
        expect(complianceView.activeSteps).toHaveLength(0);
        expect(complianceView.steps[0]?.status).toBe("skipped");

        const preSealHead = secondAuto.state.headHash;

        // Seal attestation (invokes ArtifactRenderer and incorporates PDF SHA-256 digest)
        const sealed = yield* attestations.seal({
          attestationId: "att_rn_001",
          actorId: "system:sealer",
          sealedAt: "2026-12-18T05:08:00.000Z",
        });
        expect(sealed.status).toBe("sealed");
        expect(sealed.sealedArtifacts).toHaveLength(1);
        expect(sealed.sealedArtifacts[0]?.name).toBe("att_rn_001-certificate.pdf");

        const bundle = yield* attestations.exportBundle({
          attestationId: "att_rn_001",
          exportedAt: "2026-12-18T05:09:00.000Z",
        });

        const report = yield* verifyBundle(bundle, {
          requireSealed: true,
          trustedKeys: [
            {
              keyId: nurseKeys.keyId,
              publicKeyHex: nurseKeys.publicKeyHex,
              roleId: "nurse",
              actorId: "party:nurse_alice",
            },
          ],
          artifactBytes: {
            "att_rn_001-certificate.pdf": `${sealedPdfContent}\nHEAD:${preSealHead}`,
          },
        });

        return { bundle, report, sealed };
      });

      const { bundle, report, sealed } = await Effect.runPromise(
        program.pipe(Effect.provide(runtimeLayer)),
      );

      expect(bundle.format).toBe("effect-attest-bundle-v1");
      expect(report.valid).toBe(true);
      expect(report.attestationId).toBe("att_rn_001");
      expect(report.status).toBe("sealed");
      expect(report.verifiedSignatures).toBe(2);
      expect(report.activeSignatures).toBe(1);
      expect(report.supersededSignatures).toBe(1);
      expect(report.verifiedArtifacts).toBe(1);
      expect(bundle.snapshot.completedSteps).toEqual([
        "submit-license",
        "check-photo",
        "verify-registry",
      ]);
      expect(bundle.snapshot.skippedSteps).toEqual(["manual-escalation"]);

      // Pure foldEvents reproduces identical headHash and values from genesis
      const folded = foldEvents(
        bundle.spec,
        {
          attestationId: bundle.attestationId,
          specHash: bundle.specHash,
          genesisHash: bundle.genesisHash,
        },
        bundle.events,
        bundle.disclosures,
      );
      expect(folded.headHash).toBe(sealed.headHash);
      expect(folded.values).toEqual(sealed.values);

      // Verify aiTrace is permanently recorded in the chain events so replay never re-invokes an LLM
      const aiEvents = bundle.events.filter(
        (e) => e.payload._tag === "TurnSubmitted" && e.payload.stepId === "check-photo",
      );
      expect(aiEvents).toHaveLength(2);
      if (aiEvents[1]?.payload._tag === "TurnSubmitted") {
        expect(aiEvents[1].payload.aiTrace?.confidence).toBe(0.99);
        expect(aiEvents[1].payload.aiTrace?.model).toBe("gemini-3-flash-vision");
      }
    });

    it("enforces Ack != Observation: uncertain connector acknowledgments cannot commit values or unlock sealing", async () => {
      const program = Effect.gen(function* () {
        const spec = yield* compileAttestationForma(CA_RN_FORMA);
        const attestations = yield* Attestations;
        const nurseKeys = yield* generateEd25519KeyPair();

        yield* attestations.open({ attestationId: "att_ack_test", spec, actorId: "sys" });
        yield* attestations.submit({
          attestationId: "att_ack_test",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_1",
          values: {
            "license-number": "RN-100",
            ssn: "111-22-3333",
            "license-photo": "blob:sha256:clear",
          },
        });
        yield* attestations.sign({
          attestationId: "att_ack_test",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_1",
          keyPair: nurseKeys,
          consent: ESIGN_CONSENT,
        });
        yield* attestations.submit({
          attestationId: "att_ack_test",
          stepId: "check-photo",
          roleId: "vision-qc",
          actorId: "agent:vision",
          values: { "ocr-legible": true, "ocr-confidence": 0.98 },
          aiTrace: { model: "vision-v1", promptDigest: "p1", confidence: 0.98 },
        });

        // 1. Passing field values with status: "uncertain" is refused
        const badUncertain = yield* Effect.exit(
          attestations.submit({
            attestationId: "att_ack_test",
            stepId: "verify-registry",
            roleId: "nursys",
            actorId: "connector:nursys",
            values: { "nursys-status": "ACTIVE" },
            connector: { provider: "nursys", requestId: "req_202", status: "uncertain" },
          }),
        );
        expect(Exit.isFailure(badUncertain)).toBe(true);

        // 2. Recording an uncertain acknowledgment (values: {}) logs the attempt but keeps step "uncertain"
        yield* attestations.submit({
          attestationId: "att_ack_test",
          stepId: "verify-registry",
          roleId: "nursys",
          actorId: "connector:nursys",
          values: {},
          connector: { provider: "nursys", requestId: "req_202", status: "uncertain" },
        });

        // Sealing must fail because verify-registry is only "uncertain", not "completed"
        const prematureSeal = yield* Effect.exit(
          attestations.seal({ attestationId: "att_ack_test", actorId: "sys" }),
        );
        expect(Exit.isFailure(prematureSeal)).toBe(true);
      });

      await Effect.runPromise(program.pipe(Effect.provide(Attestations.layerMemory)));
    });
  });

  describe("3. Conditional escalation path (nursys-status = EXPIRED)", () => {
    it("activates manual-escalation and :show-when reveals review-notes when nursys-status is EXPIRED", async () => {
      const program = Effect.gen(function* () {
        const spec = yield* compileAttestationForma(CA_RN_FORMA);
        const attestations = yield* Attestations;
        const nurseKeys = yield* generateEd25519KeyPair();
        const complianceKeys = yield* generateEd25519KeyPair();

        yield* attestations.open({
          attestationId: "att_expired_01",
          spec,
          actorId: "system:onboarding",
        });

        // Before nursys runs, 3-valued Kleene logic ensures review-notes is NOT prematurely visible!
        const initialComplianceView = yield* attestations.project({
          attestationId: "att_expired_01",
          roleId: "compliance",
        });
        expect(initialComplianceView.fields[0]?.id).toBe("review-notes");
        expect(initialComplianceView.fields[0]?.visible).toBe(false);
        expect(initialComplianceView.fields[0]?.visibilityDescription).toBe(
          "shown when nursys-status is not 'ACTIVE'",
        );

        yield* attestations.submit({
          attestationId: "att_expired_01",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_bob",
          values: {
            "license-number": "RN-551920",
            ssn: "987-65-4321",
            "license-photo": "blob:sha256:bob-license",
          },
        });
        yield* attestations.sign({
          attestationId: "att_expired_01",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_bob",
          keyPair: nurseKeys,
          consent: ESIGN_CONSENT,
        });

        yield* attestations.submit({
          attestationId: "att_expired_01",
          stepId: "check-photo",
          roleId: "vision-qc",
          actorId: "agent:vision-qc",
          values: { "ocr-legible": true, "ocr-confidence": 0.96 },
          aiTrace: { model: "gemini-3-flash", promptDigest: "sha256:p1", confidence: 0.96 },
        });

        yield* attestations.submit({
          attestationId: "att_expired_01",
          stepId: "verify-registry",
          roleId: "nursys",
          actorId: "connector:nursys",
          values: { "nursys-status": "EXPIRED" },
          connector: { provider: "nursys", requestId: "req_exp_1", status: "observed" },
        });

        // Now manual-escalation is active and review-notes is visible + dynamically required!
        const activeComplianceView = yield* attestations.project({
          attestationId: "att_expired_01",
          roleId: "compliance",
        });
        expect(activeComplianceView.activeSteps).toHaveLength(1);
        expect(activeComplianceView.activeSteps[0]?.id).toBe("manual-escalation");
        expect(activeComplianceView.fields[0]?.visible).toBe(true);
        expect(activeComplianceView.fields[0]?.required).toBe(true);

        // Attempting to seal before compliance completes manual-escalation fails
        const blockedSeal = yield* Effect.exit(
          attestations.seal({ attestationId: "att_expired_01", actorId: "system:sealer" }),
        );
        expect(Exit.isFailure(blockedSeal)).toBe(true);

        // Compliance submits review-notes and signs exception attestation
        yield* attestations.submit({
          attestationId: "att_expired_01",
          stepId: "manual-escalation",
          roleId: "compliance",
          actorId: "user:compliance_officer_1",
          values: {
            "review-notes": "Verified renewal receipt with CA BRN; temporary waiver granted.",
          },
        });
        yield* attestations.sign({
          attestationId: "att_expired_01",
          stepId: "manual-escalation",
          roleId: "compliance",
          actorId: "user:compliance_officer_1",
          keyPair: complianceKeys,
          consent: ESIGN_CONSENT,
        });

        yield* attestations.seal({ attestationId: "att_expired_01", actorId: "system:sealer" });
        const bundle = yield* attestations.exportBundle({ attestationId: "att_expired_01" });
        return yield* verifyBundle(bundle, { requireSealed: true });
      });

      const report = await Effect.runPromise(
        program.pipe(Effect.provide(Attestations.layerMemory)),
      );
      expect(report.valid).toBe(true);
      expect(report.verifiedSignatures).toBe(2);
      expect(report.activeSignatures).toBe(2);
    });
  });

  describe("4. dryRun validation, cross-field rules, and describeExpr", () => {
    it("catches I-9 LPR / Authorized Alien cross-field rule refusals with dryRun: true without mutating the chain", async () => {
      expect(
        describeExpr({ op: "eq", field: "citizenship_status", value: "lpr" }, "required when"),
      ).toBe("required when citizenship_status is 'lpr'");

      const program = Effect.gen(function* () {
        const spec = yield* compileAttestationForma(I9_SECTION_1_FORMA);
        const attestations = yield* Attestations;

        const opened = yield* attestations.open({
          attestationId: "att_i9_001",
          spec,
          actorId: "hr:system",
        });
        expect(opened.events).toHaveLength(1);

        // Role projection includes plain-English descriptions
        const proj = yield* attestations.project({
          attestationId: "att_i9_001",
          roleId: "employee",
          draft: { "citizenship-status": "lpr" },
        });
        const alienField = proj.fields.find((f) => f.id === "alien-number");
        expect(alienField?.visible).toBe(true);
        expect(alienField?.required).toBe(true);
        expect(alienField?.requiredDescription).toBe("required when citizenship-status is 'lpr'");

        // 1. dryRun: true catches LPR missing Alien Number
        const lprExit = yield* Effect.exit(
          attestations.submit({
            attestationId: "att_i9_001",
            stepId: "attest-eligibility",
            roleId: "employee",
            actorId: "party:emp_1",
            values: {
              "full-name": "Maria Gomez",
              "citizenship-status": "lpr",
            },
            dryRun: true,
          }),
        );
        expect(Exit.isFailure(lprExit)).toBe(true);
        if (Exit.isFailure(lprExit)) {
          const reason = lprExit.cause.reasons[0];
          if (reason?._tag === "Fail" && reason.error instanceof AttestationDecisionRefusal) {
            expect(reason.error.refusals.some((r) => r.field === "alien-number")).toBe(true);
            expect(reason.error.refusals.some((r) => r.code === "lpr-requires-alien-number")).toBe(
              true,
            );
          }
        }

        // 2. dryRun: true catches cross-field rule authorized-alien-requires-expiry
        const authAlienExit = yield* Effect.exit(
          attestations.submit({
            attestationId: "att_i9_001",
            stepId: "attest-eligibility",
            roleId: "employee",
            actorId: "party:emp_1",
            values: {
              "full-name": "Maria Gomez",
              "citizenship-status": "authorized_alien",
              "alien-number": "A123456789",
            },
            dryRun: true,
          }),
        );
        expect(Exit.isFailure(authAlienExit)).toBe(true);
        if (Exit.isFailure(authAlienExit)) {
          const reason = authAlienExit.cause.reasons[0];
          if (reason?._tag === "Fail" && reason.error instanceof AttestationDecisionRefusal) {
            expect(
              reason.error.refusals.some((r) => r.code === "authorized-alien-requires-expiry"),
            ).toBe(true);
          }
        }

        // 3. Valid dryRun: true succeeds WITHOUT appending any event to the chain!
        const afterValidDryRun = yield* attestations.submit({
          attestationId: "att_i9_001",
          stepId: "attest-eligibility",
          roleId: "employee",
          actorId: "party:emp_1",
          values: {
            "full-name": "Maria Gomez",
            "citizenship-status": "lpr",
            "alien-number": "A123456789",
          },
          dryRun: true,
        });
        expect(afterValidDryRun.events).toHaveLength(1);
        expect(afterValidDryRun.headHash).toBe(opened.headHash);
        expect(afterValidDryRun.values).toEqual({});
      });

      await Effect.runPromise(program.pipe(Effect.provide(Attestations.layerMemory)));
    });
  });

  describe("5. Sensitive PII redaction & cryptographic tamper detection proof", () => {
    it("redacts SSN plaintext + salt while preserving 100% offline verification, and fails on any tampering", async () => {
      const secretSsn = "123-45-6789";
      const pdfBytes = new TextEncoder().encode("%PDF-1.7\nsealed-rn-evidence\n%%EOF");

      const rendererLayer = ArtifactRenderer.layer(() =>
        Effect.succeed([
          {
            name: "sealed.pdf",
            mediaType: "application/pdf",
            bytes: pdfBytes,
          },
        ]),
      );

      const program = Effect.gen(function* () {
        const spec = yield* compileAttestationForma(CA_RN_FORMA);
        const attestations = yield* Attestations;
        const nurseKeys = yield* generateEd25519KeyPair();

        yield* attestations.open({ attestationId: "att_redact_01", spec, actorId: "sys" });
        yield* attestations.submit({
          attestationId: "att_redact_01",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_1",
          values: {
            "license-number": "RN-777888",
            ssn: secretSsn,
            "license-photo": "blob:sha256:photo1",
          },
        });
        yield* attestations.sign({
          attestationId: "att_redact_01",
          stepId: "submit-license",
          roleId: "nurse",
          actorId: "party:nurse_1",
          keyPair: nurseKeys,
          consent: ESIGN_CONSENT,
        });
        yield* attestations.submit({
          attestationId: "att_redact_01",
          stepId: "check-photo",
          roleId: "vision-qc",
          actorId: "agent:vision",
          values: { "ocr-legible": true, "ocr-confidence": 0.99 },
          aiTrace: { model: "vision-1", promptDigest: "sha256:p", confidence: 0.99 },
        });
        yield* attestations.submit({
          attestationId: "att_redact_01",
          stepId: "verify-registry",
          roleId: "nursys",
          actorId: "connector:nursys",
          values: { "nursys-status": "ACTIVE" },
          connector: { provider: "nursys", requestId: "r1", status: "observed" },
        });
        yield* attestations.seal({ attestationId: "att_redact_01", actorId: "sys" });

        const fullBundle = yield* attestations.exportBundle({ attestationId: "att_redact_01" });
        const redactedBundle = redactSensitive(fullBundle);

        return { fullBundle, redactedBundle, nurseKeys };
      });

      const { fullBundle, redactedBundle, nurseKeys } = await Effect.runPromise(
        program.pipe(Effect.provide(Layer.merge(Attestations.layerMemory, rendererLayer))),
      );

      // Unredacted bundle contains the plaintext SSN in disclosures/snapshot
      expect(JSON.stringify(fullBundle)).toContain(secretSsn);

      // Redacted bundle strips EVERY trace of SSN plaintext AND its salt
      const serializedRedacted = JSON.stringify(redactedBundle);
      expect(serializedRedacted).not.toContain(secretSsn);
      expect(redactedBundle.snapshot.disclosedValues["ssn"]).toBeUndefined();
      expect(redactedBundle.snapshot.redactedFields).toEqual(["ssn"]);
      const seq2Ssn = redactedBundle.disclosures["2"]?.["ssn"];
      expect(seq2Ssn).toEqual({
        redacted: true,
        commitment: fullBundle.snapshot.commitments["ssn"],
      });

      // Redacted bundle STILL verifies 100% of the hash chain, blinded commitments, Ed25519 signature, and PDF!
      const report = await Effect.runPromise(
        verifyBundle(redactedBundle, {
          requireSealed: true,
          trustedKeys: [
            {
              keyId: nurseKeys.keyId,
              publicKeyHex: nurseKeys.publicKeyHex,
              roleId: "nurse",
            },
          ],
          artifactBytes: { "sealed.pdf": pdfBytes },
        }),
      );
      expect(report.valid).toBe(true);
      expect(report.verifiedBlindedCommitments).toBe(1);
      expect(report.verifiedSignatures).toBe(1);
      expect(report.verifiedArtifacts).toBe(1);

      const assertTamperFails = async (
        tampered: unknown,
        options?: Parameters<typeof verifyBundle>[1],
      ) => {
        const exit = await Effect.runPromiseExit(verifyBundle(tampered, options));
        expect(Exit.isFailure(exit)).toBe(true);
        if (Exit.isFailure(exit)) {
          const reason = exit.cause.reasons[0];
          expect(reason?._tag).toBe("Fail");
          if (reason?._tag === "Fail") {
            expect(reason.error).toBeInstanceOf(AttestationVerificationError);
          }
        }
      };

      // Tamper A: Modify disclosed field value (`license-number`) without updating commitment
      const tamperedField = structuredClone(redactedBundle);
      const licDisclosure = tamperedField.disclosures["2"]?.["license-number"];
      if (licDisclosure && licDisclosure.redacted !== true) {
        (licDisclosure as { value: string }).value = "RN-999999-FAKE";
      }
      await assertTamperFails(tamperedField);

      // Tamper B: Illicitly redact a non-sensitive field (`license-number`)
      const illicitRedaction = structuredClone(redactedBundle);
      const origLic = illicitRedaction.disclosures["2"]?.["license-number"];
      if (origLic) {
        (illicitRedaction.disclosures["2"] as Record<string, unknown>)["license-number"] = {
          redacted: true,
          commitment: origLic.commitment,
        };
      }
      await assertTamperFails(illicitRedaction);

      // Tamper C: Tamper with an event timestamp / prevHash in the chain
      const tamperedEvent = structuredClone(redactedBundle);
      (tamperedEvent.events[1] as { timestamp: string }).timestamp = "2099-01-01T00:00:00.000Z";
      await assertTamperFails(tamperedEvent);

      // Tamper D: Tamper with Ed25519 signature hex
      const tamperedSig = structuredClone(redactedBundle);
      const sigEvent = tamperedSig.events.find((e) => e.payload._tag === "TurnSigned");
      if (sigEvent && sigEvent.payload._tag === "TurnSigned") {
        const flipped =
          (sigEvent.payload.signatureHex.startsWith("00") ? "ff" : "00") +
          sigEvent.payload.signatureHex.slice(2);
        (sigEvent.payload as { signatureHex: string }).signatureHex = flipped;
      }
      await assertTamperFails(tamperedSig);

      // Tamper E: Untrusted / swapped Ed25519 public key in zero-trust verification
      const rogueKeys = await Effect.runPromise(generateEd25519KeyPair());
      await assertTamperFails(redactedBundle, {
        trustedKeys: [{ keyId: rogueKeys.keyId, publicKeyHex: rogueKeys.publicKeyHex }],
      });

      // Tamper F: Modified PDF bytes fail sealed artifact digest verification
      await assertTamperFails(redactedBundle, {
        artifactBytes: { "sealed.pdf": "%PDF-1.7\ntampered-bytes\n%%EOF" },
      });

      // Tamper G: Snapshot tampering
      const tamperedSnapshot = structuredClone(redactedBundle);
      (tamperedSnapshot.snapshot.disclosedValues as Record<string, unknown>)["nursys-status"] =
        "EXPIRED";
      await assertTamperFails(tamperedSnapshot);
    });
  });

  describe("6. RFC 8785 canonical JSON, 3-valued Kleene Expr, and detached client Ed25519 signing", () => {
    it("normalizes RFC 8785 canonical JSON and evaluates 3-valued Kleene condition ASTs", () => {
      expect(canonicalJson({ z: 1, a: -0, omit: undefined, nested: { b: true, a: "ok" } })).toBe(
        '{"a":0,"nested":{"a":"ok","b":true},"z":1}',
      );
      expect(() => canonicalJson({ bad: Number.NaN })).toThrow();

      const expr = {
        op: "and",
        clauses: [
          { op: "neq", field: "status", value: "ACTIVE" },
          { op: "gt", field: "score", value: 0.8 },
        ],
      } as const;

      // When `status` is unknown, neq evaluates to "unknown" instead of falsely returning "true"
      expect(evaluateExpr3(expr, { score: 0.95 })).toBe("unknown");
      expect(evaluateExpr(expr, { score: 0.95 })).toBe(false);
      // When `score <= 0.8`, Kleene `and` short-circuits to "false" even if `status` is unknown
      expect(evaluateExpr3(expr, { score: 0.5 })).toBe("false");
      // When both are known and satisfied:
      expect(evaluateExpr3(expr, { status: "EXPIRED", score: 0.95 })).toBe("true");
      expect(evaluateExpr(expr, { status: "EXPIRED", score: 0.95 })).toBe(true);
    });

    it("supports detached client-side WebCrypto Ed25519 signatures without exposing private keys to Attestations.sign", async () => {
      const program = Effect.gen(function* () {
        const spec = yield* compileAttestationForma(I9_SECTION_1_FORMA);
        const attestations = yield* Attestations;
        const clientKeys = yield* generateEd25519KeyPair();

        yield* attestations.open({
          attestationId: "att_detached_sig",
          spec,
          actorId: "hr:system",
        });
        const afterSubmit = yield* attestations.submit({
          attestationId: "att_detached_sig",
          stepId: "attest-eligibility",
          roleId: "employee",
          actorId: "party:emp_detached",
          values: {
            "full-name": "Ada Lovelace",
            "citizenship-status": "citizen",
          },
          timestamp: "2026-12-18T06:00:00.000Z",
        });

        const stepRec = afterSubmit.stepRecords["attest-eligibility"]!;
        const signedAt = "2026-12-18T06:01:00.000Z";
        const statement =
          "I attest, under penalty of perjury, to my citizenship or immigration status.";
        const consentHash = yield* Chain.hashConsent(ESIGN_CONSENT);
        const signingPayload = Chain.buildTurnSigningPayload({
          attestationId: afterSubmit.attestationId,
          specHash: afterSubmit.specHash,
          stepId: "attest-eligibility",
          roleId: "employee",
          actorId: "party:emp_detached",
          turnSeq: stepRec.lastTurnSeq!,
          turnEventHash: stepRec.lastTurnEventHash!,
          commitments: stepRec.commitments,
          statement,
          consentHash,
          signedAt,
        });

        // Client signs locally in browser WebCrypto; only signatureHex + publicKeyHex sent to Attestations.sign
        const signatureHex = yield* signCanonicalPayload(
          signingPayload,
          clientKeys.privateKeyPkcs8Hex,
        );

        yield* attestations.sign({
          attestationId: "att_detached_sig",
          stepId: "attest-eligibility",
          roleId: "employee",
          actorId: "party:emp_detached",
          signature: {
            keyId: clientKeys.keyId,
            publicKeyHex: clientKeys.publicKeyHex,
            signatureHex,
          },
          consent: ESIGN_CONSENT,
          statement,
          signedAt,
        });

        yield* attestations.seal({ attestationId: "att_detached_sig", actorId: "hr:system" });
        const bundle = yield* attestations.exportBundle({ attestationId: "att_detached_sig" });
        return yield* verifyBundle(bundle, {
          requireSealed: true,
          trustedKeys: [{ keyId: clientKeys.keyId, publicKeyHex: clientKeys.publicKeyHex }],
        });
      });

      const report = await Effect.runPromise(
        program.pipe(Effect.provide(Attestations.layerMemory)),
      );
      expect(report.valid).toBe(true);
      expect(report.verifiedSignatures).toBe(1);
    });
  });
});
