# effect-attest

`effect-attest` is a zero-runtime-dependency, browser-safe **Effect v4** engine for multi-party attested ceremonies: structured DAG workflows where human ESIGN attestations, bounded AI checks, and idempotent external connector observations converge into an **RFC 8785 canonical JSON + SHA-256 hash chain** with **salted PII commitments**, **WebCrypto Ed25519 signatures**, and **zero-trust offline bundle verification**.

- **Pure, browser-safe core (`effect-attest`):** Zero runtime dependencies and zero `node:*` imports. Uses standard WebCrypto (`globalThis.crypto.subtle`) across browsers, Cloudflare Workers, Deno, Bun, and Node.js 22+.
- **Typed error channels (`effect-attest/Diagnostic`):** Every failure mode (`FormaParseError`, `AttestationSpecError`, `AttestationDecisionRefusal`, `AttestationCryptoError`, `AttestationVerificationError`, `AttestationNotFoundError`) is an Effect `Data.TaggedError`.
- **Forma prelude & TypeScript codegen (`effect-attest/Forma`):** Author ceremonies in lossless `(attestation <id> ...)` `.forma` S-expressions, validate DAG/reference invariants statically, and emit standalone Effect v4 TypeScript modules (`Effect.Schema` + typed `AttestationSpec`).
- **100% pure state kernel (`effect-attest/Kernel`):** Deterministic command validation (`dryRun: true` preflight, 3-valued Kleene condition logic, rework loops with downstream invalidation, `Ack != Observation` connector invariant, and ephemeral drafts that automatically drop `:sensitive` fields).
- **Selective PII redaction & offline verification (`effect-attest/Chain`, `effect-attest/Verify`):** Per-field salted SHA-256 commitments allow `:sensitive` fields (like SSNs) and their 128-bit salts to be stripped via `redactSensitive(bundle)` while every event hash and Ed25519 signature in `"effect-attest-bundle-v1"` still verifies offline.

## Installation

```bash
pnpm add effect-attest effect
```

## Architecture & Forma / WorldVM Alignment

`effect-attest` separates **specification authoring** (`.forma`), **pure state-machine execution** (`Kernel`), **cryptographic integrity** (`Chain` / `Verify`), and **Effect runtime ports** (`Runtime`), allowing ceremony specs to ship as plain TypeScript packages and compose either **100% standalone** in any Effect v4 / `@effect/ai` application or directly underneath **Forma** and **WorldVM**:

```text
  ┌───────────────────────────────────────────────────────────────────────────┐
  │  Authoring (.forma Prelude)                                               │
  │  (attestation ca-rn-license-check ...)   <──>  :satisfied-by (attested …) │
  └─────────────────────┬─────────────────────────────────────────────────────┘
                        │ compileAttestationForma / generateEffectModule
                        ▼
  ┌───────────────────────────────────────────────────────────────────────────┐
  │  Generated Effect v4 TypeScript Module -> npm / Bundle                    │
  │  Effect.Schema structs + validated AttestationSpec (effect-attest/Ir)     │
  └─────────────────────┬─────────────────────────────────────────────────────┘
                        │
                        ▼
  ┌───────────────────────────────────────────────────────────────────────────┐
  │  Pure Decision Kernel (effect-attest/Kernel — zero I/O)                   │
  │  decide (dryRun) • evolve / foldEvents • projectForRole • 3-valued Kleene │
  └──────────┬──────────────────────────┬─────────────────────────┬───────────┘
             │                          │                         │
             ▼                          ▼                         ▼
  ┌─────────────────────┐   ┌───────────────────────┐   ┌─────────────────────┐
  │ Runtime Ports       │   │ Cryptographic Chain   │   │ Forma / WorldVM     │
  │ AttestationStore    │   │ RFC 8785 JCS + SHA256 │   │ :satisfied-by       │
  │ AgentTurnRunner     │   │ Salted Commitments    │   │   (attested ...)    │
  │ ConnectorTurnRunner │   │ WebCrypto Ed25519     │   │ Anchors sealed      │
  │ ArtifactRenderer    │   │ Offline verifyBundle  │   │ headHash & claims   │
  └─────────────────────┘   └───────────────────────┘   └─────────────────────┘
```

### Standalone Effect v4 vs. Paired with `Forma` & `WorldVM`

1. **100% standalone in any Effect v4 / `@effect/ai` app:** Wire `Attestations.layer` with an `AttestationStore` (`AttestationStore.layerMemory` or an `effect/sql` adapter), plus optional `AgentTurnRunner` (backed by `@effect/ai` or any model client), `ConnectorTurnRunner`, and `ArtifactRenderer` (`effect-pdf`) layers to run onboarding, compliance, credentialing, or approval ceremonies end to end with zero dependency on Forma or WorldVM runtimes.
2. **Direct vocabulary pairing with `Forma` & `WorldVM`:** A top-level `(attestation <id> ...)` ceremony compiled by `effect-attest` pairs directly with `:satisfied-by (attested <id> ...)` obligations in **Forma** and **WorldVM**. WorldVM governs cross-entity world state and policy invariants while delegating multi-party human/AI/connector ceremonies to `effect-attest`, anchoring the sealed `AttestationBundle` `headHash` and verified claims into the world log.

## Quickstart: `.forma` Ceremony → Rework → Redacted Offline Verification

```ts
import { Effect, Layer } from "effect";
import {
  AgentTurnRunner,
  ArtifactRenderer,
  Attestations,
  ConnectorTurnRunner,
  compileAttestationForma,
  generateEd25519KeyPair,
  redactSensitive,
  verifyBundle,
} from "effect-attest";

const RnLicenseForma = `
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
  (field review-notes :type :string :label "Compliance Notes" :show-when (!= nursys-status "ACTIVE"))
  (step submit-license :role nurse :kind :form :fields [license-number ssn license-photo] :sign "I attest this license belongs to me.")
  (step check-photo :role vision-qc :kind :ai_check :after [submit-license] :fields [ocr-legible ocr-confidence] :rework submit-license)
  (step verify-registry :role nursys :kind :connector_call :after [check-photo] :when (= ocr-legible true) :fields [nursys-status])
  (step manual-escalation :role compliance :kind :review :after [verify-registry] :when (!= nursys-status "ACTIVE") :fields [review-notes] :sign "Reviewed exception."))
`;

const runtimeLayer = Layer.mergeAll(
  Attestations.layerMemory,
  AgentTurnRunner.layer(() =>
    Effect.succeed({
      values: { "ocr-legible": true, "ocr-confidence": 0.99 },
      aiTrace: {
        model: "gemini-3-flash-vision",
        promptDigest: "sha256:ocr-v1",
        confidence: 0.99,
      },
    }),
  ),
  ConnectorTurnRunner.layer(() =>
    Effect.succeed({
      values: { "nursys-status": "ACTIVE" },
      connector: {
        provider: "nursys",
        requestId: "req_9001",
        status: "observed",
      },
    }),
  ),
  ArtifactRenderer.layer(({ attestationId }) =>
    Effect.succeed([
      {
        name: `${attestationId}.pdf`,
        mediaType: "application/pdf",
        bytes: "%PDF-1.7\n% Sealed Certificate\n%%EOF",
      },
    ]),
  ),
);

const program = Effect.gen(function* () {
  const spec = yield* compileAttestationForma(RnLicenseForma);
  const attestations = yield* Attestations;
  const nurseKeys = yield* generateEd25519KeyPair();

  yield* attestations.open({
    attestationId: "att_01",
    spec,
    actorId: "system:onboarding",
  });

  yield* attestations.submit({
    attestationId: "att_01",
    stepId: "submit-license",
    roleId: "nurse",
    actorId: "party:nurse_alice",
    values: {
      "license-number": "RN-948271",
      ssn: "123-45-6789",
      "license-photo": "blob:sha256:clear-photo",
    },
  });

  yield* attestations.sign({
    attestationId: "att_01",
    stepId: "submit-license",
    roleId: "nurse",
    actorId: "party:nurse_alice",
    keyPair: nurseKeys,
    consent: {
      accepted: true,
      disclosure: "I agree to electronic records and signatures.",
      acceptedAt: "2026-12-18T05:00:00.000Z",
    },
  });

  // Runs vision-qc (AI trace recorded) -> nursys (ACTIVE -> skips manual-escalation)
  yield* attestations.runAutoTurns({ attestationId: "att_01" });

  // Seals rendered PDF artifact SHA-256 digest into the terminal chain event
  yield* attestations.seal({ attestationId: "att_01", actorId: "system:sealer" });

  // Export & strip sensitive SSN plaintext + salt while preserving offline cryptographic verification
  const fullBundle = yield* attestations.exportBundle({ attestationId: "att_01" });
  const redacted = redactSensitive(fullBundle);

  return yield* verifyBundle(redacted, {
    requireSealed: true,
    trustedKeys: [{ keyId: nurseKeys.keyId, publicKeyHex: nurseKeys.publicKeyHex }],
  });
});

const report = await Effect.runPromise(program.pipe(Effect.provide(runtimeLayer)));
```

## Subpath Exports

| Subpath                    | Responsibility                                                                                                                                                                           |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `effect-attest`            | Top-level namespace and convenience exports                                                                                                                                              |
| `effect-attest/Diagnostic` | `Data.TaggedError` types (`FormaParseError`, `AttestationSpecError`, `AttestationDecisionRefusal`, `AttestationCryptoError`, `AttestationVerificationError`, `AttestationNotFoundError`) |
| `effect-attest/Ir`         | `Effect.Schema` IR (`AttestationSpec`, `RoleSpec`, `FieldSpec`, `StepSpec`, `RuleSpec`, `Expr`), 3-valued Kleene evaluator, `describeExpr`, and static DAG validator                     |
| `effect-attest/Forma`      | Lossless `.forma` S-expression reader, `compileAttestationForma`, `formatAttestationForma`, and `generateEffectModule` TypeScript emitter                                                |
| `effect-attest/Kernel`     | 100% pure, zero-I/O command validation (`decide` with `dryRun: true`), event reducers (`evolve`, `foldEvents`), sensitive-stripping `saveDraft`, and `projectForRole`                    |
| `effect-attest/Chain`      | RFC 8785 `canonicalJson`, WebCrypto `sha256Hex`, salted `commitValue`, WebCrypto Ed25519 keygen/sign/verify, `buildAttestationBundle`, and `redactSensitive`                             |
| `effect-attest/Verify`     | Zero-trust offline `verifyBundle` checking hash chain continuity, disclosures, blinded PII commitments, Ed25519 signatures, and sealed artifact digests                                  |
| `effect-attest/Runtime`    | Effect v4 `Context.Service` ports & `Layer`s (`Attestations`, `AttestationStore`, `AgentTurnRunner`, `ConnectorTurnRunner`, `ArtifactRenderer`)                                          |

## Core Invariants

1. **AI Nondeterminism Bound (`aiTrace`):** `AgentTurnRunner` is an optional Effect port with no default LLM. Every AI turn must record `{ model, promptDigest, confidence }` into the `TurnSubmitted` event so deterministic replay and offline verification never re-invoke a model.
2. **External `Ack != Observation`:** A `connector_call` turn with `status: "uncertain"` (e.g. HTTP `202 Accepted` or pending webhook) is logged for auditability but can **never** commit final field values, unlock downstream steps, or permit `SealAttestation`.
3. **Ephemeral Draft Hygiene:** `SaveDraft` is unchained and automatically strips `:sensitive` fields before persisting to `AttestationStore`.
4. **Computationally Hiding Redaction:** `redactSensitive(bundle)` strips both the `:sensitive` plaintext value **and** its 128-bit random salt, preventing low-entropy dictionary/brute-force attacks (such as 9-digit SSNs) while keeping event hashes and Ed25519 signatures intact. Non-sensitive fields cannot be marked redacted during `verifyBundle`.

## Naming & npm Availability Cross-Reference

`effect-attest` was selected as the canonical package name (pairing cleanly with `effect-expr` and `effect-pdf` in the standalone Effect v4 suite, and aligning `(attestation ...)` directly with `:satisfied-by (attested ...)` in Forma and WorldVM without any OS multithreading ambiguity):

| Candidate Name               | npm Status (Live Checked)         | Positioning & Rationale                                                                                                                                                |
| ---------------------------- | --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`effect-attest`** (Chosen) | Available                         | Directly captures human ESIGN attestations, Ed25519 signatures, verifiable evidence bundles, and `(attestation ...)` / `:satisfied-by (attested ...)` Forma alignment. |
| `effect-pact`                | Available                         | Short alternative emphasizing multi-party agreements, rules, and cryptographic commitments.                                                                            |
| `effect-ceremony`            | Available                         | Captures high-assurance multi-role signing/verification ceremonies without OS thread ambiguity.                                                                        |
| `effect-accord`              | Available                         | Emphasizes multi-actor consensus and compliance sign-off workflows.                                                                                                    |
| `effect-threads` (Retired)   | Available                         | Former working name; retired prior to publication due to `node:worker_threads` / OS multithreading ambiguity.                                                          |
| `effect-tasks` (Avoided)     | Available (near-neighbor warning) | Uncomfortably close to `@durable-effect/task` (durable background job queues) and undersells cryptographic multi-party attestation.                                    |

## License

MIT © Ben Jacobson
