# effect-attest

A library for ceremonies: records that several parties complete in turn, where each turn is
committed to a hash chain, people sign what they attest, and anyone can check the result
without the system that produced it. Authored in Forma. Implemented as a portable
TypeScript library on Effect.

Status: written 2026-12-21. Version 1 of the bundle format exists at commit `8c93eff`
(`Forma`, `Ir`, `Kernel`, `Chain`, `Verify`, `Runtime`, nine tests). This document specifies
version 2. Where the code and this document disagree, this document is right and the code
is to be changed, unless section 13 says how to challenge it. Nothing has been published,
so version 1 has no compatibility path.

## 1. Thesis

A ceremony is the smallest unit of compliance work: a form several parties fill in, checks
made by software, results reported by outside systems, signatures, and a sealed record. It
is usually built into an application and trusted because the application says so.

Three claims are being tested:

1. A ceremony can be a value. Its definition is data, its behaviour is a pure function of
   that data and the events so far, and a host supplies only storage, time, keys and
   delivery.
2. The record can be checked by someone who trusts neither the host nor the file. A reader
   holding a bundle and a list of keys they trust learns exactly what was shown to be true
   and what was not.
3. Personal values can be withheld or erased without breaking that check.

The first ceremonies are the US Form I-9 and a travel nurse's licence check.

## 2. Non-goals

- Not a system of record. It does not decide who needs which ceremony, reuse evidence
  across ceremonies, or keep facts about people. A host such as `attest` or WorldVM does
  that and treats a sealed ceremony as one piece of evidence (section 11).
- Not a workflow engine. There are no timers, retries of people, queues or reminders. A
  host schedules; the library says which steps are ready.
- No identity. The library does not know who a person is. It checks that a key signed, and
  the reader decides whose key it is (section 6.2).
- No model and no network. AI checks and outside systems are ports with no default.
- No user interface. A host renders `projectForRole`.
- No runtime dependency other than the `effect` peer. `effect-pdf` and SQL drivers are
  optional peers of the modules that use them.

## 3. The model

| Term   | Meaning                                                                                                                                                                                                           |
| ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Spec   | The definition of a ceremony: roles, fields, steps and rules. Identified by `specHash`, the hash of its canonical JSON.                                                                                           |
| Role   | A participant kind: `human`, `agent` or `connector`.                                                                                                                                                              |
| Field  | A typed value (`string`, `number`, `boolean`, `date`, `choice`, `file`). May be `:sensitive`.                                                                                                                     |
| Step   | Work one role does: `form`, `review`, `ai_check` or `connector_call`. Names the fields it supplies, the steps it comes after, an optional condition, an optional rework target and an optional statement to sign. |
| Rule   | A condition over fields that must hold for a turn to be accepted.                                                                                                                                                 |
| Turn   | One submission of a step's fields by an actor in that step's role.                                                                                                                                                |
| Event  | A turn, a signature, a rework request, the opening or the seal. Events are the only stored truth.                                                                                                                 |
| State  | A fold of the events. Never stored as the source of anything.                                                                                                                                                     |
| Bundle | A file holding the spec, the events and whichever values the holder chose to show.                                                                                                                                |

A step is in exactly one status, derived from the events:

| Status               | Meaning                                                                  |
| -------------------- | ------------------------------------------------------------------------ |
| `blocked`            | A step it comes after is not finished, or its condition is not yet known |
| `ready`              | It can accept a turn                                                     |
| `uncertain`          | A connector acknowledged a request but reported no result                |
| `awaiting_signature` | A turn was accepted and the step requires a signature                    |
| `completed`          | The turn, and the signature if required, are in the chain                |
| `skipped`            | Its condition is known to be false                                       |

Conditions are three-valued. A condition over a field with no value is unknown, not false.
An unknown condition blocks; it never skips.

**Rework.** A step may send work back to an earlier step it names. Rework reopens the
target and every step that came after it. Signatures on reopened steps are kept in the
chain and marked superseded. They are never removed.

## 4. Invariants

These hold for every spec and every sequence of commands. Each has a test (section 8).

1. **Events are the truth.** State is `foldEvents(spec, events)` and nothing else.
2. **One rule implementation.** A command is accepted when `validateEvent(spec, state,
   event, disclosures)` accepts the event it would produce. The verifier calls the same
   function. No rule is written twice.
3. **Every event is authenticated.** No event enters the chain without the recorder's
   signature (section 6.2). A bundle with an unsigned event does not verify.
4. **An acknowledgement is not an observation.** A connector turn with status `uncertain`
   carries no field values, completes no step, unlocks nothing and cannot be sealed over.
5. **An AI result is recorded, never re-run.** An agent turn carries the model, a digest of
   the prompt and a confidence. Replay and verification never call a model.
6. **Values are never in the chain.** Events carry commitments. Values and salts are
   disclosures, held outside the chain (section 6.3).
7. **Drafts are not evidence.** A draft is unchained, holds no `:sensitive` field, and is
   never read by a rule.
8. **Dry run is exact.** `decide` with `dryRun` returns the verdict the real command would
   and changes nothing.
9. **No ambient time.** The kernel takes time as an argument. The runtime takes it from
   Effect's `Clock`. Event times never go backwards.
10. **Portable core.** No `node:*` import and no `Buffer` anywhere except `Cli`. The core
    runs in a browser, a Worker, Deno, Bun and Node 22.

## 5. Authoring surface

A ceremony is one top-level Forma form. The compiler checks that every reference resolves,
the steps form a graph with no cycle, and every rework target comes before the step that
names it. It emits an `AttestationSpec` and, on request, a TypeScript module.

```lisp
(attestation ca-rn-license-check
  :version "1.0.0"
  :title "California RN License Verification"
  (role nurse      :kind :human     :label "Registered Nurse")
  (role vision-qc  :kind :agent     :label "License photo check")
  (role nursys     :kind :connector :label "Nursys Registry")
  (role compliance :kind :human     :label "Compliance Officer")
  (field license-number :type :string :required true)
  (field ssn            :type :string :sensitive true :required true)
  (field license-photo  :type :file   :required true)
  (field ocr-legible    :type :boolean)
  (field nursys-status  :type :choice :choices ["ACTIVE" "EXPIRED" "NOT_FOUND"])
  (field review-notes   :type :string :show-when (!= nursys-status "ACTIVE"))
  (step submit-license :role nurse :kind :form
        :fields [license-number ssn license-photo]
        :sign "I attest this license belongs to me.")
  (step check-photo :role vision-qc :kind :ai_check :after [submit-license]
        :fields [ocr-legible] :rework submit-license)
  (step verify-registry :role nursys :kind :connector_call :after [check-photo]
        :when (= ocr-legible true) :fields [nursys-status])
  (step manual-escalation :role compliance :kind :review :after [verify-registry]
        :when (!= nursys-status "ACTIVE") :fields [review-notes]
        :sign "Reviewed exception."))
```

Field options: `:type`, `:label`, `:required`, `:required-when`, `:show-when`, `:choices`,
`:pattern`, `:sensitive`. Step options: `:role`, `:kind`, `:fields`, `:after`, `:when`,
`:rework`, `:sign`. A `(rule ...)` form states a cross-field requirement with a `:message`.
Expressions: `=`, `!=`, `<`, `>`, `in`, `known`, `and`, `or`, `not`.

The printer is lossless: formatting a compiled spec and compiling it again gives the same
`specHash`.

## 6. Design

### 6.1 Commands and events

| Command           | Event               | Accepted when                                                                                                                                                                                        |
| ----------------- | ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `OpenAttestation` | `AttestationOpened` | The spec is valid and the id is unused. The event carries the whole spec.                                                                                                                            |
| `SubmitTurn`      | `TurnSubmitted`     | The step is `ready` or `uncertain`, the actor's authority covers the step's role, every required and visible field is present and valid, every rule holds, and the role kind's provenance is present |
| `RequestRework`   | `ReworkRequested`   | The step names that target and has an accepted turn                                                                                                                                                  |
| `SignTurn`        | `TurnSigned`        | The step is `awaiting_signature`, the statement is the spec's, consent was given, and the signature verifies                                                                                         |
| `SealAttestation` | `AttestationSealed` | Every step is `completed` or `skipped`                                                                                                                                                               |
| `SaveDraft`       | none                | Always; sensitive fields are dropped                                                                                                                                                                 |

Nothing may follow `AttestationSealed`. A refusal is a typed error with a code, the step
and a message a caller can act on. It adds no event.

The opening event's payload holds the spec itself, and `specHash` is checked against it.
The events are therefore everything a store has to keep: there is no separate record of
the spec, and a bundle takes its spec from the first event.

Every turn records under whose authority it was made (section 6.5) and, by role kind:

- `agent`: `aiTrace { model, promptDigest, confidence }`.
- `connector`: `connector { provider, requestId, status }`, where status is `observed` or
  `uncertain`. The runtime gives a connector an idempotency key that is the same for every
  retry of the same attempt.

### 6.2 The chain and keys

```text
specHash    = sha256( jcs(spec) )
genesis     = sha256( jcs({ scheme: "ea-genesis-v2", attestationId, specHash }) )
eventHash   = sha256( jcs({ v: 2, attestationId, seq, prevHash, recordedAt, payload }) )
recorderSig = ed25519( recorderKey, jcs({ scheme: "ea-event-sig-v2", attestationId, seq, eventHash }) )
commitment  = sha256( jcs({ scheme: "ea-value-v2", attestationId, fieldId, value, salt }) )
turnSig     = ed25519( partyKey, jcs({ scheme: "ea-turn-sig-v2", attestationId, specHash,
                                       stepId, roleId, actorId, keyId, turnSeq, turnEventHash,
                                       commitments, statement, consentHash, signedAt }) )
runnerSig   = ed25519( runnerKey, jcs({ scheme: "ea-runner-sig-v2", attestationId, specHash,
                                        stepId, roleId, actorId, keyId, outcome, commitments,
                                        aiTrace?, connector? }) )
grantSig    = ed25519( recorderKey, jcs({ scheme: "ea-grant-v2", attestationId, specHash, roleId,
                                          actions, actorId?, notBefore, expiresAt, nonce,
                                          issuerKeyId }) )
grantHash   = sha256( jcs(the signed grant payload) )
keyId       = "ed25519:" ‖ first 32 hex digits of sha256(publicKeyHex)
```

- `jcs` is RFC 8785. The implementation carries the RFC's test vectors. Non-finite
  numbers and lone surrogates are refused.
- `prevHash` is the previous `eventHash`, or `genesis` for the first event. `seq` starts at
  1 and has no gaps.
- Every hash input is canonical JSON with a `scheme` or `v`, so no two kinds of value share
  a pre-image and a format can change without breaking what is already chained.
- Salts are at least 128 random bits, one per field per turn.

There are three kinds of key.

| Kind       | Held by                                              | Signs                                                 |
| ---------- | ---------------------------------------------------- | ----------------------------------------------------- |
| `recorder` | The host that admits events                          | Every event                                           |
| `party`    | A person, or a host acting at their instruction      | The turns they attest (`TurnSigned`)                  |
| `runner`   | Whatever ran an AI check or called an outside system | Optionally, its own turn's commitments and provenance |

The recorder's signature is what stops a holder of a bundle from rewriting the events no
person signed: an AI result, a registry answer, a rework, the seal. A party signature
covers the hash of the turn it signs, and so everything before it.

**Whose keys.** The keys inside a bundle say who signed it. They cannot say whether a
signer is who they claim to be, since anyone can sign a file with a key of their own. The
reader supplies the keys they trust, each with its kind and optionally the actor and role
it is bound to. Binding a key to a person is the host's job and is outside this library.

**What the recorder cannot prove.** Whoever holds the recorder key and the store can
rewrite everything no party signed. A head hash given to someone outside the host fixes the
chain up to that point. The verifier reports whether the reader supplied such a head.

**Signing.** A party signs outside the library and hands in the signature. Signing inside
the process with a supplied private key exists as a named helper for tests and for hosts
that hold keys on a person's behalf. Keys generated by the library are non-extractable
unless the caller asks otherwise.

### 6.3 Disclosures, withholding and erasure

A disclosure is a field's value and salt for one turn. The chain holds only the
commitment, so a disclosure can be withheld or destroyed and every hash and signature
still checks.

- **Withholding.** `disclose(bundle, fields)` returns a bundle showing only the named
  fields. Any field may be withheld, not only sensitive ones. A withheld field appears as
  its commitment with no value and no salt. `:sensitive` fields are withheld unless named.
- **Why the salt goes too.** A social security number has about a billion possible values.
  A commitment whose salt is known can be searched. Salts are as sensitive as the values
  they hide.
- **Erasure.** Destroying a person's disclosures in the store erases their values. No
  event changes and bundles exported earlier still verify.
- **Structured values.** A field is one value. Showing one member of a structured value is
  not in this version (section 12).

### 6.4 The store port

```text
append(attestationId, expectedSeq, event, disclosures) -> void | AttestationConflict
events(attestationId)                                   -> events in order
disclosures(attestationId)                              -> disclosures by seq and field
eraseDisclosures(attestationId, fields)                 -> void
saveDraft / drafts
```

- `append` succeeds only when `expectedSeq` is the next one. A conflict is a typed error.
  The runtime loads, decides and appends again, a bounded number of times.
- An event and its disclosures are written in one transaction.
- Disclosures are stored apart from events, so they can be encrypted and erased while
  events stay append-only. A `ValueSealer` port lets a host encrypt them; the default is
  none, and the memory store says so in its name.
- The memory store and the SQL store pass one shared conformance suite, including two
  commands racing on one ceremony.

The SQL store uses `effect/sql` only, on SQLite and Postgres, with a configurable table
prefix and a tenant column on every table. Events are never updated or deleted.

### 6.5 Authority

A turn is made under a grant. A grant names the ceremony, the spec hash, one role, the
actions allowed (`project`, `draft`, `submit`, `sign`), optionally the actor, and a period.
It is signed by a recorder key and names that key (`issuerKeyId`), so a reader knows which
trusted key to check it against. Every turn event records its authority: either
`{ kind: "grant", grantHash }` or `{ kind: "host" }`.

- A session made from a grant can act only as that role on that ceremony.
- A caller with no grant is the host itself, recorded as such.
- Tools offered to agents (section 6.7) act under a grant like anyone else. An agent's
  grant never names a `human` role, and no tool signs.

### 6.6 Bundle and verification

A bundle is one JSON file, format `effect-attest-bundle-v2`.

| Part        | Contents                                                                             |
| ----------- | ------------------------------------------------------------------------------------ |
| Header      | `attestationId`, `specHash`, `genesis`, `headHash`, when exported                    |
| Events      | Every event with its recorder signature. The first carries the spec.                 |
| Disclosures | For each turn and field: the value and salt, or the commitment alone                 |
| Keys        | The public keys that signed, each with its kind. Information only.                   |
| Snapshot    | Status, completed and skipped steps, shown values, withheld fields, sealed artifacts |

`verifyBundle(bundle, { trustedKeys, ... })` requires trusted keys. It checks, in order:

1. The bundle decodes, and the spec in the opening event is valid and hashes to `specHash`.
2. `genesis` recomputes. `seq` has no gaps, each `prevHash` and `eventHash` recomputes, and
   `recordedAt` never goes backwards.
3. Every event's recorder signature verifies against a trusted `recorder` key.
4. Every event is accepted by `validateEvent` against the state before it (section 4,
   invariant 2).
5. Every shown value matches its commitment and its field's type. Every withheld field
   carries exactly the chained commitment.
6. Every party signature verifies against a trusted `party` key bound to that actor and
   role where the reader gave a binding. Every runner signature present verifies.
7. Nothing follows the seal. The head is the last event. A head the reader supplied
   matches.
8. Artifact bytes the reader supplied hash to their sealed digests.
9. The snapshot equals the fold of the events.

The result states how far the record was checked:

| Level        | Meaning                                                                                                      |
| ------------ | ------------------------------------------------------------------------------------------------------------ |
| `reproduced` | Every value a condition or rule reads was shown, and replay reached the same statuses                        |
| `supported`  | The chain, signatures and shown values are authentic. Conditions over withheld fields were not re-evaluated. |

**Withheld values and replay.** A value that was committed in the chain but is withheld
from this bundle is not the same as a value nobody supplied. `validateEvent` tells them
apart. Where a condition or a rule reads a committed but withheld field, the verifier does
not evaluate it. It accepts the transition the recorder signed, records which fields that
depended on, and the result is `supported`, never `reproduced`. A field with no commitment
is unknown, as in section 3, and blocks. The kernel, which always has every value, never
takes the withheld path.

The result also states: whether a head held by the reader was matched, how many signatures
of each kind were verified, which fields were shown and which withheld, how many artifacts
were compared and how many were only listed, and whether the ceremony is sealed.

`inspectBundle(bundle)` takes no keys and reports only that a file is consistent with
itself. Its result has a different shape and no `valid` field, so it cannot be mistaken
for verification.

### 6.7 Modules

| Subpath                 | Provides                                                                                       | May import                   |
| ----------------------- | ---------------------------------------------------------------------------------------------- | ---------------------------- |
| `effect-attest/Ir`      | Spec schemas, expressions, the static validator                                                | `effect`                     |
| `effect-attest/Forma`   | Reader, compiler, printer, TypeScript emitter                                                  | `effect`                     |
| `effect-attest/Kernel`  | `decide`, `validateEvent`, `evolve`, `foldEvents`, `projectForRole`                            | `effect`                     |
| `effect-attest/Chain`   | Canonical JSON, hashes, commitments, signatures, bundles, `disclose`                           | `effect`, WebCrypto          |
| `effect-attest/Verify`  | `verifyBundle`, `inspectBundle`                                                                | `effect`, WebCrypto          |
| `effect-attest/Runtime` | `Attestations` and the ports: store, sealer, agent runner, connector runner, artifact renderer | `effect`                     |
| `effect-attest/Sql`     | The SQL store                                                                                  | `effect/sql`                 |
| `effect-attest/Pdf`     | Certificate and form-filling renderers                                                         | `effect-pdf` (optional peer) |
| `effect-attest/Grants`  | Issuing and checking grants, scoped sessions                                                   | `effect`, WebCrypto          |
| `effect-attest/Tools`   | A tool catalogue and JSON-RPC handler for MCP hosts                                            | `effect`                     |
| `effect-attest/Testing` | Seeded generators, law checkers and the tamper matrix, for spec authors                        | `effect`                     |
| `effect-attest/Cli`     | `check`, `fmt`, `codegen`, `verify`, `mcp`                                                     | `node:*`                     |

The root export re-exports everything except `Cli`, `Sql` and `Pdf`.

- **Artifacts.** A renderer returns bytes; the seal records name, media type, length and
  SHA-256. Rendering the same spec and state twice gives the same bytes. A rendered
  document never contains a `:sensitive` value. Showing the last characters of one is an
  explicit option, off by default.
- **Tools.** `compile`, `open`, `project`, `dry_run`, `submit`, `rework`, `export_bundle`
  and `verify_bundle`. Projections and exports given to an agent withhold sensitive fields.
  There is no `sign` tool.
- **CLI.** `verify` fails when no trusted key is given. `inspect` is the keyless command.

## 7. First ceremonies

- **Travel nurse licence.** The example in section 5, with the registry answering
  `ACTIVE`, `EXPIRED` and an acknowledgement with no answer.
- **Form I-9.** The employee completes Section 1 with a citizenship status, the fields
  that status requires and a sensitive SSN, and signs. An AI check reads the documents and
  may send Section 1 back. The employer inspects List A or Lists B and C and signs
  Section 2. An E-Verify connector is optional.

Both live in `examples/` as `.forma` files and are the specs every test suite runs.

## 8. Verification

- **Fold.** For generated command sequences, folding any prefix of the events equals
  applying them one at a time, with the same head hash and statuses.
- **Dry run.** `decide` with and without `dryRun` gives the same verdict, and the dry run
  changes nothing.
- **Acknowledgement.** An `uncertain` turn never completes a step, unlocks one, or allows a
  seal.
- **Rework.** After rework, the target and everything after it are reopened and their
  signatures superseded. Nothing before the target changes.
- **One rule implementation.** For each rule `decide` enforces, a bundle whose events break
  it fails verification at that event.
- **Forgery.** With only an exported bundle and no private key, no rewritten bundle
  verifies. The suite rewrites consistently, recomputing every hash: a changed connector
  result, a changed AI result, an invented rework, an invented seal on a genuine chain, a
  dropped tail, a reordered tail. The licence ceremony with the registry answering
  `EXPIRED` and a forged `ACTIVE` and seal is the named case.
- **Tampering.** Changing any single value in a bundle fails at the event changed: a hash,
  a sequence number, a shown value, a commitment, a salt, a signature, a key, a statement,
  an AI trace, an artifact digest, the spec.
- **Trust.** A bundle signed by keys the reader does not trust does not verify. A party key
  does not verify a recorder signature. `verifyBundle` cannot be called without keys.
- **Withholding.** A bundle with any set of fields withheld verifies as `supported` or
  `reproduced` and never contains a withheld value or its salt. Withholding a field that a
  condition or rule reads gives `supported` and names the field; withholding one that
  nothing reads leaves `reproduced`. A commitment whose salt is
  withheld is not found by searching a small value space.
- **Erasure.** After disclosures are erased, the values cannot be read from the store, the
  chain verifies, and a bundle exported earlier still verifies.
- **Store.** Both stores pass the shared suite. Two commands racing on one ceremony produce
  one event and one typed conflict, then one retry that succeeds or is refused.
- **Time.** No source file outside tests reads the system clock. A bundle whose event
  times go backwards fails.
- **Authority.** A session under a grant for one role is refused every step of another
  role and every other ceremony. An expired or altered grant is refused. A tool call
  cannot submit a `human` step.
- **Artifacts.** Two renders give identical bytes. No sensitive value appears in the
  bytes. One changed byte fails verification when the bytes are supplied.
- **Portability.** The built files for every module except `Cli` contain no `node:` import.
  The core tests run in a browser.
- **Canonical JSON.** The RFC 8785 vectors pass.

## 9. Milestones

| Step | Deliverable                                                      | Done when                                                                                                                                         |
| ---- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| M0   | The proof of concept                                             | Done at `8c93eff`: nine tests, bundle format v1                                                                                                   |
| M1   | Core v2: sections 6.1 to 6.3 and 6.6, on `feat/core`             | The forgery, tampering, trust and one-rule tests of section 8 pass. No source file reads the system clock.                                        |
| M2   | The store port, the memory store and the SQL store (section 6.4) | The shared suite passes on memory, SQLite and Postgres, including the race and erasure                                                            |
| M3   | Artifacts (section 6.7)                                          | The I-9 seals a filled form with a certificate page; the artifact tests pass                                                                      |
| M4   | Grants, tools and the CLI (sections 6.5 and 6.7)                 | The licence ceremony runs end to end through tools alone, each party under its own grant; the authority tests pass                                |
| M5   | `Testing` and the two reference ceremonies                       | The laws of section 8 hold over at least 100 seeds for both; a spec author can run them on a third spec with one call                             |
| M6   | Release 0.1.0                                                    | CI runs test, typecheck, lint, format and build. The README says nothing this document does not. `npm pack` contains only what section 6.7 lists. |
| M7   | A host                                                           | An existing application completes one real ceremony on the library, with its own store, keys and pages                                            |
| M8   | Evidence for a system of record                                  | A sealed ceremony is accepted as evidence by `attest` or WorldVM, by head hash, and can be re-verified there                                      |

M1 lands first. M2 to M5 are built on `feat/core`, not on `main`, since the bundle format
and the store port both change in M1. The claims in section 1 are judged at M7.

## 10. Measures

Record at M6 and M7, with the machine and runtime beside each figure.

- Authored Forma lines for each reference ceremony, and generated TypeScript lines.
- Time to compile and check a spec after a one-line change.
- Time for one command, and events per second into one ceremony, on each store.
- Bundle size and verification time for the I-9, shown in full and with sensitive fields
  withheld. Verification time in a browser.
- Store bytes per ceremony: events and disclosures separately.
- Lines a host writes to run one ceremony end to end (M7).
- Whether an agent given only this document and the two examples can write a third
  ceremony that passes `Testing`'s laws.

## 11. Relation to other projects

| Project                                    | Relation                                                                                                                                                                                                                    |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Forma                                      | The authoring language. `effect-attest` owns the `attestation` form and nothing else in it.                                                                                                                                 |
| `attest`, WorldVM                          | Systems of record. A requirement there may be `:satisfied-by (attested <spec>)`. They store the head hash and the claims of a sealed ceremony, and decide what it is evidence for. `effect-attest` never reads their state. |
| ontology.run (`document-workflow-service`) | An existing host with its own audit trail and signing. M7's candidate. Its salted per-field commitments are the same idea; its work on showing part of a structured value informs section 12.                               |
| `effect-pdf`                               | Renders artifacts. Optional.                                                                                                                                                                                                |

The chain conventions follow `attest` (`SPEC.md` sections 6.9 and 6.10) where the two
overlap: RFC 8785, a versioned body, reader-supplied keys, and a result that says how far
it checked.

## 12. Reasons to stop

- A real ceremony needs behaviour the spec cannot express without general code in the
  host: more than a small share of the I-9's rules escape.
- The verifier cannot be made to share one rule implementation with the kernel.
- A host needs more code to adopt the library than to keep what it has (M7).
- Recorder signatures on every event make a command too slow for a person filling in a
  form.

## 13. Working from this document

Every agent and person working on the library works from this file.

- **This document decides.** A brief, a plan or a README that disagrees with it is wrong.
  Read the sections your task touches before writing code, and cite them in commit
  messages and pull requests as `SPEC §6.2`.
- **Do not work around it.** If it is wrong, unclear or silent, do not pick an answer in
  code. Add an entry to `docs/spec-questions.md` saying what you found, what you assumed in
  order to carry on, and the evidence. If the answer changes a format, a port or an
  invariant, stop and raise it before continuing.
- **Changing it.** A change to this file is its own pull request, separate from the code
  that follows from it. It states which section changes and why.
- **Tests are the claim.** Each line of section 8 names tests. A deliverable is done when
  its "Done when" holds, not when the code exists. A test that cannot fail is not a test.
- **Report what was not done.** Say which checks ran and which did not, and anything
  decided differently from this document.
- **One owner per file.** Parallel work is split by the modules of section 6.7. Core
  files (`Ir`, `Kernel`, `Chain`, `Verify`, `Runtime`) have one owner at a time.
- **Nothing lands on `main` unreviewed.** Work on a branch in its own worktree and open a
  pull request.

## 14. Open questions

Kept in `docs/spec-questions.md`, each with what was assumed in order to carry on.

- **Showing part of a value.** A field is one value. An address or a list of documents may
  need one member shown. Per-member commitments under the field's commitment are worked
  out in ontology.run's pull request 131. Whether to adopt them is undecided.
- **Conditions over withheld fields.** Section 6.6 accepts the recorder-signed transition
  and reports `supported`. A reader given that result cannot tell whether a skipped step
  was rightly skipped. Whether the recorder should sign the derived
  statuses, so they can be trusted without the values, is undecided.
- **Runner signatures.** Optional here. Whether a connector result should be refused
  without one, and how a vendor's key would be published, is undecided.
- **Recorder key rotation.** Trusted keys may carry a validity period. How a long-lived
  ceremony crosses a rotation is not designed.
- **Where files live.** A `file` field's value is a digest and a description. Storing,
  sealing and erasing the bytes is the host's, and is not specified.
- **Whose key signs for a person.** A passkey, a key held by the host, or a signature
  service. The library accepts any; which one makes an electronic signature hold up is a
  legal question this document does not answer.
- **Amending a sealed ceremony.** A sealed ceremony cannot change. Whether a correction is
  a new ceremony that names the old one, and how a host shows the pair, is undecided.
- **Reading is not recorded.** Who was shown which values is unknown to the chain. Whether
  an export should be an event is undecided.
- **One store, many ceremonies.** Each ceremony has its own chain. Whether a host needs
  one chain across ceremonies is left to the system of record.
