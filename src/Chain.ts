import { Effect } from "effect";
import { AttestationCryptoError } from "./Diagnostic.js";
import type { AttestationSpec, FieldValue } from "./Ir.js";
import {
  type AttestationBundle,
  type AttestationEvent,
  type AttestationEventPayload,
  type AttestationState,
  computeStepStatuses,
  type EsignConsent,
  type FieldDisclosure,
  type TrustedPublicKey,
  type TurnDisclosures,
} from "./Kernel.js";

const textEncoder = new TextEncoder();

export const bytesToHex = (bytes: Uint8Array): string => {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
};

export const hexToBytes = (hex: string): Uint8Array => {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/u.test(hex)) {
    throw new Error("Invalid hexadecimal string.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
};

const hasLoneSurrogate = (value: string): boolean => /[\uD800-\uDFFF]/u.test(value);

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 * Sorts object property names lexicographically by UTF-16 code units, omits `undefined`
 * object properties, normalizes `-0` to `0`, and rejects non-finite numbers or lone surrogates.
 */
export const canonicalJson = (value: unknown): string => {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number": {
      if (!Number.isFinite(value)) {
        throw new Error("RFC 8785 canonical JSON does not allow non-finite numbers.");
      }
      return Object.is(value, -0) ? "0" : JSON.stringify(value);
    }
    case "string": {
      if (hasLoneSurrogate(value)) {
        throw new Error("RFC 8785 canonical JSON does not allow lone UTF-16 surrogates.");
      }
      return JSON.stringify(value);
    }
    case "object": {
      if (Array.isArray(value)) {
        const items = value.map((item) => (item === undefined ? "null" : canonicalJson(item)));
        return `[${items.join(",")}]`;
      }
      const record = value as Record<string, unknown>;
      const keys = Object.keys(record)
        .filter((k) => record[k] !== undefined)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const pairs = keys.map((k) => {
        if (hasLoneSurrogate(k)) {
          throw new Error("RFC 8785 canonical JSON does not allow lone UTF-16 surrogates in keys.");
        }
        return `${JSON.stringify(k)}:${canonicalJson(record[k])}`;
      });
      return `{${pairs.join(",")}}`;
    }
    default:
      throw new Error(`Unsupported value of type '${typeof value}' for canonical JSON.`);
  }
};

const getSubtle = (): SubtleCrypto => {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new AttestationCryptoError({
      message: "WebCrypto SubtleCrypto (globalThis.crypto.subtle) is not available.",
    });
  }
  return subtle;
};

const toArrayBuffer = (bytes: Uint8Array): ArrayBuffer => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
};

/**
 * Browser-safe SHA-256 hex digest using WebCrypto (`globalThis.crypto.subtle`).
 */
export const sha256Hex = (
  input: string | Uint8Array,
): Effect.Effect<string, AttestationCryptoError> =>
  Effect.tryPromise({
    try: async () => {
      const subtle = getSubtle();
      const raw = typeof input === "string" ? textEncoder.encode(input) : input;
      const digest = await subtle.digest("SHA-256", toArrayBuffer(raw));
      return bytesToHex(new Uint8Array(digest));
    },
    catch: (cause) =>
      cause instanceof AttestationCryptoError
        ? cause
        : new AttestationCryptoError({
            message: `SHA-256 digest failed: ${cause instanceof Error ? cause.message : String(cause)}`,
            cause,
          }),
  });

/**
 * Computes the SHA-256 hex digest over the RFC 8785 canonical JSON representation of `value`.
 */
export const hashCanonicalJson = (value: unknown): Effect.Effect<string, AttestationCryptoError> =>
  Effect.gen(function* () {
    const encoded = yield* Effect.try({
      try: () => canonicalJson(value),
      catch: (cause) =>
        new AttestationCryptoError({
          message: `Canonical JSON serialization failed: ${cause instanceof Error ? cause.message : String(cause)}`,
          cause,
        }),
    });
    return yield* sha256Hex(encoded);
  });

/**
 * Generates a cryptographically random hex salt using `globalThis.crypto.getRandomValues`.
 */
export const generateSaltHex = (byteLength = 16): Effect.Effect<string, AttestationCryptoError> =>
  Effect.try({
    try: () => {
      if (!globalThis.crypto?.getRandomValues) {
        throw new Error("globalThis.crypto.getRandomValues is not available.");
      }
      const buf = new Uint8Array(byteLength);
      globalThis.crypto.getRandomValues(buf);
      return bytesToHex(buf);
    },
    catch: (cause) =>
      new AttestationCryptoError({
        message: `Random salt generation failed: ${cause instanceof Error ? cause.message : String(cause)}`,
        cause,
      }),
  });

/**
 * Per-field salted SHA-256 value commitment (`ea-value-v1`).
 * Allows sensitive plaintext values and their 128-bit salts to be stripped from redacted
 * attestation bundles while keeping the turn event hashes and Ed25519 signatures verifiable.
 */
export const commitValue = (
  fieldId: string,
  value: FieldValue,
  salt: string,
): Effect.Effect<string, AttestationCryptoError> =>
  hashCanonicalJson({
    scheme: "ea-value-v1",
    fieldId,
    value,
    salt,
  });

export const computeGenesisHash = (
  attestationId: string,
  specHash: string,
): Effect.Effect<string, AttestationCryptoError> =>
  sha256Hex(`attestation:${attestationId}:${specHash}`);

export interface EventEnvelopeInput {
  readonly attestationId: string;
  readonly seq: number;
  readonly prevHash: string;
  readonly timestamp: string;
  readonly payload: AttestationEventPayload;
}

export const computeEventHash = (
  envelope: EventEnvelopeInput,
): Effect.Effect<string, AttestationCryptoError> =>
  hashCanonicalJson({
    attestationId: envelope.attestationId,
    seq: envelope.seq,
    prevHash: envelope.prevHash,
    timestamp: envelope.timestamp,
    payload: envelope.payload,
  });

export const makeAttestationEvent = (
  envelope: EventEnvelopeInput,
): Effect.Effect<AttestationEvent, AttestationCryptoError> =>
  Effect.gen(function* () {
    const eventHash = yield* computeEventHash(envelope);
    return {
      attestationId: envelope.attestationId,
      seq: envelope.seq,
      prevHash: envelope.prevHash,
      timestamp: envelope.timestamp,
      payload: envelope.payload,
      eventHash,
    };
  });

export interface Ed25519KeyPair {
  readonly keyId: string;
  readonly publicKeyHex: string;
  readonly privateKeyPkcs8Hex: string;
}

/**
 * Generates an Ed25519 signing key pair via WebCrypto (`globalThis.crypto.subtle`),
 * returning portable hex-encoded raw public key (32 bytes) and PKCS#8 private key.
 */
export const generateEd25519KeyPair = (): Effect.Effect<Ed25519KeyPair, AttestationCryptoError> =>
  Effect.gen(function* () {
    const rawKeys = yield* Effect.tryPromise({
      try: async () => {
        const subtle = getSubtle();
        const pair = (await subtle.generateKey({ name: "Ed25519" }, true, [
          "sign",
          "verify",
        ])) as CryptoKeyPair;
        const pubBuf = await subtle.exportKey("raw", pair.publicKey);
        const privBuf = await subtle.exportKey("pkcs8", pair.privateKey);
        return {
          publicKeyHex: bytesToHex(new Uint8Array(pubBuf)),
          privateKeyPkcs8Hex: bytesToHex(new Uint8Array(privBuf)),
        };
      },
      catch: (cause) =>
        new AttestationCryptoError({
          message: `Ed25519 key generation failed: ${cause instanceof Error ? cause.message : String(cause)}`,
          cause,
        }),
    });

    const pubDigest = yield* sha256Hex(rawKeys.publicKeyHex);
    return {
      keyId: `ed25519:${pubDigest.slice(0, 32)}`,
      publicKeyHex: rawKeys.publicKeyHex,
      privateKeyPkcs8Hex: rawKeys.privateKeyPkcs8Hex,
    };
  });

export const deriveKeyId = (publicKeyHex: string): Effect.Effect<string, AttestationCryptoError> =>
  Effect.map(sha256Hex(publicKeyHex), (digest) => `ed25519:${digest.slice(0, 32)}`);

export interface TurnSigningPayload {
  readonly scheme: "ea-turn-sig-v1";
  readonly attestationId: string;
  readonly specHash: string;
  readonly stepId: string;
  readonly roleId: string;
  readonly actorId: string;
  readonly turnSeq: number;
  readonly turnEventHash: string;
  readonly commitments: Readonly<Record<string, string>>;
  readonly statement: string;
  readonly consentHash: string;
  readonly signedAt: string;
}

export const buildTurnSigningPayload = (
  input: Omit<TurnSigningPayload, "scheme">,
): TurnSigningPayload => ({
  scheme: "ea-turn-sig-v1",
  attestationId: input.attestationId,
  specHash: input.specHash,
  stepId: input.stepId,
  roleId: input.roleId,
  actorId: input.actorId,
  turnSeq: input.turnSeq,
  turnEventHash: input.turnEventHash,
  commitments: input.commitments,
  statement: input.statement,
  consentHash: input.consentHash,
  signedAt: input.signedAt,
});

export const hashConsent = (consent: EsignConsent): Effect.Effect<string, AttestationCryptoError> =>
  hashCanonicalJson({
    scheme: "ea-consent-v1",
    accepted: consent.accepted,
    disclosure: consent.disclosure,
    acceptedAt: consent.acceptedAt,
  });

/**
 * Signs the RFC 8785 canonical JSON encoding of `payload` using WebCrypto Ed25519.
 */
export const signCanonicalPayload = (
  payload: unknown,
  privateKeyPkcs8Hex: string,
): Effect.Effect<string, AttestationCryptoError> =>
  Effect.tryPromise({
    try: async () => {
      const subtle = getSubtle();
      const canonical = canonicalJson(payload);
      const privBytes = hexToBytes(privateKeyPkcs8Hex);
      const key = await subtle.importKey(
        "pkcs8",
        toArrayBuffer(privBytes),
        { name: "Ed25519" },
        false,
        ["sign"],
      );
      const sig = await subtle.sign(
        { name: "Ed25519" },
        key,
        toArrayBuffer(textEncoder.encode(canonical)),
      );
      return bytesToHex(new Uint8Array(sig));
    },
    catch: (cause) =>
      new AttestationCryptoError({
        message: `Ed25519 signing failed: ${cause instanceof Error ? cause.message : String(cause)}`,
        cause,
      }),
  });

/**
 * Verifies an Ed25519 signature over the RFC 8785 canonical JSON encoding of `payload`.
 */
export const verifyCanonicalPayload = (
  payload: unknown,
  signatureHex: string,
  publicKeyHex: string,
): Effect.Effect<boolean, AttestationCryptoError> =>
  Effect.tryPromise({
    try: async () => {
      const subtle = getSubtle();
      const canonical = canonicalJson(payload);
      const pubBytes = hexToBytes(publicKeyHex);
      const sigBytes = hexToBytes(signatureHex);
      if (pubBytes.byteLength !== 32 || sigBytes.byteLength !== 64) {
        return false;
      }
      const key = await subtle.importKey(
        "raw",
        toArrayBuffer(pubBytes),
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      return await subtle.verify(
        { name: "Ed25519" },
        key,
        toArrayBuffer(sigBytes),
        toArrayBuffer(textEncoder.encode(canonical)),
      );
    },
    catch: (cause) =>
      new AttestationCryptoError({
        message: `Ed25519 signature verification failed: ${cause instanceof Error ? cause.message : String(cause)}`,
        cause,
      }),
  });

/**
 * Exports a portable `AttestationBundle` from an `AttestationSpec` and `AttestationState`.
 */
export const buildAttestationBundle = (
  spec: AttestationSpec,
  state: AttestationState,
  exportedAt: string,
): AttestationBundle => {
  const statuses = computeStepStatuses(spec, state);
  const completedSteps = spec.steps.filter((s) => statuses[s.id] === "completed").map((s) => s.id);
  const skippedSteps = spec.steps.filter((s) => statuses[s.id] === "skipped").map((s) => s.id);

  const keyMap = new Map<string, TrustedPublicKey>();
  for (const sig of state.signatures) {
    if (!keyMap.has(sig.keyId)) {
      keyMap.set(sig.keyId, {
        keyId: sig.keyId,
        publicKeyHex: sig.publicKeyHex,
        roleId: sig.roleId,
        actorId: sig.actorId,
      });
    }
  }

  const redactedSet = new Set<string>();
  for (const field of spec.fields) {
    if (
      field.sensitive === true &&
      Object.hasOwn(state.commitments, field.id) &&
      !Object.hasOwn(state.values, field.id)
    ) {
      redactedSet.add(field.id);
    }
  }

  return {
    format: "effect-attest-bundle-v1",
    attestationId: state.attestationId,
    specHash: state.specHash,
    genesisHash: state.genesisHash,
    headHash: state.headHash,
    exportedAt,
    spec,
    events: [...state.events],
    disclosures: state.disclosures,
    publicKeys: [...keyMap.values()],
    snapshot: {
      status: state.status,
      completedSteps,
      skippedSteps,
      disclosedValues: { ...state.values },
      redactedFields: [...redactedSet].sort(),
      commitments: { ...state.commitments },
      sealedArtifacts: [...state.sealedArtifacts],
      ...(state.sealedAt !== undefined ? { sealedAt: state.sealedAt } : {}),
    },
  };
};

/**
 * Strips all `:sensitive` field plaintext values AND their random salts from an `AttestationBundle`,
 * leaving only computationally hiding salted SHA-256 commitments.
 * Every event hash (`prevHash -> eventHash`) and Ed25519 signature remains 100% verifiable offline.
 */
export const redactSensitive = (bundle: AttestationBundle): AttestationBundle => {
  const sensitiveFieldIds = new Set(
    bundle.spec.fields.filter((f) => f.sensitive === true).map((f) => f.id),
  );

  if (sensitiveFieldIds.size === 0) {
    return bundle;
  }

  const nextDisclosures: Record<string, Record<string, FieldDisclosure>> = {};
  for (const [seq, turnMap] of Object.entries(bundle.disclosures)) {
    const updatedTurn: Record<string, FieldDisclosure> = {};
    for (const [fieldId, disclosure] of Object.entries(turnMap)) {
      if (sensitiveFieldIds.has(fieldId)) {
        updatedTurn[fieldId] = {
          redacted: true,
          commitment: disclosure.commitment,
        };
      } else {
        updatedTurn[fieldId] = disclosure;
      }
    }
    nextDisclosures[seq] = updatedTurn;
  }

  const nextDisclosedValues: Record<string, FieldValue> = {};
  for (const [fieldId, val] of Object.entries(bundle.snapshot.disclosedValues)) {
    if (!sensitiveFieldIds.has(fieldId)) {
      nextDisclosedValues[fieldId] = val;
    }
  }

  const nextRedacted = new Set<string>(bundle.snapshot.redactedFields);
  for (const fieldId of sensitiveFieldIds) {
    if (Object.hasOwn(bundle.snapshot.commitments, fieldId)) {
      nextRedacted.add(fieldId);
    }
  }

  const castDisclosures: TurnDisclosures = nextDisclosures;

  return {
    ...bundle,
    disclosures: castDisclosures,
    snapshot: {
      ...bundle.snapshot,
      disclosedValues: nextDisclosedValues,
      redactedFields: [...nextRedacted].sort(),
    },
  };
};
