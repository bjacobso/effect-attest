import { Data } from "effect";

export interface SourceSpan {
  readonly start: number;
  readonly end: number;
  readonly line?: number | undefined;
  readonly column?: number | undefined;
}

export interface Refusal {
  readonly code: string;
  readonly message: string;
  readonly field?: string | undefined;
  readonly step?: string | undefined;
}

export class FormaParseError extends Data.TaggedError("FormaParseError")<{
  readonly message: string;
  readonly span?: SourceSpan | undefined;
  readonly source?: string | undefined;
}> {}

export class AttestationSpecError extends Data.TaggedError("AttestationSpecError")<{
  readonly message: string;
  readonly issues: ReadonlyArray<string>;
}> {}

export class AttestationDecisionRefusal extends Data.TaggedError("AttestationDecisionRefusal")<{
  readonly message: string;
  readonly refusals: ReadonlyArray<Refusal>;
}> {}

export class AttestationCryptoError extends Data.TaggedError("AttestationCryptoError")<{
  readonly message: string;
  readonly cause?: unknown;
}> {}

export class AttestationVerificationError extends Data.TaggedError("AttestationVerificationError")<{
  readonly message: string;
  readonly issues: ReadonlyArray<string>;
  readonly seq?: number | undefined;
}> {}

export class AttestationNotFoundError extends Data.TaggedError("AttestationNotFoundError")<{
  readonly message: string;
  readonly attestationId: string;
}> {}

export type AttestationError =
  | FormaParseError
  | AttestationSpecError
  | AttestationDecisionRefusal
  | AttestationCryptoError
  | AttestationVerificationError
  | AttestationNotFoundError;
