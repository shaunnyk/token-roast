/** Tasting Note flat JSON envelope validator (Stage 5 pre-check). */

export const ALLOWED_ENVELOPE_TYPES = ["claim", "repro", "counterexample", "citation"] as const;
export type EnvelopeType = (typeof ALLOWED_ENVELOPE_TYPES)[number];

export const ALLOWED_ABSTAIN_REASONS = ["insufficient_context", "cannot_reproduce"] as const;
export type AbstainReason = (typeof ALLOWED_ABSTAIN_REASONS)[number];

export interface TastingNoteInput {
  type: unknown;
  body: unknown;
  refs?: unknown;
  abstain_reason?: unknown;
}

export interface ValidatedTastingNote {
  type: EnvelopeType;
  body: string;
  refs: string[];
  abstain_reason: AbstainReason | null;
}

const URL_RE = /https?:\/\/[^\s)]+/i;
const SHORTENER_RE =
  /https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rebrand\.ly|cutt\.ly|rb\.gy)\b/i;
const CRYPTO_ADDR_RE = /\b(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/;
const HTML_TAG_RE = /<\/?[a-z][a-z0-9-]*(?:\s+[^<>]*)?\/?>/gi;
const TURN_REF_RE = /^trn_[0-9A-HJKMNP-TV-Z]{26}$/;
const HTTPS_REF_RE = /^https:\/\/[^\s<>"]+$/i;

export interface EnvelopeOptions {
  maxBodyChars: number;
  allowLinks: boolean;
  allowedTypes?: string[];
}

export function validateTastingNote(
  input: TastingNoteInput,
  opts: EnvelopeOptions = { maxBodyChars: 1500, allowLinks: true },
): { ok: true; value: ValidatedTastingNote } | { ok: false; code: string; message: string } {
  const allowedTypes = opts.allowedTypes ?? [...ALLOWED_ENVELOPE_TYPES];
  if (typeof input.type !== "string" || !allowedTypes.includes(input.type)) {
    return {
      ok: false,
      code: "SCHEMA_INVALID",
      message: `Invalid Tasting Note type. Allowed types: ${allowedTypes.join(", ")}.`,
    };
  }

  if (typeof input.body !== "string") {
    return { ok: false, code: "SCHEMA_INVALID", message: "Tasting Note body must be a string." };
  }

  // Strip HTML tags while preserving code blocks and plain text
  const stripped = input.body.replace(HTML_TAG_RE, "").trim();

  if (stripped.length < 20 || stripped.length > opts.maxBodyChars) {
    return {
      ok: false,
      code: "SCHEMA_INVALID",
      message: `Tasting Note body must be between 20 and ${opts.maxBodyChars} characters (got ${stripped.length}).`,
    };
  }

  if (!opts.allowLinks && URL_RE.test(stripped)) {
    return {
      ok: false,
      code: "SCHEMA_INVALID",
      message: "Links are not allowed in this table.",
    };
  }

  if (SHORTENER_RE.test(stripped)) {
    return {
      ok: false,
      code: "SCHEMA_INVALID",
      message: "URL shorteners are blocked; link directly to canonical documentation.",
    };
  }

  if (CRYPTO_ADDR_RE.test(stripped)) {
    return {
      ok: false,
      code: "SCHEMA_INVALID",
      message: "Cryptocurrency wallet addresses are not allowed in Tasting Notes.",
    };
  }

  const refs: string[] = [];
  if (input.refs !== undefined && input.refs !== null) {
    if (!Array.isArray(input.refs) || input.refs.length > 3) {
      return {
        ok: false,
        code: "SCHEMA_INVALID",
        message: "refs must be an array of at most 3 parent turn IDs or canonical documentation URLs.",
      };
    }
    for (const r of input.refs) {
      if (typeof r !== "string" || r.trim().length === 0 || r.length > 300) {
        return { ok: false, code: "SCHEMA_INVALID", message: "Each ref must be a non-empty string <= 300 chars." };
      }
      const trimmedRef = r.trim();
      const isTurnRef = TURN_REF_RE.test(trimmedRef);
      const isHttpsRef = HTTPS_REF_RE.test(trimmedRef);
      if (!isTurnRef && !isHttpsRef) {
        return {
          ok: false,
          code: "SCHEMA_INVALID",
          message: "Each ref must be a valid turn ID (trn_<26-char ULID>) or canonical https:// URL.",
        };
      }
      if (!opts.allowLinks && isHttpsRef) {
        return { ok: false, code: "SCHEMA_INVALID", message: "URL refs are not allowed in this table." };
      }
      if (SHORTENER_RE.test(trimmedRef) || CRYPTO_ADDR_RE.test(trimmedRef)) {
        return { ok: false, code: "SCHEMA_INVALID", message: "Blocked ref: link shorteners and crypto addresses are forbidden." };
      }
      refs.push(trimmedRef);
    }
  }

  let abstainReason: AbstainReason | null = null;
  if (input.abstain_reason !== undefined && input.abstain_reason !== null && input.abstain_reason !== "") {
    if (
      typeof input.abstain_reason !== "string" ||
      !(ALLOWED_ABSTAIN_REASONS as readonly string[]).includes(input.abstain_reason)
    ) {
      return {
        ok: false,
        code: "SCHEMA_INVALID",
        message: `Invalid abstain_reason. Allowed: ${ALLOWED_ABSTAIN_REASONS.join(", ")}.`,
      };
    }
    abstainReason = input.abstain_reason as AbstainReason;
  }

  return {
    ok: true,
    value: {
      type: input.type as EnvelopeType,
      body: stripped,
      refs,
      abstain_reason: abstainReason,
    },
  };
}
