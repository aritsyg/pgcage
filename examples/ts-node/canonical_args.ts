import { createHash } from "node:crypto";

type Scalar = string | number | boolean;
type ArgSpec =
  | { type: "int"; min: number; max: number; default?: number }
  | { type: "bool"; default?: boolean }
  | { type: "text"; max_len: number; default?: string }
  | { type: "enum"; values: readonly string[]; default?: string }
  | { type: "uuid"; default?: never }
  | { type: "format"; format: "slug" | "e164" | "ascii_token"; max_len: number; default?: string };

/** Argument definitions from a validated pgcage spec. */
export interface CageSpec {
  verbs: Readonly<Record<string, { args?: Readonly<Record<string, ArgSpec>> }>>;
}

const formatPatterns = {
  slug: /^[a-z0-9][a-z0-9_-]{0,63}$/,
  e164: /^\+[1-9][0-9]{6,14}$/,
  ascii_token: /^[A-Za-z0-9._-]{1,128}$/,
};
// Exactly PostgreSQL's `pgcage._arg_text`: C0 and C1 controls but tab / LF / CR, the Arabic letter mark,
// zero-width and bidi controls, the word joiner, the BOM and the Unicode tag block.
const forbiddenText = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function pgString(value: string): string {
  if (/[\u0000\ud800-\udfff]/u.test(value)) throw new Error("invalid JSONB string");
  return JSON.stringify(value);
}

function pgNumber(value: number): string {
  if (!Number.isFinite(value)) throw new Error("non-finite JSON number");
  const text = String(value);
  const [coefficient, exponent] = text.replace(/^-/, "").split("e");
  if (coefficient === undefined || exponent === undefined) return text;
  const digits = coefficient.replace(".", "");
  const point = (coefficient.includes(".") ? coefficient.indexOf(".") : coefficient.length) + Number(exponent);
  const sign = value < 0 ? "-" : "";
  if (point <= 0) return sign + "0." + "0".repeat(-point) + digits;
  if (point >= digits.length) return sign + digits + "0".repeat(point - digits.length);
  return sign + digits.slice(0, point) + "." + digits.slice(point);
}

export function renderPgJson(value: unknown, depth = 0): string {
  if (depth > 512) throw new Error("JSON nesting too deep");
  if (value === null) return "null";
  if (typeof value === "string") return pgString(value);
  if (typeof value === "number") return pgNumber(value);
  if (typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    return "[" + Array.from(value, (item: unknown) => renderPgJson(item, depth + 1)).join(", ") + "]";
  }
  if (!isPlainObject(value)) throw new Error("invalid JSON value");
  const keys = Object.keys(value).map((name) => ({ name, bytes: Buffer.from(name, "utf8") }));
  keys.sort((a, b) => a.bytes.length - b.bytes.length || Buffer.compare(a.bytes, b.bytes));
  return "{" + keys.map(({ name }) => pgString(name) + ": " + renderPgJson(value[name], depth + 1)).join(", ") + "}";
}

function canonicalUuid(value: string): string | undefined {
  const bare = value.startsWith("{") && value.endsWith("}") ? value.slice(1, -1) : value;
  if (!/^[0-9a-f]{4}(?:-?[0-9a-f]{4}){7}$/i.test(bare)) return undefined;
  const s = bare.replaceAll("-", "").toLowerCase();
  return [s.slice(0, 8), s.slice(8, 12), s.slice(12, 16), s.slice(16, 20), s.slice(20)].join("-");
}

function decodeArg(def: ArgSpec, value: unknown): Scalar | undefined {
  switch (def.type) {
    case "int":
      return typeof value === "number" && Number.isSafeInteger(value) && value >= def.min && value <= def.max
        ? value : undefined;
    case "bool":
      return typeof value === "boolean" ? value : undefined;
    case "text":
      return typeof value === "string" && [...value].length <= def.max_len && !forbiddenText.test(value)
        ? value : undefined;
    case "enum":
      return typeof value === "string" && def.values.includes(value) ? value : undefined;
    case "uuid":
      return typeof value === "string" ? canonicalUuid(value) : undefined;
    case "format":
      return typeof value === "string" && value.length <= def.max_len && formatPatterns[def.format].test(value)
        ? value : undefined;
  }
}

/** Pass {} for omitted request args. Typed numbers have no raw JSON scale or exponent spelling. */
export function canonicalArgsJson(spec: CageSpec, verb: string, args: unknown): string {
  if (!Object.hasOwn(spec.verbs, verb)) throw new Error(`unknown verb ${verb}`);
  const definitions = spec.verbs[verb]?.args ?? {};
  if (!isPlainObject(args)) throw new Error("BAD_ARGS:shape");
  try {
    if (Buffer.byteLength(renderPgJson(args)) > 8192) throw new Error("args too large");
  } catch {
    throw new Error("BAD_ARGS:shape");
  }
  if (Object.keys(args).some((name) => !Object.hasOwn(definitions, name))) throw new Error("BAD_ARGS:unknown_key");
  const names = Object.keys(definitions).sort();
  for (const name of names) {
    if (definitions[name]?.default === undefined && (!Object.hasOwn(args, name) || args[name] === null)) {
      throw new Error("BAD_ARGS:missing_required");
    }
  }
  const fields: Record<string, Scalar> = Object.create(null) as Record<string, Scalar>;
  for (const name of names) {
    const def = definitions[name]!;
    const decoded = Object.hasOwn(args, name) ? decodeArg(def, args[name]) : def.default;
    if (decoded === undefined) throw new Error(`BAD_ARGS:${name}`);
    fields[name] = decoded;
  }
  return renderPgJson(fields);
}

export function argsSha256Hex(spec: CageSpec, verb: string, args: unknown): string {
  return createHash("sha256").update(canonicalArgsJson(spec, verb, args), "utf8").digest("hex");
}
