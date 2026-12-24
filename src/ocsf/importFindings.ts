import type { OcsfClassUid, OcsfFinding } from "../types";
import inventory from "./schema-inventory.json" with { type: "json" };

export const MAX_IMPORT_BYTES = 5 * 1024 * 1024;
export const MAX_FINDINGS = 100;
type ImportedFinding = OcsfFinding & { class_uid: OcsfClassUid };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Bound nested input before render and reject prototype-sensitive property names. */
function checkTree(root: unknown): void {
  let nodes = 0;
  const stack: Array<{ value: unknown; depth: number }> = [{ value: root, depth: 0 }];
  while (stack.length) {
    const { value, depth } = stack.pop()!;
    if (++nodes > 100_000 || depth > 40) {
      throw new Error("JSON is too deeply nested or contains too many values.");
    }
    if (Array.isArray(value)) {
      for (const item of value) stack.push({ value: item, depth: depth + 1 });
    } else if (isRecord(value)) {
      for (const [key, child] of Object.entries(value)) {
        if (["__proto__", "constructor", "prototype"].includes(key)) {
          throw new Error("JSON contains an unsupported property name.");
        }
        stack.push({ value: child, depth: depth + 1 });
      }
    }
  }
}

export type FindingCompatibility =
  | { ok: true; finding: ImportedFinding; warnings: string[] }
  | { ok: false; error: string };

/** Inspect an already parsed object; preserve the original data and extensions. */
export function inspectFinding(entry: unknown): FindingCompatibility {
  try {
    checkTree(entry);
    if (!isRecord(entry)) throw new Error("Expected a JSON object.");
    if (entry.category_uid !== 2) throw new Error("Expected category_uid 2 (Findings).");
    const uid = entry.class_uid;
    if (typeof uid !== "number" || !Number.isInteger(uid) || !Object.hasOwn(inventory.classes, String(uid))) {
      throw new Error("Only active Findings classes 2002–2008 are supported.");
    }
    if (entry.activity_id !== undefined &&
        (typeof entry.activity_id !== "number" || !Number.isInteger(entry.activity_id) ||
         entry.activity_id < 0 || entry.activity_id > 99)) {
      throw new Error("activity_id must be an integer from 0 to 99.");
    }
    if (entry.type_uid !== undefined &&
        (typeof entry.type_uid !== "number" || !Number.isInteger(entry.type_uid) ||
         Math.floor(entry.type_uid / 100) !== uid ||
         (entry.activity_id !== undefined && entry.type_uid !== uid * 100 + Number(entry.activity_id)))) {
      throw new Error("type_uid does not match class_uid and activity_id.");
    }
    const warnings: string[] = [];
    const version = isRecord(entry.metadata) ? entry.metadata.version : undefined;
    if (version === undefined) {
      warnings.push("No metadata.version was supplied. Schema compatibility is unknown.");
    } else if (version !== "1.9.0" && version !== inventory.version) {
      warnings.push(`This viewer targets OCSF ${inventory.version} and retains 1.9.0 rendering. Other versions are best-effort; compare with the original JSON.`);
    }
    return { ok: true, finding: entry as ImportedFinding, warnings };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : "Invalid finding." };
  }
}

/** Basic compatibility checks, not full OCSF schema validation. No network calls. */
export function parseImportedFindings(text: string): ImportedFinding[] {
  if (new TextEncoder().encode(text).length > MAX_IMPORT_BYTES) {
    throw new Error("JSON must be 5 MiB or smaller.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw new Error("File is not valid JSON. Use a finding object or an array of findings.");
  }
  checkTree(parsed);
  const entries = Array.isArray(parsed) ? parsed : [parsed];
  if (entries.length === 0 || entries.length > MAX_FINDINGS) {
    throw new Error("Provide between 1 and 100 findings per import.");
  }
  return entries.map((entry, i) => {
    const result = inspectFinding(entry);
    if (!result.ok) throw new Error(`Finding ${i + 1}: ${result.error}`);
    return result.finding;
  });
}
