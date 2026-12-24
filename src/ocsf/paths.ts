// ---------------------------------------------------------------------------
// The JSON-path engine.
//
// Annotating every rendered value with the JSON path it came from is the single
// most important feature of this tool, so this module is PURE and TOTAL: no
// function here ever throws, whatever it is handed. A missing path yields
// undefined and renders as "-"; it must never blank the whole panel.
//
// A WRONG JSON path is the worst possible defect in this project. The intended
// discipline is that a panel declares the path ONCE (as a KvItem `path`) and the
// value is read through it, so the label and the data cannot desync.
// ---------------------------------------------------------------------------

/**
 * Split a JSON path into its segments, accepting dot AND bracket notation.
 *
 *   "finding_info.title"                        -> ["finding_info", "title"]
 *   "resources[1].uid"                          -> ["resources", "1", "uid"]
 *   "vulnerabilities[0].cve.cvss[0].base_score" -> ["vulnerabilities","0","cve","cvss","0","base_score"]
 *   'unmapped["Compliance.Status"]'             -> ["unmapped", "Compliance.Status"]
 *
 * Quoted bracket keys are supported so a key containing a dot stays intact.
 */
export function parsePath(path: string): string[] {
  const segments: string[] = [];
  let current = "";
  let index = 0;

  const pushCurrent = (): void => {
    if (current.length > 0) {
      segments.push(current);
      current = "";
    }
  };

  while (index < path.length) {
    const char = path[index];

    if (char === ".") {
      pushCurrent();
      index += 1;
      continue;
    }

    if (char === "[") {
      pushCurrent();
      const close = path.indexOf("]", index + 1);
      if (close === -1) {
        // Unterminated bracket: treat the remainder as a literal segment.
        current = path.slice(index + 1);
        break;
      }
      let key = path.slice(index + 1, close).trim();
      // Strip surrounding quotes from 'foo["bar"]' / "foo['bar']".
      if (
        key.length >= 2 &&
        ((key.startsWith('"') && key.endsWith('"')) ||
          (key.startsWith("'") && key.endsWith("'")))
      ) {
        key = key.slice(1, -1);
      }
      if (key.length > 0) {
        segments.push(key);
      }
      index = close + 1;
      continue;
    }

    current += char;
    index += 1;
  }

  pushCurrent();
  return segments;
}

/**
 * Read a value out of an OCSF document by JSON path. Supports dot and bracket
 * notation. Returns `undefined` for any path that does not resolve — it never
 * throws, so a mistyped path degrades to "-" rather than crashing the panel.
 */
export function getByPath(obj: unknown, path: string): unknown {
  if (obj === null || obj === undefined || typeof path !== "string" || path.length === 0) {
    return undefined;
  }

  let cursor: unknown = obj;
  for (const segment of parsePath(path)) {
    if (cursor === null || cursor === undefined) {
      return undefined;
    }
    if (Array.isArray(cursor)) {
      const asIndex = Number(segment);
      if (!Number.isInteger(asIndex) || asIndex < 0 || asIndex >= cursor.length) {
        return undefined;
      }
      cursor = cursor[asIndex];
      continue;
    }
    if (typeof cursor !== "object") {
      return undefined;
    }
    cursor = (cursor as Record<string, unknown>)[segment];
  }
  return cursor;
}

/** True when a value should render as the "-" placeholder. */
export function isEmptyValue(v: unknown): boolean {
  if (v === null || v === undefined) {
    return true;
  }
  if (typeof v === "string") {
    return v.trim().length === 0;
  }
  if (Array.isArray(v)) {
    return v.length === 0;
  }
  if (typeof v === "number") {
    return Number.isNaN(v);
  }
  return false;
}

/**
 * Display fallback for an arbitrary resolved value. Returns "-" for anything
 * empty. Arrays join with ", "; objects are JSON-stringified compactly (a panel
 * that cares about an object should render its leaves individually instead).
 */
export function formatValue(v: unknown): string {
  if (isEmptyValue(v)) {
    return "-";
  }
  if (typeof v === "string") {
    return v;
  }
  if (typeof v === "number" || typeof v === "bigint") {
    return String(v);
  }
  if (typeof v === "boolean") {
    return v ? "Yes" : "No";
  }
  if (Array.isArray(v)) {
    return v.map((item) => formatValue(item)).join(", ");
  }
  if (typeof v === "object") {
    try {
      return JSON.stringify(v);
    } catch {
      return "-";
    }
  }
  return String(v);
}

// ---- Time formatting ------------------------------------------------------

const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
] as const;

const pad2 = (n: number): string => String(n).padStart(2, "0");

/**
 * Parse an OCSF timestamp into a Date.
 *
 * Handles both OCSF representations: the `*_time_dt` ISO-8601 string and the
 * `*_time` / `time` epoch-milliseconds integer. Returns null when unparseable.
 */
export function parseOcsfTime(v: unknown): Date | null {
  if (v === null || v === undefined) {
    return null;
  }
  if (typeof v === "number") {
    if (!Number.isFinite(v)) {
      return null;
    }
    // OCSF `time` is epoch milliseconds. Values small enough to be seconds
    // (before ~1973 in ms) are almost certainly epoch seconds instead.
    const ms = Math.abs(v) < 1e11 ? v * 1000 : v;
    const fromNumber = new Date(ms);
    return Number.isNaN(fromNumber.getTime()) ? null : fromNumber;
  }
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (trimmed.length === 0) {
      return null;
    }
    // A bare numeric string is an epoch value.
    if (/^-?\d+$/.test(trimmed)) {
      return parseOcsfTime(Number(trimmed));
    }
    const fromString = new Date(trimmed);
    return Number.isNaN(fromString.getTime()) ? null : fromString;
  }
  if (v instanceof Date) {
    return Number.isNaN(v.getTime()) ? null : v;
  }
  return null;
}

/**
 * Render an OCSF timestamp as "May 30, 2025, 18:22 (UTC)" — the exact format
 * the legacy sample pages used. Accepts an ISO `*_time_dt` string or an epoch
 * millis `time` number. Returns "-" when unparseable.
 *
 * Always UTC, deliberately: a finding's timestamps must read the same for every
 * viewer, and the legacy pages annotated the zone explicitly.
 */
export function formatOcsfTime(v: unknown): string {
  const date = parseOcsfTime(v);
  if (!date) {
    return "-";
  }
  const month = MONTHS[date.getUTCMonth()];
  return `${month} ${date.getUTCDate()}, ${date.getUTCFullYear()}, ${pad2(
    date.getUTCHours(),
  )}:${pad2(date.getUTCMinutes())} (UTC)`;
}

/**
 * Render an OCSF timestamp as a date only: "May 30, 2025". Used by the
 * "First detected on ... Last updated on ..." header line.
 */
export function formatOcsfDate(v: unknown): string {
  const date = parseOcsfTime(v);
  if (!date) {
    return "-";
  }
  return `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}, ${date.getUTCFullYear()}`;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * Whole days elapsed between an OCSF timestamp and `now`. Returns null when the
 * timestamp is unparseable. `now` is a parameter (not a hidden Date.now() call)
 * so the result is deterministic and testable.
 */
export function ageInDays(v: unknown, now: number = Date.now()): number | null {
  const date = parseOcsfTime(v);
  if (!date) {
    return null;
  }
  const elapsed = now - date.getTime();
  if (elapsed < 0) {
    return 0;
  }
  return Math.floor(elapsed / MS_PER_DAY);
}

/**
 * The "Age" field the legacy pages computed from finding_info.created_time_dt,
 * e.g. "14 days" / "1 day" / "Today". Returns "-" when unparseable.
 */
export function formatAge(v: unknown, now: number = Date.now()): string {
  const days = ageInDays(v, now);
  if (days === null) {
    return "-";
  }
  if (days === 0) {
    return "Today";
  }
  return days === 1 ? "1 day" : `${days} days`;
}

// ---- Narrowing helpers ----------------------------------------------------

/** Read a path and narrow to string, or undefined. */
export function getString(obj: unknown, path: string): string | undefined {
  const v = getByPath(obj, path);
  return typeof v === "string" ? v : undefined;
}

/** Read a path and narrow to a finite number, or undefined. */
export function getNumber(obj: unknown, path: string): number | undefined {
  const v = getByPath(obj, path);
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

/** Read a path and narrow to boolean, or undefined. */
export function getBoolean(obj: unknown, path: string): boolean | undefined {
  const v = getByPath(obj, path);
  return typeof v === "boolean" ? v : undefined;
}

/**
 * Read a path and narrow to an array. Returns [] when the path is missing or
 * holds a non-array, so callers can always `.map()` without a guard.
 */
export function getArray(obj: unknown, path: string): unknown[] {
  const v = getByPath(obj, path);
  return Array.isArray(v) ? v : [];
}

/**
 * Read a path and narrow to a plain object (not an array). Returns undefined
 * otherwise.
 */
export function getObject(
  obj: unknown,
  path: string,
): Record<string, unknown> | undefined {
  const v = getByPath(obj, path);
  if (v !== null && typeof v === "object" && !Array.isArray(v)) {
    return v as Record<string, unknown>;
  }
  return undefined;
}

/**
 * Count the entries at an array path — for the "Resources (2)" /
 * "Affected packages (3)" counted labels the legacy pages used.
 */
export function countAt(obj: unknown, path: string): number {
  return getArray(obj, path).length;
}

/**
 * Build an indexed child path: `indexPath("resources", 1, "uid")` yields
 * "resources[1].uid". Use this when mapping over an array so the annotation
 * shown always matches the element actually read.
 */
export function indexPath(basePath: string, index: number, childPath?: string): string {
  const base = `${basePath}[${index}]`;
  return childPath && childPath.length > 0 ? `${base}.${childPath}` : base;
}

/** Pretty-print a whole finding for the "Show JSON" panel. Never throws. */
export function stringifyFinding(finding: unknown): string {
  try {
    return JSON.stringify(finding, null, 2) ?? "";
  } catch {
    return "// Unable to serialise this finding to JSON.";
  }
}

