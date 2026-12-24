// ---------------------------------------------------------------------------
// OCSF enum sibling translators.
//
// OCSF encodes many fields as an integer `*_id` plus a string sibling (e.g.
// severity_id: 3 alongside severity: "Medium"). The sample data always carries
// both, but the *_id is normative: when the pair disagrees, trust the id.
//
// The *ToBadgeColor / *ToStatusIndicatorType helpers are typed against the
// exact literal unions of the Cloudscape props, so a typo is a compile error
// rather than a silently-ignored colour.
// ---------------------------------------------------------------------------

import type { BadgeProps } from "@cloudscape-design/components/badge";
import type { StatusIndicatorProps } from "@cloudscape-design/components/status-indicator";

/** A map from an OCSF integer enum value to its normative caption. */
export type OcsfEnumMap = Readonly<Record<number, string>>;

// ---- severity_id ----------------------------------------------------------

export const SEVERITY_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Informational",
  2: "Low",
  3: "Medium",
  4: "High",
  5: "Critical",
  6: "Fatal",
  99: "Other",
};

// ---- status_id ------------------------------------------------------------

export const STATUS_ID: OcsfEnumMap = {
  1: "New",
  2: "In Progress",
  3: "Suppressed",
  4: "Resolved",
  5: "Archived",
  6: "Deleted",
  99: "Other",
};

// ---- activity_id ----------------------------------------------------------

export const ACTIVITY_ID: OcsfEnumMap = {
  1: "Create",
  2: "Update",
  3: "Close",
};

// ---- confidence_id --------------------------------------------------------

export const CONFIDENCE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Low",
  2: "Medium",
  3: "High",
  99: "Other",
};

// ---- impact_id ------------------------------------------------------------

export const IMPACT_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Critical",
  99: "Other",
};

// ---- risk_level_id --------------------------------------------------------

export const RISK_LEVEL_ID: OcsfEnumMap = {
  0: "Info",
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Critical",
  99: "Other",
};

// ---- compliance.status_id -------------------------------------------------

/**
 * `compliance.status_id` uses its own scale, distinct from the event-level
 * `status_id`. Used by the 2003 Compliance Finding panel.
 */
export const COMPLIANCE_STATUS_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Pass",
  2: "Warning",
  3: "Fail",
  4: "Other",
  99: "Other",
};

// ---- generic lookup -------------------------------------------------------

/**
 * Resolve an OCSF integer enum to its caption.
 *
 * Total and never throws: unknown ids render as `"Other (42)"` so bad data is
 * visible rather than blank, and `undefined`/non-numeric input yields "-".
 */
export function lookupEnum(map: OcsfEnumMap, id: unknown): string {
  if (typeof id !== "number" || !Number.isFinite(id)) {
    return "-";
  }
  const caption = map[id];
  return caption ?? `Other (${id})`;
}

export const severityLabel = (id: unknown): string => lookupEnum(SEVERITY_ID, id);
export const statusLabel = (id: unknown): string => lookupEnum(STATUS_ID, id);
export const activityLabel = (id: unknown): string => lookupEnum(ACTIVITY_ID, id);
export const confidenceLabel = (id: unknown): string => lookupEnum(CONFIDENCE_ID, id);
export const impactLabel = (id: unknown): string => lookupEnum(IMPACT_ID, id);
export const riskLevelLabel = (id: unknown): string => lookupEnum(RISK_LEVEL_ID, id);
export const complianceStatusLabel = (id: unknown): string =>
  lookupEnum(COMPLIANCE_STATUS_ID, id);

// ---- Cloudscape mappings --------------------------------------------------

/**
 * Map an OCSF severity_id to a Cloudscape Badge colour.
 *
 * The `severity-*` Badge tokens are purpose-built for exactly this. Note that
 * 6 (Fatal) has no dedicated token, so it shares 'severity-critical'.
 */
export function severityToBadgeColor(severityId: unknown): BadgeProps["color"] {
  switch (severityId) {
    case 5: // Critical
    case 6: // Fatal — no dedicated token
      return "severity-critical";
    case 4:
      return "severity-high";
    case 3:
      return "severity-medium";
    case 2:
      return "severity-low";
    case 1:
      return "severity-neutral";
    default: // 0 Unknown, 99 Other, anything unexpected
      return "grey";
  }
}

/**
 * Map an OCSF event-level `status_id` to a Cloudscape Badge colour, so the
 * finding status can render as a coloured Badge with the same dimensions as the
 * severity Badge. "New" is blue (active, needs attention); a resolved status is
 * green; suppressed/archived/deleted are grey.
 */
export function statusToBadgeColor(statusId: unknown): BadgeProps["color"] {
  switch (statusId) {
    case 1: // New
    case 2: // In Progress
      return "blue";
    case 4: // Resolved
      return "green";
    default: // 3 Suppressed, 5 Archived, 6 Deleted, 0/99, unexpected
      return "grey";
  }
}

/** Map an OCSF severity_id to a StatusIndicator type (for inline severity text). */
export function severityToStatusIndicatorType(
  severityId: unknown,
): StatusIndicatorProps["type"] {
  switch (severityId) {
    case 5:
    case 6:
      return "error";
    case 4:
      return "warning";
    case 3:
      return "warning";
    case 2:
      return "info";
    case 1:
      return "info";
    default:
      return "stopped";
  }
}

/** Map an OCSF event-level status_id to a StatusIndicator type. */
export function statusToStatusIndicatorType(
  statusId: unknown,
): StatusIndicatorProps["type"] {
  switch (statusId) {
    case 1: // New
      return "info";
    case 2: // In Progress
      return "in-progress";
    case 3: // Suppressed
      return "stopped";
    case 4: // Resolved
      return "success";
    case 5: // Archived
      return "stopped";
    case 6: // Deleted
      return "stopped";
    default:
      return "stopped";
  }
}

/** Map a `compliance.status_id` to a StatusIndicator type (Pass/Warning/Fail). */
export function complianceStatusToStatusIndicatorType(
  statusId: unknown,
): StatusIndicatorProps["type"] {
  switch (statusId) {
    case 1: // Pass
      return "success";
    case 2: // Warning
      return "warning";
    case 3: // Fail
      return "error";
    default:
      return "stopped";
  }
}

/**
 * Resolve the caption to display for an OCSF sibling pair. Prefers the explicit
 * string sibling from the data (it is what the producer wrote) and falls back to
 * the id lookup when the string is missing.
 */
export function siblingCaption(
  map: OcsfEnumMap,
  stringSibling: unknown,
  idSibling: unknown,
): string {
  if (typeof stringSibling === "string" && stringSibling.length > 0) {
    return stringSibling;
  }
  return lookupEnum(map, idSibling);
}

