// ---------------------------------------------------------------------------
// OCSF class 2005 — Incident Finding.
// Security Hub product-view bucket: NONE (an incident is a container for
// findings, not a finding type in the product view).
//
// Tabs (reference/rules.json, class 2005): Overview + "Findings (X)" + Resources.
//
// WHY THIS PANEL DOES NOT WRAP FindingLayout
// ------------------------------------------
// Class 2005 is the one Findings class whose shared attributes are NOT where
// FindingLayout looks for them. reference/rules.json class 2005 rule 1 makes the
// redirections MANDATORY, and rules.json wins over the implementation (rule 5):
//
//   header Title      finding_info.title            -> finding_info_list[0].title (fallback: message)
//   header Description finding_info.desc            -> desc
//   First detected    finding_info.first_seen_time_dt -> start_time
//   Last updated      finding_info.modified_time_dt -> end_time
//   Overview Type     finding_info.types[0]         -> finding_info_list[0].types[0]
//   Created time      finding_info.created_time_dt  -> time  (incident OPEN time)
//   Age               derived from created_time_dt  -> derived from time
//   Modified time     finding_info.modified_time_dt -> metadata.modified_time
//   Finding ID        finding_info.uid              -> metadata.uid, labelled "Incident ID"
//   Resources         resources[]                   -> DERIVED from observables[]
//
// FindingLayout hardcodes the left-hand column and exposes no override for it.
// Wrapping it would print seven annotations naming `finding_info.*` attributes
// that do not exist on this class, and a titleless header — i.e. WRONG JSON
// paths, which is this project's worst defect. So the rule-2/3/4 shell is
// reproduced here over the redirected paths, reusing every shared primitive
// (JsonPathKeyValue*, @/ocsf/paths, @/ocsf/enums, @/ocsf/classes) and the shared
// tab ids, so behaviour stays identical everywhere it legitimately can.
//
// There is deliberately no Remediation section: the class-specific rules for
// 2005 define no remediation payload and the class carries no `remediation`
// attribute. An incident's containment record lives in notes[] and tickets[].
// ---------------------------------------------------------------------------

import { useState } from "react";
import type * as React from "react";

import Alert from "@cloudscape-design/components/alert";
import Badge from "@cloudscape-design/components/badge";
import type { BadgeProps } from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Container from "@cloudscape-design/components/container";
import CopyToClipboard from "@cloudscape-design/components/copy-to-clipboard";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import Header from "@cloudscape-design/components/header";
import Link from "@cloudscape-design/components/link";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import type { StatusIndicatorProps } from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";
import Tabs from "@cloudscape-design/components/tabs";
import Toggle from "@cloudscape-design/components/toggle";

import {
  CATEGORY_TAB_ID,
  OVERVIEW_TAB_ID,
  RESOURCES_TAB_ID,
} from "@/components/FindingLayout";
import {
  JsonPath,
  JsonPathKeyValueGroups,
  JsonPathKeyValues,
  type KvGroup,
  type KvItem,
} from "@/components/JsonPathKeyValue";
import { formatClassTitle, getCategoryTabName } from "@/ocsf/classes";
import {
  severityToBadgeColor,
  siblingCaption,
  type OcsfEnumMap,
  CONFIDENCE_ID,
  SEVERITY_ID,
} from "@/ocsf/enums";
import {
  countAt,
  formatAge,
  formatOcsfDate,
  formatOcsfTime,
  formatValue,
  getArray,
  getByPath,
  getObject,
  getString,
  indexPath,
  stringifyFinding,
} from "@/ocsf/paths";
import type { FindingPanelProps, OcsfFinding } from "@/types";

// ---- Class-specific enum maps --------------------------------------------
//
// These live here rather than in @/ocsf/enums because every one of them is a
// DIFFERENT scale from the shared map of the same name. Reusing the shared maps
// would mislabel this class:
//   * the class-level status_id of 2005 is an incident lifecycle
//     (3 On Hold / 5 Closed), not the shared 3 Suppressed / 5 Archived scale;
//   * tickets[].status_id is a THIRD status scale again (3 Notified,
//     7 Canceled, 8 Reopened);
//   * priority_id / impact_id stop at 4 Critical and have no 6 Fatal, so they
//     must not share the severity badge-colour map.

/** Class-level `status_id` — the incident lifecycle. */
const INCIDENT_STATUS_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "New",
  2: "In Progress",
  3: "On Hold",
  4: "Resolved",
  5: "Closed",
  99: "Other",
};

/** `priority_id` — urgency. Distinct axis from severity_id. */
const PRIORITY_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Critical",
  99: "Other",
};

/** `impact_id` — magnitude of expected harm (NIST). */
const INCIDENT_IMPACT_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Critical",
  99: "Other",
};

/** `verdict_id` — the widest enum on the class. */
const VERDICT_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "False Positive",
  2: "True Positive",
  3: "Disregard",
  4: "Suspicious",
  5: "Benign",
  6: "Test",
  7: "Insufficient Data",
  8: "Security Risk",
  9: "Managed Externally",
  10: "Duplicate",
  99: "Other",
};

/** `tickets[].status_id` — NOT the class-level status scale. */
const TICKET_STATUS_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "New",
  2: "In Progress",
  3: "Notified",
  4: "On Hold",
  5: "Resolved",
  6: "Closed",
  7: "Canceled",
  8: "Reopened",
  99: "Other",
};

/** `tickets[].type_id`. */
const TICKET_TYPE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Internal",
  2: "External",
  99: "Other",
};

/** `finding_info_list[].analytic.type_id`. */
const ANALYTIC_TYPE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Rule",
  2: "Behavioral",
  3: "Statistical",
  4: "Learning (ML/DL)",
  5: "Fingerprinting",
  6: "Tagging",
  7: "Keyword Match",
  8: "Regular Expressions",
  9: "Exact Data Match",
  10: "Partial Data Match",
  11: "Indexed Data Match",
  99: "Other",
};

/** `finding_info_list[].analytic.state_id`. */
const ANALYTIC_STATE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Active",
  2: "Suppressed",
  3: "Experimental",
  99: "Other",
};

/** `finding_info_list[].kill_chain[].phase_id`. */
const KILL_CHAIN_PHASE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Reconnaissance",
  2: "Weaponization",
  3: "Delivery",
  4: "Exploitation",
  5: "Installation",
  6: "Command & Control",
  7: "Actions on Objectives",
  99: "Other",
};

/** `observables[].type_id` — the resource-bearing values matter most here. */
const OBSERVABLE_TYPE_ID: OcsfEnumMap = {
  2: "IP Address",
  4: "User Name",
  6: "URL String",
  10: "Resource UID",
  21: "User",
  26: "Geo Location",
  31: "User Object: uid",
  34: "Account Object: name",
  35: "Account Object: uid",
  38: "Resource Details Object: name",
  49: "IAM Role Object: name",
  50: "IAM Role Object: uid",
  99: "Other",
};

// ---- Small pure helpers ---------------------------------------------------

/** Urgency badge colour. Separate from severity: priority_id has no Fatal. */
function priorityToBadgeColor(priorityId: unknown): BadgeProps["color"] {
  switch (priorityId) {
    case 4:
      return "severity-critical";
    case 3:
      return "severity-high";
    case 2:
      return "severity-medium";
    case 1:
      return "severity-low";
    default:
      return "grey";
  }
}

/** Impact badge colour. Same 5-value scale as priority_id. */
function impactToBadgeColor(impactId: unknown): BadgeProps["color"] {
  return priorityToBadgeColor(impactId);
}

/** Incident lifecycle status -> StatusIndicator type. */
function incidentStatusToIndicatorType(statusId: unknown): StatusIndicatorProps["type"] {
  switch (statusId) {
    case 1: // New
      return "info";
    case 2: // In Progress
      return "in-progress";
    case 3: // On Hold
      return "pending";
    case 4: // Resolved
      return "success";
    case 5: // Closed
      return "stopped";
    default:
      return "stopped";
  }
}

/** verdict_id -> StatusIndicator type (reference/rules.json 2005 rule 2). */
function verdictToIndicatorType(verdictId: unknown): StatusIndicatorProps["type"] {
  switch (verdictId) {
    case 2: // True Positive
      return "error";
    case 4: // Suspicious
      return "warning";
    case 1: // False Positive
    case 5: // Benign
      return "success";
    case 10: // Duplicate
      return "stopped";
    case 7: // Insufficient Data
      return "pending";
    default:
      return "info";
  }
}

/** confidence_id -> StatusIndicator type. High confidence reads as settled. */
function confidenceToIndicatorType(confidenceId: unknown): StatusIndicatorProps["type"] {
  switch (confidenceId) {
    case 3: // High
      return "success";
    case 2: // Medium
      return "info";
    case 1: // Low
      return "pending";
    default:
      return "stopped";
  }
}

/** tickets[].status_id -> StatusIndicator type. */
function ticketStatusToIndicatorType(statusId: unknown): StatusIndicatorProps["type"] {
  switch (statusId) {
    case 5: // Resolved
    case 6: // Closed
      return "success";
    case 2: // In Progress
      return "in-progress";
    case 4: // On Hold
      return "pending";
    case 7: // Canceled
      return "stopped";
    default:
      return "info";
  }
}

/** "6 h 17 min" from an OCSF millisecond duration. */
function formatDurationMs(v: unknown): string {
  if (typeof v !== "number" || !Number.isFinite(v) || v < 0) {
    return "-";
  }
  const totalMinutes = Math.floor(v / 60000);
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return hours === 0 ? `${minutes} min` : `${hours} h ${minutes} min`;
}

/** Indices of the elements at `basePath` — the item list for a nested Table. */
function rowIndices(finding: OcsfFinding, basePath: string): number[] {
  return getArray(finding, basePath).map((_element, index) => index);
}

/** Join the paths that actually contributed to a composed value. */
function pathNoteOf(...paths: (string | null | undefined)[]): string {
  return paths.filter((path): path is string => typeof path === "string").join(", ");
}

/**
 * The path a redirected field should be READ FROM, chosen from the data so the
 * annotation always names the attribute actually displayed. rules.json 2005
 * rule 1 specifies a fallback for several fields; this resolves the chain.
 */
function firstResolvingPath(finding: OcsfFinding, ...candidates: string[]): string {
  for (const candidate of candidates) {
    if (getByPath(finding, candidate) !== undefined) {
      return candidate;
    }
  }
  // Nothing resolved: name the primary attribute, which renders as "-".
  return candidates[0] ?? "";
}

/** A timestamp KvItem: formatted value, annotated with the epoch attribute. */
function timeItem(finding: OcsfFinding, label: string, path: string): KvItem {
  return { label, value: formatOcsfTime(getByPath(finding, path)), pathNote: path };
}

/** Only keep the KvItems whose source attribute is actually present. */
function presentItems(finding: OcsfFinding, items: readonly KvItem[]): KvItem[] {
  return items.filter(
    (item) => item.path === undefined || getByPath(finding, item.path) !== undefined,
  );
}

// ---- Path-annotated table cell -------------------------------------------

/**
 * One table cell: the value with its JSON path beneath it. A table cell's label
 * is its column header, so the KvItem mechanism does not fit and the annotation
 * is attached with the exported `JsonPath` escape hatch. `note` replaces the
 * annotation text when a cell composes more than one attribute.
 */
function PathCell({
  finding,
  path,
  note,
  children,
}: {
  finding: OcsfFinding;
  path: string;
  note?: string;
  children?: React.ReactNode;
}): React.JSX.Element {
  return (
    <SpaceBetween size="xxxs">
      <Box>{children ?? formatValue(getByPath(finding, path))}</Box>
      <JsonPath path={note ?? path} />
    </SpaceBetween>
  );
}

/** A bolded sub-heading carrying its own JSON path. */
function TitleLine({
  finding,
  path,
}: {
  finding: OcsfFinding;
  path: string;
}): React.JSX.Element {
  return (
    <SpaceBetween size="xxxs">
      <Box fontWeight="bold">{formatValue(getByPath(finding, path))}</Box>
      <JsonPath path={path} />
    </SpaceBetween>
  );
}

// ---- MITRE ATT&CK --------------------------------------------------------

/**
 * A tactic / technique / sub-technique / mitigation node as "Name (UID)",
 * linked to its MITRE page when the producer supplied one. Returns null when
 * the node is absent, so no unresolvable path is ever annotated.
 */
function mitreItem(finding: OcsfFinding, label: string, basePath: string): KvItem | null {
  const namePath = `${basePath}.name`;
  const name = getString(finding, namePath);
  if (name === undefined) {
    return null;
  }
  const uidPath = `${basePath}.uid`;
  const srcPath = `${basePath}.src_url`;
  const uid = getString(finding, uidPath);
  const src = getString(finding, srcPath);
  const text = uid !== undefined ? `${name} (${uid})` : name;

  return {
    label,
    value:
      src !== undefined ? (
        <Link href={src} external target="_blank">
          {text}
        </Link>
      ) : (
        text
      ),
    pathNote: pathNoteOf(namePath, uid !== undefined ? uidPath : null, src !== undefined ? srcPath : null),
  };
}

/** The same node rendered as a table cell. */
function MitreCell({
  finding,
  basePath,
}: {
  finding: OcsfFinding;
  basePath: string;
}): React.JSX.Element {
  const item = mitreItem(finding, "", basePath);
  if (!item) {
    return <PathCell finding={finding} path={`${basePath}.name`} />;
  }
  return (
    <PathCell
      finding={finding}
      path={`${basePath}.name`}
      note={item.pathNote ?? `${basePath}.name`}
    >
      {item.value}
    </PathCell>
  );
}

// ---- Overview: the mandated metadata block -------------------------------

/**
 * rules.json rule 4 order, over the class-2005 redirected paths (rule 1).
 * `now` is not injectable here because the panel signature takes only
 * `finding`; formatAge falls back to Date.now() exactly as FindingLayout does.
 */
function metadataHeadItems(finding: OcsfFinding): KvItem[] {
  return [
    { label: "Type", path: "finding_info_list[0].types[0]" },
    { label: "Region", path: "cloud.region" },
    { label: "Account", path: "cloud.account.uid" },
    {
      label: "Age",
      value: formatAge(getByPath(finding, "time")),
      pathNote: "Calculated from time (the incident creation time)",
    },
    {
      label: "Created time",
      value: formatOcsfTime(getByPath(finding, "time")),
      pathNote: "time",
      info: (
        <Box variant="small" color="text-body-secondary">
          On class 2005 `time` is when the incident was opened, not when the
          underlying activity occurred.
        </Box>
      ),
    },
  ];
}

function metadataExtendedItems(finding: OcsfFinding): KvItem[] {
  const modifiedPath = firstResolvingPath(
    finding,
    "metadata.modified_time",
    "finding_info_list[0].modified_time",
  );
  const incidentIdPath = firstResolvingPath(
    finding,
    "metadata.uid",
    "finding_info_list[0].uid",
  );

  return [
    timeItem(finding, "Modified time", modifiedPath),
    { label: "Product name", path: "metadata.product.name" },
    { label: "Company name", path: "metadata.product.vendor_name" },
    { label: "Activity name", path: "activity_name" },
    {
      label: "Status",
      value: (
        <StatusIndicator type={incidentStatusToIndicatorType(finding.status_id)}>
          {siblingCaption(INCIDENT_STATUS_ID, finding.status, finding.status_id)}
        </StatusIndicator>
      ),
      pathNote: "status",
    },
    { label: "Incident ID", path: incidentIdPath },
    // rules.json 2005 rule 5: metadata.profiles must include "incident".
    { label: "Profiles", path: "metadata.profiles" },
  ];
}

/** Vendor-original severity vs the analyst-updated incident severity. */
function vendorAttributeItems(finding: OcsfFinding): KvItem[] {
  const vendor = getObject(finding, "vendor_attributes");
  if (!vendor) {
    return [];
  }
  return Object.keys(vendor).map((key) => ({
    label: key.split("_").join(" ").replace(/^./, (c) => c.toUpperCase()),
    path: `vendor_attributes.${key}`,
  }));
}

// ---- Overview: the Incident section --------------------------------------

/** Priority / Impact / Verdict / Confidence / Suspected breach. */
function triageItems(finding: OcsfFinding): KvItem[] {
  const impactScore = getByPath(finding, "impact_score");
  const impactCaption = siblingCaption(
    INCIDENT_IMPACT_ID,
    finding.impact,
    finding.impact_id,
  );
  const confidenceScore = getByPath(finding, "confidence_score");
  const confidenceCaption = siblingCaption(
    CONFIDENCE_ID,
    finding.confidence,
    finding.confidence_id,
  );
  const suspectedBreach = getByPath(finding, "is_suspected_breach");

  const items: KvItem[] = [
    {
      label: "Priority",
      value: (
        <Badge color={priorityToBadgeColor(finding.priority_id)}>
          {siblingCaption(PRIORITY_ID, finding.priority, finding.priority_id)}
        </Badge>
      ),
      pathNote: "priority",
    },
    {
      label: "Impact",
      value: (
        <Badge color={impactToBadgeColor(finding.impact_id)}>
          {typeof impactScore === "number"
            ? `${impactCaption} (${impactScore}/100)`
            : impactCaption}
        </Badge>
      ),
      pathNote: pathNoteOf(
        "impact",
        typeof impactScore === "number" ? "impact_score" : null,
      ),
    },
    {
      label: "Verdict",
      value: (
        <StatusIndicator type={verdictToIndicatorType(finding.verdict_id)}>
          {siblingCaption(VERDICT_ID, finding.verdict, finding.verdict_id)}
        </StatusIndicator>
      ),
      pathNote: "verdict",
    },
    {
      label: "Confidence (roll-up across all aggregated findings)",
      value: (
        <StatusIndicator type={confidenceToIndicatorType(finding.confidence_id)}>
          {typeof confidenceScore === "number"
            ? `${confidenceCaption} (${confidenceScore})`
            : confidenceCaption}
        </StatusIndicator>
      ),
      pathNote: pathNoteOf(
        "confidence",
        typeof confidenceScore === "number" ? "confidence_score" : null,
      ),
    },
  ];

  if (suspectedBreach !== undefined) {
    items.push({
      label: "Suspected breach",
      value:
        suspectedBreach === true ? (
          <Badge color="severity-critical">Suspected breach</Badge>
        ) : (
          <StatusIndicator type="success">No</StatusIndicator>
        ),
      pathNote: "is_suspected_breach",
    });
  }

  return items;
}

/**
 * "Assigned to" is always rendered: the class constraint is
 * at_least_one[assignee, assignee_group], so when only the group is present it
 * takes the "Assigned to" slot (rules.json 2005 rule 2).
 */
function assignmentGroups(finding: OcsfFinding): KvGroup[] {
  const assignee = getObject(finding, "assignee");
  const group = getObject(finding, "assignee_group");
  const groups: KvGroup[] = [];

  if (assignee) {
    groups.push({
      title: "Assigned to",
      items: presentItems(finding, [
        { label: "Name", path: "assignee.full_name" },
        { label: "User name", path: "assignee.name" },
        { label: "Email", path: "assignee.email_addr" },
        { label: "User ID", path: "assignee.uid" },
        { label: "User type", path: "assignee.type" },
        { label: "MFA enabled", path: "assignee.has_mfa" },
      ]),
    });
  }

  if (group) {
    groups.push({
      title: assignee ? "Assigned group" : "Assigned to",
      items: presentItems(finding, [
        { label: "Group name", path: "assignee_group.name" },
        { label: "Group ID", path: "assignee_group.uid" },
        { label: "Description", path: "assignee_group.desc" },
      ]),
    });
  }

  if (groups.length === 0) {
    // Neither is present, which violates the class constraint. Say so rather
    // than silently dropping the mandated row, and annotate both attributes.
    groups.push({
      title: "Assigned to",
      items: [
        {
          label: "Assignee",
          value: <StatusIndicator type="warning">Unassigned</StatusIndicator>,
          pathNote: "assignee, assignee_group",
        },
      ],
    });
  }

  return groups;
}

/**
 * "Related findings (X)" — the Overview roll-up of finding_info_list. Essentials
 * only; the full detail lives in the Findings tab.
 */
function RelatedFindingsSummary({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, "finding_info_list");
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection
      headerText={`Related findings (${indices.length})`}
      defaultExpanded
    >
      <SpaceBetween size="m">
        {indices.map((index) => {
          const base = indexPath("finding_info_list", index);
          const severityPath = `${base}.related_events[0].severity`;
          const severityIdPath = `${base}.related_events[0].severity_id`;
          const severityId = getByPath(finding, severityIdPath);
          const analyticType = getString(finding, `${base}.analytic.type`);

          const items: KvItem[] = [
            {
              label: "Detection",
              value: (
                <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                  <Box>{formatValue(getByPath(finding, `${base}.analytic.name`))}</Box>
                  {analyticType !== undefined && <Badge color="blue">{analyticType}</Badge>}
                </SpaceBetween>
              ),
              pathNote: pathNoteOf(
                `${base}.analytic.name`,
                analyticType !== undefined ? `${base}.analytic.type` : null,
              ),
            },
          ];

          if (getByPath(finding, severityPath) !== undefined) {
            items.push({
              label: "Severity",
              value: (
                <Badge color={severityToBadgeColor(severityId)}>
                  {siblingCaption(
                    SEVERITY_ID,
                    getByPath(finding, severityPath),
                    severityId,
                  )}
                </Badge>
              ),
              pathNote: severityPath,
            });
          }

          items.push(
            { label: "Types", path: `${base}.types` },
            timeItem(finding, "First seen", `${base}.first_seen_time`),
            { label: "Related events", path: `${base}.related_events_count` },
          );

          return (
            <SpaceBetween size="s" key={base}>
              <TitleLine finding={finding} path={`${base}.title`} />
              <JsonPathKeyValues
                finding={finding}
                items={items}
                ariaLabel={`Related finding ${index + 1}`}
              />
            </SpaceBetween>
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

/** "Attack tactics & techniques (X)" over the class-level attacks[] union. */
function AttackSummary({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, "attacks");
  if (indices.length === 0) {
    return null;
  }

  const groups: KvGroup[] = indices.map((index) => {
    const base = indexPath("attacks", index);
    const items: KvItem[] = [];
    for (const [label, child] of [
      ["Tactic", "tactic"],
      ["Technique", "technique"],
      ["Sub-technique", "sub_technique"],
    ] as const) {
      const item = mitreItem(finding, label, `${base}.${child}`);
      if (item) {
        items.push(item);
      }
    }
    if (getByPath(finding, `${base}.version`) !== undefined) {
      items.push({ label: "MITRE version", path: `${base}.version` });
    }
    return { title: `Attack ${index + 1}`, items };
  });

  return (
    <ExpandableSection headerText={`Attack tactics & techniques (${indices.length})`}>
      <JsonPathKeyValueGroups
        finding={finding}
        groups={groups}
        columns={2}
        ariaLabel="Attack tactics and techniques"
      />
    </ExpandableSection>
  );
}

/**
 * "Tickets (X)". Only the plural `tickets[]` is rendered normally; the singular
 * `ticket` is DEPRECATED (v1.5.0) and read only as a back-compat fallback,
 * annotated as such (rules.json 2005 rule 5).
 */
function TicketsSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, "tickets");
  const legacyTicket = indices.length === 0 ? getObject(finding, "ticket") : undefined;

  if (indices.length === 0 && !legacyTicket) {
    return null;
  }

  const ticketItems = (base: string): KvItem[] => {
    const srcUrl = getString(finding, `${base}.src_url`);
    const statusId = getByPath(finding, `${base}.status_id`);
    const items: KvItem[] = [
      {
        label: "ID",
        value:
          srcUrl !== undefined ? (
            <Link href={srcUrl} external target="_blank">
              {formatValue(getByPath(finding, `${base}.uid`))}
            </Link>
          ) : (
            formatValue(getByPath(finding, `${base}.uid`))
          ),
        pathNote: pathNoteOf(`${base}.uid`, srcUrl !== undefined ? `${base}.src_url` : null),
      },
      {
        label: "Status",
        value: (
          <StatusIndicator type={ticketStatusToIndicatorType(statusId)}>
            {siblingCaption(
              TICKET_STATUS_ID,
              getByPath(finding, `${base}.status`),
              statusId,
            )}
          </StatusIndicator>
        ),
        pathNote: `${base}.status`,
      },
      {
        label: "Type",
        value: siblingCaption(
          TICKET_TYPE_ID,
          getByPath(finding, `${base}.type`),
          getByPath(finding, `${base}.type_id`),
        ),
        pathNote: `${base}.type`,
      },
    ];
    return [
      ...items,
      ...presentItems(finding, [
        { label: "Status details", path: `${base}.status_details` },
      ]),
    ];
  };

  if (legacyTicket) {
    return (
      <ExpandableSection headerText="Tickets (1)">
        <SpaceBetween size="s">
          <Box variant="small" color="text-status-warning">
            Read from the DEPRECATED singular `ticket` attribute (superseded by
            `tickets` in OCSF 1.5.0).
          </Box>
          <TitleLine finding={finding} path="ticket.title" />
          <JsonPathKeyValues
            finding={finding}
            items={ticketItems("ticket")}
            ariaLabel="Ticket"
          />
        </SpaceBetween>
      </ExpandableSection>
    );
  }

  return (
    <ExpandableSection headerText={`Tickets (${indices.length})`}>
      <SpaceBetween size="m">
        {indices.map((index) => {
          const base = indexPath("tickets", index);
          return (
            <SpaceBetween size="s" key={base}>
              <TitleLine finding={finding} path={`${base}.title`} />
              <JsonPathKeyValues
                finding={finding}
                items={ticketItems(base)}
                ariaLabel={`Ticket ${index + 1}`}
              />
            </SpaceBetween>
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

/**
 * "Aggregation window" — count + the start/end/duration triple.
 *
 * OCSF says count/start_time/end_time/duration are only populated for aggregate
 * events, so the whole section is suppressed (empty item list) when none of them
 * is present rather than showing four "-" rows.
 */
function aggregationItems(finding: OcsfFinding): KvItem[] {
  const sources = ["count", "start_time", "end_time", "duration"];
  if (!sources.some((path) => getByPath(finding, path) !== undefined)) {
    return [];
  }

  const items: KvItem[] = [
    ...presentItems(finding, [
      { label: "Count", path: "count" },
      { label: "Start", path: "start_time" },
      { label: "End", path: "end_time" },
    ]).map((item) =>
      item.path === "start_time" || item.path === "end_time"
        ? timeItem(finding, item.label, item.path)
        : item,
    ),
  ];

  const duration = getByPath(finding, "duration");
  if (typeof duration === "number") {
    items.push({
      label: "Duration",
      value: formatDurationMs(duration),
      pathNote: "duration",
    });
    return items;
  }

  const start = getByPath(finding, "start_time");
  const end = getByPath(finding, "end_time");
  if (typeof start === "number" && typeof end === "number") {
    items.push({
      label: "Duration",
      value: formatDurationMs(end - start),
      pathNote: "Calculated from start_time and end_time",
    });
  }
  return items;
}

/** The class-specific Overview section, in the rules-mandated field order. */
function IncidentSection({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const srcUrl = getString(finding, "src_url");
  const aggregation = aggregationItems(finding);

  return (
    <SpaceBetween size="s">
      <JsonPathKeyValues
        finding={finding}
        items={triageItems(finding)}
        ariaLabel="Incident triage"
      />
      <JsonPathKeyValueGroups
        finding={finding}
        groups={assignmentGroups(finding)}
        columns={2}
        ariaLabel="Incident assignment"
      />
      <RelatedFindingsSummary finding={finding} />
      <AttackSummary finding={finding} />
      <TicketsSection finding={finding} />
      {aggregation.length > 0 && (
        <ExpandableSection headerText="Aggregation window">
          <JsonPathKeyValues
            finding={finding}
            items={aggregation}
            ariaLabel="Aggregation window"
          />
        </ExpandableSection>
      )}
      {srcUrl !== undefined && (
        <JsonPathKeyValues
          finding={finding}
          items={[
            {
              label: "Source URL",
              value: (
                <Link href={srcUrl} external target="_blank">
                  View in console
                </Link>
              ),
              pathNote: "src_url",
            },
          ]}
          ariaLabel="Incident source"
        />
      )}
    </SpaceBetween>
  );
}

// ---- Overview: analyst notes (rules.json 2005 rule 5) --------------------

function AnalystNotes({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, "notes");
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Analyst notes (${indices.length})`}>
      <SpaceBetween size="m">
        {indices.map((index) => {
          const base = indexPath("notes", index);
          const authorPath = firstResolvingPath(
            finding,
            `${base}.owner.full_name`,
            `${base}.owner.name`,
          );
          return (
            <SpaceBetween size="s" key={base}>
              <TitleLine finding={finding} path={`${base}.title`} />
              <SpaceBetween size="xxxs">
                <Box variant="p">{formatValue(getByPath(finding, `${base}.comment`))}</Box>
                <JsonPath path={`${base}.comment`} />
              </SpaceBetween>
              <JsonPathKeyValues
                finding={finding}
                items={[
                  { label: "Author", path: authorPath },
                  timeItem(finding, "Created", `${base}.created_time`),
                  timeItem(finding, "Modified", `${base}.modified_time`),
                ]}
                columns={3}
                ariaLabel={`Note ${index + 1} attribution`}
              />
            </SpaceBetween>
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- The Findings tab ----------------------------------------------------

/** The "Finding" group of one finding_info_list entry. */
function findingGroupItems(finding: OcsfFinding, base: string): KvItem[] {
  const srcUrl = getString(finding, `${base}.src_url`);

  const traitRows: KvItem[] = rowIndices(finding, `${base}.traits`).map((j, position) => {
    const traitBase = indexPath(`${base}.traits`, j);
    return {
      label: position === 0 ? "Traits" : "",
      value: `${formatValue(getByPath(finding, `${traitBase}.name`))}: ${formatValue(
        getByPath(finding, `${traitBase}.values`),
      )}`,
      pathNote: pathNoteOf(`${traitBase}.name`, `${traitBase}.values`),
    };
  });

  const tagRows: KvItem[] = rowIndices(finding, `${base}.tags`).map((j, position) => {
    const tagBase = indexPath(`${base}.tags`, j);
    return {
      label: position === 0 ? "Tags" : "",
      value: `${formatValue(getByPath(finding, `${tagBase}.name`))} = ${formatValue(
        getByPath(finding, `${tagBase}.value`),
      )}`,
      pathNote: pathNoteOf(`${tagBase}.name`, `${tagBase}.value`),
    };
  });

  return [
    { label: "Title", path: `${base}.title` },
    ...presentItems(finding, [
      { label: "Description", path: `${base}.desc` },
      { label: "Types", path: `${base}.types` },
    ]),
    ...traitRows,
    ...tagRows,
    ...presentItems(finding, [
      { label: "Data sources", path: `${base}.data_sources` },
      { label: "Product", path: `${base}.product.name` },
      { label: "Product vendor", path: `${base}.product.vendor_name` },
      { label: "Finding ID", path: `${base}.uid` },
      { label: "Finding ARN", path: `${base}.uid_alt` },
    ]),
    ...(srcUrl !== undefined
      ? [
          {
            label: "Source URL",
            value: (
              <Link href={srcUrl} external target="_blank">
                View finding
              </Link>
            ),
            pathNote: `${base}.src_url`,
          } satisfies KvItem,
        ]
      : []),
    ...presentItems(finding, [
      { label: "Created time", path: `${base}.created_time` },
      { label: "Modified time", path: `${base}.modified_time` },
      { label: "First seen", path: `${base}.first_seen_time` },
      { label: "Last seen", path: `${base}.last_seen_time` },
    ]).map((item) => timeItem(finding, item.label, item.path as string)),
  ];
}

/** The "Detection" group of one finding_info_list entry. */
function detectionGroupItems(finding: OcsfFinding, base: string): KvItem[] {
  const analyticTypeId = getByPath(finding, `${base}.analytic.type_id`);
  const stateId = getByPath(finding, `${base}.analytic.state_id`);

  if (getObject(finding, `${base}.analytic`) === undefined) {
    return [];
  }

  const items: KvItem[] = [
    { label: "Analytic name", path: `${base}.analytic.name` },
    ...presentItems(finding, [{ label: "Analytic ID", path: `${base}.analytic.uid` }]),
    {
      label: "Analytic type",
      value: (
        <Badge color="blue">
          {siblingCaption(
            ANALYTIC_TYPE_ID,
            getByPath(finding, `${base}.analytic.type`),
            analyticTypeId,
          )}
        </Badge>
      ),
      pathNote: `${base}.analytic.type`,
    },
    ...presentItems(finding, [
      { label: "Category", path: `${base}.analytic.category` },
      { label: "Algorithm", path: `${base}.analytic.algorithm` },
      { label: "Version", path: `${base}.analytic.version` },
    ]),
  ];

  if (getByPath(finding, `${base}.analytic.state`) !== undefined || stateId !== undefined) {
    items.push({
      label: "State",
      value: (
        <StatusIndicator type={stateId === 1 ? "success" : "stopped"}>
          {siblingCaption(
            ANALYTIC_STATE_ID,
            getByPath(finding, `${base}.analytic.state`),
            stateId,
          )}
        </StatusIndicator>
      ),
      pathNote: `${base}.analytic.state`,
    });
  }

  return [
    ...items,
    ...presentItems(finding, [{ label: "Description", path: `${base}.analytic.desc` }]),
  ];
}

/** The per-finding Attack table plus its kill-chain rows. */
function FindingAttacks({
  finding,
  base,
}: {
  finding: OcsfFinding;
  base: string;
}): React.JSX.Element | null {
  const attackIndices = rowIndices(finding, `${base}.attacks`);
  const killChainRows: KvItem[] = rowIndices(finding, `${base}.kill_chain`).map(
    (j, position) => {
      const phaseBase = indexPath(`${base}.kill_chain`, j);
      return {
        label: position === 0 ? "Kill chain" : "",
        value: siblingCaption(
          KILL_CHAIN_PHASE_ID,
          getByPath(finding, `${phaseBase}.phase`),
          getByPath(finding, `${phaseBase}.phase_id`),
        ),
        pathNote: `${phaseBase}.phase`,
      };
    },
  );

  if (attackIndices.length === 0 && killChainRows.length === 0) {
    return null;
  }

  return (
    <SpaceBetween size="s">
      <Box variant="h4">Attack</Box>
      {attackIndices.length > 0 && (
        <Table
          variant="embedded"
          wrapLines
          items={attackIndices}
          trackBy={(index) => String(index)}
          ariaLabels={{ tableLabel: "Attack tactics and techniques" }}
          columnDefinitions={[
            {
              id: "tactic",
              header: "Tactic",
              isRowHeader: true,
              cell: (index) => (
                <MitreCell
                  finding={finding}
                  basePath={`${indexPath(`${base}.attacks`, index)}.tactic`}
                />
              ),
            },
            {
              id: "technique",
              header: "Technique",
              cell: (index) => (
                <MitreCell
                  finding={finding}
                  basePath={`${indexPath(`${base}.attacks`, index)}.technique`}
                />
              ),
            },
            {
              id: "sub_technique",
              header: "Sub-technique",
              cell: (index) => (
                <MitreCell
                  finding={finding}
                  basePath={`${indexPath(`${base}.attacks`, index)}.sub_technique`}
                />
              ),
            },
            {
              id: "mitigation",
              header: "Mitigation",
              cell: (index) => (
                <MitreCell
                  finding={finding}
                  basePath={`${indexPath(`${base}.attacks`, index)}.mitigation`}
                />
              ),
            },
            {
              id: "version",
              header: "Version",
              cell: (index) => (
                <PathCell
                  finding={finding}
                  path={indexPath(`${base}.attacks`, index, "version")}
                />
              ),
            },
          ]}
        />
      )}
      {killChainRows.length > 0 && (
        <JsonPathKeyValues
          finding={finding}
          items={killChainRows}
          ariaLabel="Kill chain phases"
        />
      )}
    </SpaceBetween>
  );
}

/**
 * "Related events (Y)" for one finding_info_list entry. The DOUBLE index is
 * exactly where a wrong path is most likely, so every annotation here is built
 * with indexPath() from the parent's already-indexed base.
 */
function RelatedEvents({
  finding,
  base,
}: {
  finding: OcsfFinding;
  base: string;
}): React.JSX.Element | null {
  const eventsBase = `${base}.related_events`;
  const indices = rowIndices(finding, eventsBase);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Related events (${indices.length})`}>
      <SpaceBetween size="m">
        <Table
          variant="embedded"
          wrapLines
          items={indices}
          trackBy={(index) => String(index)}
          ariaLabels={{ tableLabel: "Related events" }}
          columnDefinitions={[
            {
              id: "title",
              header: "Title",
              isRowHeader: true,
              cell: (index) => (
                <PathCell finding={finding} path={indexPath(eventsBase, index, "title")} />
              ),
            },
            {
              id: "uid",
              header: "Event ID",
              cell: (index) => (
                <PathCell finding={finding} path={indexPath(eventsBase, index, "uid")} />
              ),
            },
            {
              id: "severity",
              header: "Severity",
              cell: (index) => (
                <PathCell
                  finding={finding}
                  path={indexPath(eventsBase, index, "severity")}
                >
                  <Badge
                    color={severityToBadgeColor(
                      getByPath(finding, indexPath(eventsBase, index, "severity_id")),
                    )}
                  >
                    {siblingCaption(
                      SEVERITY_ID,
                      getByPath(finding, indexPath(eventsBase, index, "severity")),
                      getByPath(finding, indexPath(eventsBase, index, "severity_id")),
                    )}
                  </Badge>
                </PathCell>
              ),
            },
            {
              id: "type",
              header: "Event type",
              cell: (index) => (
                <PathCell
                  finding={finding}
                  path={indexPath(eventsBase, index, "type_name")}
                  note={pathNoteOf(
                    indexPath(eventsBase, index, "type_name"),
                    indexPath(eventsBase, index, "type_uid"),
                  )}
                >
                  {`${formatValue(
                    getByPath(finding, indexPath(eventsBase, index, "type_name")),
                  )} (${formatValue(
                    getByPath(finding, indexPath(eventsBase, index, "type_uid")),
                  )})`}
                </PathCell>
              ),
            },
            {
              id: "count",
              header: "Count",
              cell: (index) => (
                <PathCell finding={finding} path={indexPath(eventsBase, index, "count")} />
              ),
            },
            {
              id: "created",
              header: "Created",
              cell: (index) => (
                <PathCell
                  finding={finding}
                  path={indexPath(eventsBase, index, "created_time")}
                >
                  {formatOcsfTime(
                    getByPath(finding, indexPath(eventsBase, index, "created_time")),
                  )}
                </PathCell>
              ),
            },
            {
              id: "first_seen",
              header: "First seen",
              cell: (index) => (
                <PathCell
                  finding={finding}
                  path={indexPath(eventsBase, index, "first_seen_time")}
                >
                  {formatOcsfTime(
                    getByPath(finding, indexPath(eventsBase, index, "first_seen_time")),
                  )}
                </PathCell>
              ),
            },
          ]}
        />

        {indices.map((index) => {
          const eventBase = indexPath(eventsBase, index);
          const observableIndices = rowIndices(finding, `${eventBase}.observables`);
          return (
            <ExpandableSection
              key={eventBase}
              variant="footer"
              headerText={`Event ${index + 1}: ${formatValue(
                getByPath(finding, `${eventBase}.uid`),
              )}`}
            >
              <SpaceBetween size="s">
                <JsonPathKeyValues
                  finding={finding}
                  items={[{ label: "Description", path: `${eventBase}.desc` }]}
                  ariaLabel={`Related event ${index + 1} description`}
                />
                {observableIndices.length > 0 && (
                  <Table
                    variant="embedded"
                    wrapLines
                    items={observableIndices}
                    trackBy={(observableIndex) => String(observableIndex)}
                    ariaLabels={{ tableLabel: "Related event observables" }}
                    columnDefinitions={[
                      {
                        id: "name",
                        header: "Attribute path",
                        isRowHeader: true,
                        cell: (observableIndex) => (
                          <PathCell
                            finding={finding}
                            path={indexPath(
                              `${eventBase}.observables`,
                              observableIndex,
                              "name",
                            )}
                          />
                        ),
                      },
                      {
                        id: "type",
                        header: "Kind",
                        cell: (observableIndex) => (
                          <PathCell
                            finding={finding}
                            path={indexPath(
                              `${eventBase}.observables`,
                              observableIndex,
                              "type",
                            )}
                          >
                            {siblingCaption(
                              OBSERVABLE_TYPE_ID,
                              getByPath(
                                finding,
                                indexPath(
                                  `${eventBase}.observables`,
                                  observableIndex,
                                  "type",
                                ),
                              ),
                              getByPath(
                                finding,
                                indexPath(
                                  `${eventBase}.observables`,
                                  observableIndex,
                                  "type_id",
                                ),
                              ),
                            )}
                          </PathCell>
                        ),
                      },
                      {
                        id: "value",
                        header: "Value",
                        cell: (observableIndex) => (
                          <PathCell
                            finding={finding}
                            path={indexPath(
                              `${eventBase}.observables`,
                              observableIndex,
                              "value",
                            )}
                          />
                        ),
                      },
                    ]}
                  />
                )}
              </SpaceBetween>
            </ExpandableSection>
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

/** The whole Findings tab: the roll-up table plus one detail block per entry. */
function FindingsTab({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const indices = rowIndices(finding, "finding_info_list");

  if (indices.length === 0) {
    return (
      <Box color="text-body-secondary" variant="p">
        This incident carries no finding_info_list entries, although OCSF marks
        the attribute required for class 2005.
      </Box>
    );
  }

  return (
    <SpaceBetween size="l">
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Findings rolled up into this incident" }}
        header={<Header variant="h3">Findings rolled up into this incident</Header>}
        columnDefinitions={[
          {
            id: "title",
            header: "Title",
            isRowHeader: true,
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath("finding_info_list", index, "title")}
              />
            ),
          },
          {
            id: "uid",
            header: "Finding ID",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath("finding_info_list", index, "uid")}
              />
            ),
          },
          {
            id: "detection",
            header: "Detection",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath("finding_info_list", index, "analytic.name")}
              />
            ),
          },
          {
            id: "analytic_type",
            header: "Analytic type",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath("finding_info_list", index, "analytic.type")}
              >
                <Badge color="blue">
                  {siblingCaption(
                    ANALYTIC_TYPE_ID,
                    getByPath(
                      finding,
                      indexPath("finding_info_list", index, "analytic.type"),
                    ),
                    getByPath(
                      finding,
                      indexPath("finding_info_list", index, "analytic.type_id"),
                    ),
                  )}
                </Badge>
              </PathCell>
            ),
          },
          {
            id: "first_seen",
            header: "First seen",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath("finding_info_list", index, "first_seen_time")}
              >
                {formatOcsfTime(
                  getByPath(
                    finding,
                    indexPath("finding_info_list", index, "first_seen_time"),
                  ),
                )}
              </PathCell>
            ),
          },
          {
            id: "last_seen",
            header: "Last seen",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath("finding_info_list", index, "last_seen_time")}
              >
                {formatOcsfTime(
                  getByPath(
                    finding,
                    indexPath("finding_info_list", index, "last_seen_time"),
                  ),
                )}
              </PathCell>
            ),
          },
          {
            id: "events",
            header: "Events",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath("finding_info_list", index, "related_events_count")}
              />
            ),
          },
        ]}
      />

      {indices.map((index) => {
        const base = indexPath("finding_info_list", index);
        return (
          <ExpandableSection
            key={base}
            variant="container"
            defaultExpanded={index === 0}
            headerText={`${index + 1}. ${formatValue(getByPath(finding, `${base}.title`))}`}
          >
            <SpaceBetween size="l">
              <JsonPathKeyValueGroups
                finding={finding}
                groups={[
                  { title: "Finding", items: findingGroupItems(finding, base) },
                  { title: "Detection", items: detectionGroupItems(finding, base) },
                ]}
                columns={2}
                ariaLabel={`Finding ${index + 1} detail`}
              />
              <FindingAttacks finding={finding} base={base} />
              <RelatedEvents finding={finding} base={base} />
            </SpaceBetween>
          </ExpandableSection>
        );
      })}
    </SpaceBetween>
  );
}

// ---- The DERIVED Resources tab -------------------------------------------

/** One derived resource row: where it came from, and what it is. */
interface DerivedObservable {
  /** The path the observable was collected from — annotated on every cell. */
  basePath: string;
  /** Dedup key: (type_id, value). */
  key: string;
}

/**
 * Class 2005 defines NO `resources[]` array, so the Resources view is derived
 * from `observables[]` plus every
 * `finding_info_list[a].related_events[b].observables[c]`, deduplicated by
 * (type_id, value) (rules.json 2005 rule 4). The tool must never invent a
 * `resources` path for a 2005 finding, so each row carries the observable path
 * it was genuinely read from.
 */
function derivedObservables(finding: OcsfFinding): DerivedObservable[] {
  const seen = new Set<string>();
  const rows: DerivedObservable[] = [];

  const collect = (basePath: string): void => {
    const key = `${formatValue(getByPath(finding, `${basePath}.type_id`))}|${formatValue(
      getByPath(finding, `${basePath}.value`),
    )}`;
    if (seen.has(key)) {
      return;
    }
    seen.add(key);
    rows.push({ basePath, key });
  };

  for (const index of rowIndices(finding, "observables")) {
    collect(indexPath("observables", index));
  }

  for (const findingIndex of rowIndices(finding, "finding_info_list")) {
    const eventsBase = `${indexPath("finding_info_list", findingIndex)}.related_events`;
    for (const eventIndex of rowIndices(finding, eventsBase)) {
      const observablesBase = `${indexPath(eventsBase, eventIndex)}.observables`;
      for (const observableIndex of rowIndices(finding, observablesBase)) {
        collect(indexPath(observablesBase, observableIndex));
      }
    }
  }

  return rows;
}

/** The "class 2005 has no resources[]" callout. Shown wherever resources are. */
function DerivedResourcesCallout(): React.JSX.Element {
  return (
    <Alert type="info" header="Derived view: this class has no resources array">
      OCSF class 2005 (Incident Finding) defines no `resources` attribute. The
      rows below are derived from `observables[]` and from every
      `finding_info_list[a].related_events[b].observables[c]`, deduplicated by
      (type_id, value). Each row is annotated with the observable path it was
      actually read from.
    </Alert>
  );
}

function DerivedResourcesTable({
  finding,
  essentialOnly,
}: {
  finding: OcsfFinding;
  essentialOnly: boolean;
}): React.JSX.Element {
  const rows = derivedObservables(finding);

  if (rows.length === 0) {
    return (
      <Box color="text-body-secondary" variant="p">
        This incident carries no observables, so no affected resources can be
        derived. Class 2005 defines no `resources` attribute.
      </Box>
    );
  }

  const resourceColumn = {
    id: "resource",
    header: "Resource",
    isRowHeader: true,
    cell: (row: DerivedObservable) => (
      <PathCell finding={finding} path={`${row.basePath}.value`} />
    ),
  };
  const kindColumn = {
    id: "kind",
    header: "Kind",
    cell: (row: DerivedObservable) => (
      <PathCell finding={finding} path={`${row.basePath}.type`}>
        {siblingCaption(
          OBSERVABLE_TYPE_ID,
          getByPath(finding, `${row.basePath}.type`),
          getByPath(finding, `${row.basePath}.type_id`),
        )}
      </PathCell>
    ),
  };
  const attributeColumn = {
    id: "attribute",
    header: "Attribute path",
    cell: (row: DerivedObservable) => (
      // The VALUE here is itself an OCSF attribute path (the observable's own
      // `name`). It is not this cell's JSON path — that is the annotation.
      <PathCell finding={finding} path={`${row.basePath}.name`}>
        <Box variant="awsui-inline-code">
          {formatValue(getByPath(finding, `${row.basePath}.name`))}
        </Box>
      </PathCell>
    ),
  };
  const sourceColumn = {
    id: "source",
    header: "Source",
    cell: (row: DerivedObservable) => (
      <PathCell
        finding={finding}
        path={row.basePath}
        note="Observable path this row was derived from"
      >
        <Box variant="awsui-inline-code">{row.basePath}</Box>
      </PathCell>
    ),
  };

  return (
    <Table
      variant="embedded"
      wrapLines
      items={rows}
      trackBy={(row) => row.key}
      ariaLabels={{ tableLabel: "Resources derived from observables" }}
      columnDefinitions={
        essentialOnly
          ? [resourceColumn, kindColumn]
          : [resourceColumn, kindColumn, attributeColumn, sourceColumn]
      }
    />
  );
}

// ---- Header (rules.json rule 2, over the 2005 paths) --------------------

function IncidentHeader({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const titlePath = firstResolvingPath(finding, "finding_info_list[0].title", "message");
  const detectionLine = `First detected on ${formatOcsfDate(
    getByPath(finding, "start_time"),
  )}. Last updated on ${formatOcsfDate(getByPath(finding, "end_time"))}.`;

  return (
    <SpaceBetween size="s">
      <Header
        variant="h1"
        description={
          <Box color="text-body-secondary" fontSize="body-s">
            {formatClassTitle(finding.class_uid)}
          </Box>
        }
      >
        <span className="ocsf-anchor">
          <JsonPath path={titlePath} />
          {formatValue(getByPath(finding, titlePath))}
        </span>
      </Header>

      <div className="ocsf-anchor">
        <JsonPath path="severity, status, is_suspected_breach, start_time, end_time" />
        <SpaceBetween size="xs" direction="horizontal" alignItems="center">
          <Badge color={severityToBadgeColor(finding.severity_id)}>
            {siblingCaption(SEVERITY_ID, finding.severity, finding.severity_id)}
          </Badge>
          <StatusIndicator type={incidentStatusToIndicatorType(finding.status_id)}>
            {siblingCaption(INCIDENT_STATUS_ID, finding.status, finding.status_id)}
          </StatusIndicator>
          {finding.is_suspected_breach === true && (
            <Badge color="severity-critical">Suspected breach</Badge>
          )}
          <Box color="text-body-secondary" fontSize="body-s">
            {detectionLine}
          </Box>
        </SpaceBetween>
      </div>

      <div className="ocsf-anchor">
        <JsonPath path="desc" />
        <Box variant="p">{formatValue(getByPath(finding, "desc"))}</Box>
      </div>
    </SpaceBetween>
  );
}

// ---- Raw JSON -----------------------------------------------------------

function RawJson({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const json = stringifyFinding(finding);
  return (
    <Container
      header={
        <Header
          variant="h3"
          actions={
            <CopyToClipboard
              variant="button"
              copyButtonText="Copy JSON"
              textToCopy={json}
              copySuccessText="Finding JSON copied to clipboard"
              copyErrorText="Could not copy the finding JSON"
            />
          }
        >
          JSON data
        </Header>
      }
    >
      <div className="ocsf-pre-wrap">
        <Box variant="pre" fontSize="body-s">
          {json}
        </Box>
      </div>
    </Container>
  );
}

// ---- Section wrapper ----------------------------------------------------

function Section({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <SpaceBetween size="s">
      <Box variant="h3">{title}</Box>
      {children}
    </SpaceBetween>
  );
}

// ---- The panel ----------------------------------------------------------

export const IncidentFindingPanel: React.FC<FindingPanelProps> = ({ finding }) => {
  const [activeTabId, setActiveTabId] = useState<string>(OVERVIEW_TAB_ID);
  const [showJson, setShowJson] = useState<boolean>(false);

  const findingCount = countAt(finding, "finding_info_list");
  const resourceCount = derivedObservables(finding).length;
  const vendorItems = vendorAttributeItems(finding);
  const categoryTabName = getCategoryTabName(finding.class_uid) ?? "Findings";

  const overviewContent = (
    <SpaceBetween size="l">
      {/* rule 4: metadata block, in the mandated order, over the 2005 paths. */}
      <JsonPathKeyValues
        finding={finding}
        items={metadataHeadItems(finding)}
        ariaLabel="Incident metadata"
      />

      <ExpandableSection headerText="View more" variant="footer">
        <SpaceBetween size="m">
          <JsonPathKeyValues
            finding={finding}
            items={metadataExtendedItems(finding)}
            ariaLabel="Extended incident metadata"
          />
          {vendorItems.length > 0 && (
            <ExpandableSection headerText="Vendor attributes" defaultExpanded>
              <JsonPathKeyValues finding={finding} items={vendorItems} />
            </ExpandableSection>
          )}
        </SpaceBetween>
      </ExpandableSection>

      {/* rule 4: the class-specific section. */}
      <Section title="Incident">
        <SpaceBetween size="s">
          <IncidentSection finding={finding} />
          <Box textAlign="center">
            <Link onFollow={() => setActiveTabId(CATEGORY_TAB_ID)}>
              View details
            </Link>
          </Box>
        </SpaceBetween>
      </Section>

      <AnalystNotes finding={finding} />

      {/* rule 4: then Resources — derived, for this class. */}
      <Section title="Resources">
        <SpaceBetween size="s">
          <DerivedResourcesCallout />
          <DerivedResourcesTable finding={finding} essentialOnly />
          {resourceCount > 0 && (
            <Box textAlign="center">
              <Link onFollow={() => setActiveTabId(RESOURCES_TAB_ID)}>
                View details
              </Link>
            </Box>
          )}
        </SpaceBetween>
      </Section>
    </SpaceBetween>
  );

  return (
    <SpaceBetween size="l">
      <Box textAlign="right">
        <Toggle checked={showJson} onChange={(event) => setShowJson(event.detail.checked)}>
          Show JSON
        </Toggle>
      </Box>

      <IncidentHeader finding={finding} />

      <Tabs
        activeTabId={activeTabId}
        onChange={(event) => setActiveTabId(event.detail.activeTabId)}
        tabs={[
          { id: OVERVIEW_TAB_ID, label: "Overview", content: overviewContent },
          {
            id: CATEGORY_TAB_ID,
            label: `${categoryTabName} (${findingCount})`,
            content: <FindingsTab finding={finding} />,
          },
          {
            id: RESOURCES_TAB_ID,
            label: `Resources (${resourceCount})`,
            content: (
              <SpaceBetween size="m">
                <DerivedResourcesCallout />
                <DerivedResourcesTable finding={finding} essentialOnly={false} />
              </SpaceBetween>
            ),
          },
        ]}
      />

      {showJson && <RawJson finding={finding} />}
    </SpaceBetween>
  );
};

