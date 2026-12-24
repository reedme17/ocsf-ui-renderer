// ---------------------------------------------------------------------------
// OCSF class 2008 — IAM Analysis Finding.
// Security Hub product-view bucket: IAM analysis (extends Posture management).
//
// Tabs (reference/rules.json, class 2008): Overview + "Access Analysis" +
// Resources. This class has by far the deepest class-specific payload in the
// Findings category: four independent top-level carriers sit behind an
// at_least_one constraint, and one of them is four levels deep —
//   permission_analysis_results[i]
//     .service_privilege_analysis_list[j]
//       .privilege_attack_info_list[k]
//         .privilege_info_list[m]
// so the class tab is where the detail lives and the Overview section is a
// summary that links into it.
//
// Overview > "Access analysis" field order is normative (rules.json 2008 rule 1):
//   Analyzed identity -> Identity type -> MFA -> Identity risk -> Account ->
//   Access type -> Access level -> External accessors (X) ->
//   Granted privileges (X) -> Conditions (X) -> Additional restrictions (X) ->
//   Privilege usage -> Identity activity -> "View details"
//
// Access Analysis tab has 4 sections (rules.json 2008 rule 2), each individually
// conditional so no section ever renders as an empty shell:
//   1. External access      (access_analysis_result — a SINGLE object)
//   2. Permission analysis  (permission_analysis_results — an ARRAY)
//   3. Identity activity    (identity_activity_metrics — a SINGLE object)
//   4. Accessible applications (applications — an ARRAY)
//
// THREE DISCIPLINES THIS PANEL ENFORCES, all of them rules.json requirements:
//
//  * The SUBJECT vs the ACCESSORS. `user` is the identity being analysed;
//    `access_analysis_result.accessors[]` are the identities granted access TO
//    it. They are never merged, and the Overview labels say which is which.
//
//  * ABSENCE IS A SIGNAL. Three attributes are meaningful by being missing and
//    each gets an explicit rendering rather than a blank or a "-":
//      - empty/absent condition_keys  -> error "Unconditional ..."
//      - a fully-unused service with no last_used_time -> error "Never used",
//        annotated with `all_privileges_unused` (the attribute that is actually
//        present and read), not with the absent timestamp
//      - absent password_last_used_time -> "Not applicable ...", annotated
//        "<path> (attribute not present)" so the annotation never claims a path
//        that resolves
//
//  * TWO CLASS-DISTINCTIVE ENUMS with holes in them. `additional_restrictions[]
//    .status_id` has ONLY 1/2/3 — no 0 Unknown and no 99 Other — so an
//    unrecognised value renders as the raw number rather than "Unknown".
//    `resources[].role_id` likewise has only 1-4. Both are declared locally
//    because src/ocsf/enums.ts is owned by the core agent.
//
// Everything else — header, the mandated metadata block, Remediation, the
// Overview Resources summary, "Show JSON" — is inherited from FindingLayout.
// ---------------------------------------------------------------------------

import type * as React from "react";

import Badge, { type BadgeProps } from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import Link from "@cloudscape-design/components/link";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator, {
  type StatusIndicatorProps,
} from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";

import { CATEGORY_TAB_ID, FindingLayout } from "@/components/FindingLayout";
import {
  JsonPath,
  JsonPathKeyValues,
  type KvItem,
} from "@/components/JsonPathKeyValue";
import { siblingCaption, RISK_LEVEL_ID, type OcsfEnumMap } from "@/ocsf/enums";
import {
  ageInDays,
  countAt,
  formatOcsfTime,
  formatValue,
  getArray,
  getByPath,
  getNumber,
  indexPath,
} from "@/ocsf/paths";
import type { FindingPanelProps, OcsfFinding } from "@/types";

// ---- Local enum maps ------------------------------------------------------
// Declared here, not in src/ocsf/enums.ts, because that file belongs to the
// core contract and is edited by another agent.

/** `user.type_id` / `accessors[].type_id`. */
const USER_TYPE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "User",
  2: "Admin",
  3: "System",
  4: "Service",
  99: "Other",
};

/**
 * `account.type_id`. A DIFFERENT enum from `user.type_id` even though both
 * siblings are spelled `type` — an account is a cloud tenancy, not a principal.
 * Conflating the two would caption `account.type_id: 10` as "Other (10)".
 */
const ACCOUNT_TYPE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "LDAP Account",
  2: "Windows Account",
  3: "AWS IAM User",
  4: "AWS IAM Role",
  5: "GCP Account",
  6: "Azure AD Account",
  7: "Mac OS Account",
  8: "Apple Account",
  9: "Linux Account",
  10: "AWS Account",
  99: "Other",
};

/**
 * `access_analysis_result.additional_restrictions[].status_id`.
 * CLASS-DISTINCTIVE: only 1/2/3 exist — there is deliberately NO 0 Unknown and
 * NO 99 Other member, so anything else must surface as the raw value.
 */
const RESTRICTION_STATUS_ID: OcsfEnumMap = {
  1: "Applicable",
  2: "Inapplicable",
  3: "Evaluation Error",
};

/** The deepest-nested enum in the class: `privilege_info_list[].type_id`. */
const PRIVILEGE_TYPE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Read",
  2: "Write",
  3: "Execute",
  99: "Other",
};

/** `resources[].role_id`. Also has no 0 and no 99 member. */
const RESOURCE_ROLE_ID: OcsfEnumMap = {
  1: "Target",
  2: "Actor",
  3: "Affected",
  4: "Related",
};

/** `resources[].criticality_id`. Note 4 is "Very High", NOT "Critical". */
const CRITICALITY_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Very High",
  99: "Other",
};

/** Days beyond which a dormant identity or credential is called out. */
const DORMANCY_WARNING_DAYS = 90;

// ---- Small pure helpers ---------------------------------------------------

/** "programmatic_credentials" -> "Programmatic credentials". */
function humanizeKey(key: string): string {
  const spaced = key.split("_").join(" ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/**
 * Badge colour for `risk_level_id`. That enum starts at 0 = Info and has no
 * Unknown member, so it deliberately does NOT match severity_id.
 */
function riskBadgeColor(riskLevelId: unknown): BadgeProps["color"] {
  switch (riskLevelId) {
    case 4:
      return "severity-critical";
    case 3:
      return "severity-high";
    case 2:
      return "severity-medium";
    case 1:
      return "severity-low";
    case 0:
      return "severity-neutral";
    default:
      return "grey";
  }
}

/** Badge colour for `criticality_id` (4 = Very High). */
function criticalityBadgeColor(criticalityId: unknown): BadgeProps["color"] {
  switch (criticalityId) {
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

/** Badge colour for `resources[].role_id` — Actor and Affected are the loud ones. */
function resourceRoleBadgeColor(roleId: unknown): BadgeProps["color"] {
  switch (roleId) {
    case 1: // Target — the resource under analysis
      return "blue";
    case 2: // Actor — who reaches in
      return "red";
    case 3: // Affected — what is exposed as a consequence
      return "severity-high";
    default:
      return "grey";
  }
}

/**
 * `access_analysis_result.access_type` is FREE TEXT with no *_id sibling, so it
 * is rendered verbatim and only the colour is inferred (rules.json 2008 rule 1).
 */
function accessTypeBadgeColor(accessType: unknown): BadgeProps["color"] {
  if (typeof accessType !== "string") {
    return "grey";
  }
  return accessType.includes("Public") || accessType.includes("Cross-Account")
    ? "severity-high"
    : "grey";
}

/** `access_analysis_result.access_level` is FREE TEXT too; "Admin" is the alarm. */
function accessLevelBadgeColor(accessLevel: unknown): BadgeProps["color"] {
  return typeof accessLevel === "string" && accessLevel.includes("Admin")
    ? "severity-critical"
    : "grey";
}

/** Percentage of analysed privileges that went unused, or null when uncomputable. */
function unusedPercent(analyzed: number | undefined, unused: number | undefined): number | null {
  if (analyzed === undefined || unused === undefined || analyzed <= 0) {
    return null;
  }
  return Math.round((unused / analyzed) * 100);
}

/** Badge colour for an unused-privilege ratio: 90%+ is policy bloat worth shouting about. */
function unusedBadgeColor(percent: number | null): BadgeProps["color"] {
  if (percent === null) {
    return "grey";
  }
  if (percent >= 90) {
    return "severity-high";
  }
  return percent >= 50 ? "severity-medium" : "grey";
}

/** Indices of the elements at `basePath` — the item list for a nested Table. */
function rowIndices(finding: OcsfFinding, basePath: string): number[] {
  return getArray(finding, basePath).map((_element, index) => index);
}

/**
 * Keep only the candidate rows whose `path` actually resolves. rules.json asks
 * for a long tail of optional attributes; filtering here means a row is never
 * annotated with a path that resolves to nothing.
 */
function presentItems(finding: OcsfFinding, candidates: readonly KvItem[]): KvItem[] {
  return candidates.filter(
    (item) => item.path === undefined || getByPath(finding, item.path) !== undefined,
  );
}

/** Annotation text for a row that exists BECAUSE an attribute is missing. */
function absentNote(path: string): string {
  return `${path} (attribute not present)`;
}

// ---- Path-annotated primitives -------------------------------------------

/**
 * A value with its JSON path beneath it and NO label — the shape a Table cell
 * needs, and the shape a composite KeyValuePairs value needs when it stacks
 * several independently-sourced values under one label.
 *
 * `note` overrides the annotation text for the derived cases; everything else
 * shows the path it was read through.
 */
function PathValue({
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

/** A raw JSON sub-document (a policy document, a resource's `data`) plus its path. */
function PathPre({ finding, path }: { finding: OcsfFinding; path: string }): React.JSX.Element {
  const value = getByPath(finding, path);
  let text: string;
  try {
    text = JSON.stringify(value, null, 2) ?? formatValue(value);
  } catch {
    text = formatValue(value);
  }
  return (
    <SpaceBetween size="xxxs">
      <div className="ocsf-pre-wrap">
        <Box variant="pre" fontSize="body-s">
          {text}
        </Box>
      </div>
      <JsonPath path={path} />
    </SpaceBetween>
  );
}

// ---- Enum sibling renderers ----------------------------------------------

/** An enum sibling pair (`x` + `x_id`) as a Badge of the caller's colour. */
function enumBadge(
  finding: OcsfFinding,
  map: OcsfEnumMap,
  stringPath: string,
  idPath: string,
  color: (id: unknown) => BadgeProps["color"],
): React.JSX.Element {
  const id = getByPath(finding, idPath);
  return (
    <Badge color={color(id)}>
      {siblingCaption(map, getByPath(finding, stringPath), id)}
    </Badge>
  );
}

/** The annotation for an enum sibling pair names BOTH attributes it read. */
function siblingNote(stringPath: string, idPath: string): string {
  return `${stringPath} / ${idPath}`;
}

/**
 * `additional_restrictions[].status_id` as a StatusIndicator, with the
 * consequence spelled out — a restriction that does not apply is the opposite
 * of reassuring, so "Inapplicable" reads as an error, not as neutral info.
 *
 * The enum has ONLY 1/2/3. An unrecognised value is shown as the raw number
 * rather than being mislabelled "Unknown" (rules.json 2008 rule 1).
 */
function restrictionStatusIndicator(
  finding: OcsfFinding,
  statusPath: string,
  statusIdPath: string,
): React.JSX.Element {
  const id = getByPath(finding, statusIdPath);
  const captions: Record<number, { type: StatusIndicatorProps["type"]; text: string }> = {
    1: { type: "success", text: "Enforced" },
    2: { type: "error", text: "Not enforced - does not protect this resource" },
    3: { type: "warning", text: "Could not be evaluated" },
  };
  const known = typeof id === "number" ? captions[id] : undefined;
  if (known) {
    return <StatusIndicator type={known.type}>{known.text}</StatusIndicator>;
  }
  return (
    <StatusIndicator type="info">
      {siblingCaption(RESTRICTION_STATUS_ID, getByPath(finding, statusPath), id)}
    </StatusIndicator>
  );
}

/** A boolean attribute as a success/error StatusIndicator. */
function booleanIndicator(
  finding: OcsfFinding,
  path: string,
  trueText: string,
  falseText: string,
): React.JSX.Element {
  const value = getByPath(finding, path);
  return value === true ? (
    <StatusIndicator type="success">{trueText}</StatusIndicator>
  ) : (
    <StatusIndicator type="error">{falseText}</StatusIndicator>
  );
}

/**
 * MFA on the analysed identity. Missing MFA is an error for a HUMAN principal
 * (user.type_id 1 User / 2 Admin) but expected for a service principal such as
 * a role, so the two cases must not read the same (rules.json 2008 rule 1).
 */
function mfaIndicator(finding: OcsfFinding): React.JSX.Element {
  const hasMfa = getByPath(finding, "user.has_mfa");
  if (hasMfa === true) {
    return <StatusIndicator type="success">Enabled</StatusIndicator>;
  }
  const typeId = getByPath(finding, "user.type_id");
  const isHuman = typeId === 1 || typeId === 2;
  return isHuman ? (
    <StatusIndicator type="error">Not enabled</StatusIndicator>
  ) : (
    <StatusIndicator type="info">
      Not enabled (not applicable to a service principal)
    </StatusIndicator>
  );
}

/**
 * A timestamp plus a DERIVED dormancy read-out. The annotation names the
 * timestamp attribute; the dormancy line says out loud that it is calculated,
 * so the two can never be confused for one another.
 */
function DormancyValue({
  finding,
  path,
}: {
  finding: OcsfFinding;
  path: string;
}): React.JSX.Element {
  const raw = getByPath(finding, path);
  const days = ageInDays(raw);
  return (
    <SpaceBetween size="xxxs">
      <Box>{formatOcsfTime(raw)}</Box>
      {days !== null && (
        <StatusIndicator type={days > DORMANCY_WARNING_DAYS ? "warning" : "success"}>
          {days === 0 ? "Used today (derived)" : `Dormant for ${days} days (derived)`}
        </StatusIndicator>
      )}
    </SpaceBetween>
  );
}

// ===========================================================================
// OVERVIEW — the "Access analysis" section (rules.json 2008 rule 1)
// ===========================================================================

// ---- Analyzed identity ---------------------------------------------------

/**
 * The SUBJECT of the analysis. Labelled "Analyzed identity" and deliberately
 * kept apart from the accessors below: conflating the principal being analysed
 * with the principals granted access to it would invert the finding's meaning.
 */
function analyzedIdentityItems(finding: OcsfFinding): KvItem[] {
  return presentItems(finding, [
    {
      label: "Analyzed identity",
      value: (
        <SpaceBetween size="xs">
          <PathValue finding={finding} path="user.name">
            <Box fontWeight="bold">{formatValue(getByPath(finding, "user.name"))}</Box>
          </PathValue>
          <PathValue finding={finding} path="user.uid" />
        </SpaceBetween>
      ),
    },
    {
      label: "Identity type",
      value: enumBadge(finding, USER_TYPE_ID, "user.type", "user.type_id", () => "grey"),
      pathNote: siblingNote("user.type", "user.type_id"),
    },
    { label: "MFA", value: mfaIndicator(finding), pathNote: "user.has_mfa" },
    {
      label: "Identity risk",
      value: (
        <SpaceBetween size="xs" direction="horizontal" alignItems="center">
          {enumBadge(
            finding,
            RISK_LEVEL_ID,
            "user.risk_level",
            "user.risk_level_id",
            riskBadgeColor,
          )}
          <Box>{formatValue(getByPath(finding, "user.risk_score"))}</Box>
        </SpaceBetween>
      ),
      pathNote: `${siblingNote("user.risk_level", "user.risk_level_id")}, user.risk_score`,
    },
    { label: "Account", path: "user.account.uid" },
  ]);
}

// ---- Access type / level -------------------------------------------------

/**
 * Both attributes are FREE TEXT with no *_id sibling — the schema gives examples
 * ("Cross-Account", "Public", "Admin") but no enum, so they are rendered
 * verbatim and never translated.
 */
function accessShapeItems(finding: OcsfFinding): KvItem[] {
  return presentItems(finding, [
    {
      label: "Access type",
      value: (
        <Badge
          color={accessTypeBadgeColor(getByPath(finding, "access_analysis_result.access_type"))}
        >
          {formatValue(getByPath(finding, "access_analysis_result.access_type"))}
        </Badge>
      ),
      pathNote: "access_analysis_result.access_type",
    },
    {
      label: "Access level",
      value: (
        <Badge
          color={accessLevelBadgeColor(
            getByPath(finding, "access_analysis_result.access_level"),
          )}
        >
          {formatValue(getByPath(finding, "access_analysis_result.access_level"))}
        </Badge>
      ),
      pathNote: "access_analysis_result.access_level",
    },
  ]);
}

// ---- External accessors --------------------------------------------------

const ACCESSORS_PATH = "access_analysis_result.accessors";

/** One accessor's rows, all paths built with indexPath so they cannot drift. */
function accessorItems(finding: OcsfFinding, index: number): KvItem[] {
  const p = (child: string): string => indexPath(ACCESSORS_PATH, index, child);
  return presentItems(finding, [
    {
      label: "Account",
      value: (
        <SpaceBetween size="xs" direction="horizontal" alignItems="center">
          <Box>{formatValue(getByPath(finding, p("account.uid")))}</Box>
          {enumBadge(
            finding,
            ACCOUNT_TYPE_ID,
            p("account.type"),
            p("account.type_id"),
            () => "grey",
          )}
        </SpaceBetween>
      ),
      pathNote: `${p("account.uid")}, ${siblingNote(p("account.type"), p("account.type_id"))}`,
    },
    {
      label: "Type",
      value: enumBadge(finding, USER_TYPE_ID, p("type"), p("type_id"), () => "grey"),
      pathNote: siblingNote(p("type"), p("type_id")),
    },
    { label: "UID", path: p("uid") },
    { label: "Domain", path: p("domain") },
  ]);
}

function ExternalAccessors({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, ACCESSORS_PATH);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`External accessors (${indices.length})`} defaultExpanded>
      <SpaceBetween size="m">
        {indices.map((index) => (
          <SpaceBetween size="xs" key={indexPath(ACCESSORS_PATH, index)}>
            <PathValue finding={finding} path={indexPath(ACCESSORS_PATH, index, "name")}>
              <Box fontWeight="bold">
                {formatValue(getByPath(finding, indexPath(ACCESSORS_PATH, index, "name")))}
              </Box>
            </PathValue>
            <JsonPathKeyValues
              finding={finding}
              items={accessorItems(finding, index)}
              columns={2}
              ariaLabel={`External accessor ${index + 1}`}
            />
          </SpaceBetween>
        ))}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- Granted privileges --------------------------------------------------

/**
 * A plain `string_t[]` of privileges, one inline-code chip per element, each
 * carrying its own indexed path so a reader can point at any single action.
 */
function GrantedPrivileges({
  finding,
  basePath,
}: {
  finding: OcsfFinding;
  basePath: string;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Granted privileges (${indices.length})`}>
      <SpaceBetween size="xs">
        {indices.map((index) => (
          <PathValue
            key={indexPath(basePath, index)}
            finding={finding}
            path={indexPath(basePath, index)}
          >
            <Box variant="awsui-inline-code">
              {formatValue(getByPath(finding, indexPath(basePath, index)))}
            </Box>
          </PathValue>
        ))}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- Condition keys ------------------------------------------------------

/**
 * `condition_keys` is the one attribute whose EMPTINESS is the finding. An
 * unconditional grant — no sts:ExternalId, no aws:SourceIp, no MFA requirement —
 * must be shouted, not hidden, so this never collapses to nothing
 * (rules.json 2008 rule 1).
 */
function ConditionKeys({
  finding,
  basePath,
}: {
  finding: OcsfFinding;
  basePath: string;
}): React.JSX.Element {
  const indices = rowIndices(finding, basePath);

  if (indices.length === 0) {
    return (
      <SpaceBetween size="xxxs">
        <StatusIndicator type="error">
          Unconditional - no condition keys constrain this access
        </StatusIndicator>
        <JsonPath path={basePath} />
      </SpaceBetween>
    );
  }

  return (
    <ExpandableSection headerText={`Conditions (${indices.length})`}>
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Condition keys" }}
        columnDefinitions={[
          {
            id: "name",
            header: "Condition key",
            isRowHeader: true,
            cell: (index) => (
              <PathValue finding={finding} path={indexPath(basePath, index, "name")} />
            ),
          },
          {
            id: "value",
            header: "Value",
            cell: (index) => (
              <PathValue finding={finding} path={indexPath(basePath, index, "value")} />
            ),
          },
        ]}
      />
    </ExpandableSection>
  );
}

// ---- Additional restrictions --------------------------------------------

const RESTRICTIONS_PATH = "access_analysis_result.additional_restrictions";

/**
 * The organization-level guardrails (RCPs / SCPs) that a reviewer would assume
 * are containing the access. Whether each one actually bites is the point, so
 * the status row is never omitted.
 */
function restrictionItems(finding: OcsfFinding, index: number): KvItem[] {
  const p = (child: string): string => indexPath(RESTRICTIONS_PATH, index, child);
  return presentItems(finding, [
    { label: "Policy type", path: p("policy.type") },
    { label: "Policy ID", path: p("policy.uid") },
    {
      label: "Applied",
      value: booleanIndicator(finding, p("policy.is_applied"), "Applied", "Not applied"),
      pathNote: p("policy.is_applied"),
    },
    {
      label: "Restriction status",
      value: restrictionStatusIndicator(finding, p("status"), p("status_id")),
      pathNote: siblingNote(p("status"), p("status_id")),
    },
  ]);
}

function AdditionalRestrictions({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, RESTRICTIONS_PATH);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Additional restrictions (${indices.length})`}>
      <SpaceBetween size="m">
        {indices.map((index) => (
          <SpaceBetween size="xs" key={indexPath(RESTRICTIONS_PATH, index)}>
            <PathValue
              finding={finding}
              path={indexPath(RESTRICTIONS_PATH, index, "policy.name")}
            >
              <Box fontWeight="bold">
                {formatValue(
                  getByPath(finding, indexPath(RESTRICTIONS_PATH, index, "policy.name")),
                )}
              </Box>
            </PathValue>
            <JsonPathKeyValues
              finding={finding}
              items={restrictionItems(finding, index)}
              columns={2}
              ariaLabel={`Additional restriction ${index + 1}`}
            />
          </SpaceBetween>
        ))}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- Privilege usage stat row -------------------------------------------

/**
 * The headline numbers, read from permission_analysis_results[0]. The unused
 * ratio is DERIVED, so its annotation names both source attributes rather than
 * pretending a single path produced it.
 */
function privilegeUsageItems(finding: OcsfFinding, basePath: string): KvItem[] {
  const analyzedPath = `${basePath}.analyzed_privileges_count`;
  const unusedPath = `${basePath}.unused_privileges_count`;
  const analyzed = getNumber(finding, analyzedPath);
  const unused = getNumber(finding, unusedPath);
  const percent = unusedPercent(analyzed, unused);
  const attacks = getNumber(finding, `${basePath}.total_potential_attacks_count`);

  return presentItems(finding, [
    { label: "Analyzed privileges", path: analyzedPath },
    {
      label: "Unused privileges",
      value: (
        <Badge color={unusedBadgeColor(percent)}>
          {percent === null
            ? formatValue(unused)
            : `${formatValue(unused)} (${percent}%)`}
        </Badge>
      ),
      pathNote:
        percent === null
          ? unusedPath
          : `${unusedPath}, percentage calculated against ${analyzedPath}`,
    },
    { label: "Unused services", path: `${basePath}.unused_services_count` },
    {
      label: "Potential attacks",
      value: (
        <Badge color={attacks !== undefined && attacks > 0 ? "severity-high" : "grey"}>
          {formatValue(attacks)}
        </Badge>
      ),
      pathNote: `${basePath}.total_potential_attacks_count`,
    },
  ]);
}

// ---- Identity activity (Overview summary) -------------------------------

/**
 * Last activity and last authentication are DISTINCT concepts in this schema —
 * `last_seen_time` covers every kind of activity while
 * `last_authentication_time` covers successful authentications only — so they
 * get two rows and are never collapsed into one (rules.json 2008 rule 1).
 */
function identityActivitySummaryItems(finding: OcsfFinding): KvItem[] {
  return presentItems(finding, [
    {
      label: "Last activity (all activity)",
      value: <DormancyValue finding={finding} path="identity_activity_metrics.last_seen_time" />,
      pathNote: "identity_activity_metrics.last_seen_time",
    },
    {
      label: "Last authentication",
      value: (
        <DormancyValue
          finding={finding}
          path="identity_activity_metrics.last_authentication_time"
        />
      ),
      pathNote: "identity_activity_metrics.last_authentication_time",
    },
  ]);
}

// ---- The Overview section ------------------------------------------------

function AccessAnalysisSection({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const identityItems = analyzedIdentityItems(finding);
  const shapeItems = accessShapeItems(finding);
  const hasAccessAnalysis = getByPath(finding, "access_analysis_result") !== undefined;
  const firstPermissionPath = indexPath("permission_analysis_results", 0);
  const hasPermissionAnalysis = getByPath(finding, firstPermissionPath) !== undefined;
  const activityItems = identityActivitySummaryItems(finding);

  return (
    <SpaceBetween size="l">
      {identityItems.length > 0 && (
        <JsonPathKeyValues
          finding={finding}
          items={identityItems}
          ariaLabel="Analyzed identity"
        />
      )}

      {hasAccessAnalysis && (
        <SpaceBetween size="s">
          {shapeItems.length > 0 && (
            <JsonPathKeyValues
              finding={finding}
              items={shapeItems}
              columns={2}
              ariaLabel="External access shape"
            />
          )}
          <ExternalAccessors finding={finding} />
          <GrantedPrivileges
            finding={finding}
            basePath="access_analysis_result.granted_privileges"
          />
          <ConditionKeys
            finding={finding}
            basePath="access_analysis_result.condition_keys"
          />
          <AdditionalRestrictions finding={finding} />
        </SpaceBetween>
      )}

      {hasPermissionAnalysis && (
        <SpaceBetween size="s">
          <Box variant="h4">Privilege usage</Box>
          <JsonPathKeyValues
            finding={finding}
            items={privilegeUsageItems(finding, firstPermissionPath)}
            columns={4}
            ariaLabel="Privilege usage"
          />
        </SpaceBetween>
      )}

      {activityItems.length > 0 && (
        <SpaceBetween size="s">
          <Box variant="h4">Identity activity</Box>
          <JsonPathKeyValues
            finding={finding}
            items={activityItems}
            columns={2}
            ariaLabel="Identity activity"
          />
        </SpaceBetween>
      )}
    </SpaceBetween>
  );
}

// ===========================================================================
// OVERVIEW — Observables and Analyst notes (rules.json 2008 rule 4)
// ===========================================================================

function ObservablesSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "observables";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <Table
      variant="embedded"
      wrapLines
      items={indices}
      trackBy={(index) => String(index)}
      ariaLabels={{ tableLabel: "Observables" }}
      columnDefinitions={[
        {
          id: "name",
          header: "Attribute",
          isRowHeader: true,
          cell: (index) => (
            <PathValue finding={finding} path={indexPath(basePath, index, "name")}>
              <Box variant="awsui-inline-code">
                {formatValue(getByPath(finding, indexPath(basePath, index, "name")))}
              </Box>
            </PathValue>
          ),
        },
        {
          id: "type",
          header: "Type",
          cell: (index) => (
            <PathValue
              finding={finding}
              path={indexPath(basePath, index, "type")}
              note={siblingNote(
                indexPath(basePath, index, "type"),
                indexPath(basePath, index, "type_id"),
              )}
            >
              <Badge color="grey">
                {`${formatValue(getByPath(finding, indexPath(basePath, index, "type")))} (${formatValue(
                  getByPath(finding, indexPath(basePath, index, "type_id")),
                )})`}
              </Badge>
            </PathValue>
          ),
        },
        {
          id: "value",
          header: "Value",
          cell: (index) => (
            <PathValue finding={finding} path={indexPath(basePath, index, "value")} />
          ),
        },
      ]}
    />
  );
}

/**
 * `notes[]` replaces the DEPRECATED `comment` attribute — the only deprecated
 * attribute on this class. `comment` is never rendered (rules.json 2008 rule 4).
 */
function AnalystNotesSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "notes";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <SpaceBetween size="m">
      {indices.map((index) => (
        <SpaceBetween size="xs" key={indexPath(basePath, index)}>
          <PathValue finding={finding} path={indexPath(basePath, index, "comment")} />
          <JsonPathKeyValues
            finding={finding}
            columns={2}
            items={presentItems(finding, [
              { label: "Author", path: indexPath(basePath, index, "author.name") },
              {
                label: "Created",
                value: formatOcsfTime(
                  getByPath(finding, indexPath(basePath, index, "created_time_dt")),
                ),
                pathNote: indexPath(basePath, index, "created_time_dt"),
              },
            ])}
            ariaLabel={`Analyst note ${index + 1}`}
          />
        </SpaceBetween>
      ))}
    </SpaceBetween>
  );
}

// ===========================================================================
// ACCESS ANALYSIS TAB — section 1: External access (rules.json 2008 rule 2)
// ===========================================================================

function AccessorsTable({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, ACCESSORS_PATH);
  if (indices.length === 0) {
    return null;
  }
  const p = (index: number, child: string): string =>
    indexPath(ACCESSORS_PATH, index, child);

  return (
    <Table
      variant="embedded"
      wrapLines
      items={indices}
      trackBy={(index) => String(index)}
      ariaLabels={{ tableLabel: "Accessors granted access" }}
      columnDefinitions={[
        {
          id: "name",
          header: "Name",
          isRowHeader: true,
          cell: (index) => <PathValue finding={finding} path={p(index, "name")} />,
        },
        {
          id: "type",
          header: "Type",
          cell: (index) => (
            <PathValue
              finding={finding}
              path={p(index, "type")}
              note={siblingNote(p(index, "type"), p(index, "type_id"))}
            >
              {enumBadge(
                finding,
                USER_TYPE_ID,
                p(index, "type"),
                p(index, "type_id"),
                () => "grey",
              )}
            </PathValue>
          ),
        },
        {
          id: "uid",
          header: "UID",
          cell: (index) => <PathValue finding={finding} path={p(index, "uid")} />,
        },
        {
          id: "account",
          header: "Account",
          cell: (index) => <PathValue finding={finding} path={p(index, "account.uid")} />,
        },
        {
          id: "account-type",
          header: "Account type",
          cell: (index) => (
            <PathValue
              finding={finding}
              path={p(index, "account.type")}
              note={siblingNote(p(index, "account.type"), p(index, "account.type_id"))}
            />
          ),
        },
        {
          id: "domain",
          header: "Domain",
          cell: (index) => <PathValue finding={finding} path={p(index, "domain")} />,
        },
        {
          id: "mfa",
          header: "Has MFA",
          cell: (index) => (
            <PathValue finding={finding} path={p(index, "has_mfa")}>
              {booleanIndicator(finding, p(index, "has_mfa"), "Yes", "No")}
            </PathValue>
          ),
        },
        {
          id: "risk",
          header: "Risk",
          cell: (index) => (
            <PathValue
              finding={finding}
              path={p(index, "risk_level")}
              note={`${siblingNote(p(index, "risk_level"), p(index, "risk_level_id"))}, ${p(
                index,
                "risk_score",
              )}`}
            >
              <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                {enumBadge(
                  finding,
                  RISK_LEVEL_ID,
                  p(index, "risk_level"),
                  p(index, "risk_level_id"),
                  riskBadgeColor,
                )}
                <Box>{formatValue(getByPath(finding, p(index, "risk_score")))}</Box>
              </SpaceBetween>
            </PathValue>
          ),
        },
      ]}
    />
  );
}

function RestrictionsTable({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, RESTRICTIONS_PATH);
  if (indices.length === 0) {
    return null;
  }
  const p = (index: number, child: string): string =>
    indexPath(RESTRICTIONS_PATH, index, child);

  return (
    <SpaceBetween size="m">
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Additional restrictions" }}
        columnDefinitions={[
          {
            id: "policy",
            header: "Policy",
            isRowHeader: true,
            cell: (index) => <PathValue finding={finding} path={p(index, "policy.name")} />,
          },
          {
            id: "type",
            header: "Type",
            cell: (index) => <PathValue finding={finding} path={p(index, "policy.type")} />,
          },
          {
            id: "uid",
            header: "Policy ID",
            cell: (index) => <PathValue finding={finding} path={p(index, "policy.uid")} />,
          },
          {
            id: "applied",
            header: "Applied",
            cell: (index) => (
              <PathValue finding={finding} path={p(index, "policy.is_applied")}>
                {booleanIndicator(
                  finding,
                  p(index, "policy.is_applied"),
                  "Applied",
                  "Not applied",
                )}
              </PathValue>
            ),
          },
          {
            id: "status",
            header: "Status",
            cell: (index) => (
              <PathValue
                finding={finding}
                path={p(index, "status")}
                note={siblingNote(p(index, "status"), p(index, "status_id"))}
              >
                {restrictionStatusIndicator(finding, p(index, "status"), p(index, "status_id"))}
              </PathValue>
            ),
          },
        ]}
      />

      {/*
        Cloudscape Table expansion produces child ROWS, not a detail pane, so the
        rules-mandated per-row detail (description, version, group, raw document)
        is rendered as one ExpandableSection per restriction directly beneath the
        table instead.
      */}
      {indices.map((index) => (
        <ExpandableSection
          key={indexPath(RESTRICTIONS_PATH, index)}
          variant="footer"
          headerText={`${formatValue(getByPath(finding, p(index, "policy.name")))} - policy detail`}
        >
          <SpaceBetween size="s">
            <JsonPathKeyValues
              finding={finding}
              items={presentItems(finding, [
                { label: "Description", path: p(index, "policy.desc") },
                { label: "Version", path: p(index, "policy.version") },
                { label: "Group", path: p(index, "policy.group.name") },
              ])}
              ariaLabel={`Restriction policy detail ${index + 1}`}
            />
            {getByPath(finding, p(index, "policy.data")) !== undefined && (
              <ExpandableSection headerText="Policy document">
                <PathPre finding={finding} path={p(index, "policy.data")} />
              </ExpandableSection>
            )}
          </SpaceBetween>
        </ExpandableSection>
      ))}
    </SpaceBetween>
  );
}

function ExternalAccessTabSection({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  if (getByPath(finding, "access_analysis_result") === undefined) {
    return null;
  }
  const shapeItems = accessShapeItems(finding);

  return (
    <SpaceBetween size="m">
      <Box variant="h3">External access</Box>
      <Box variant="p" color="text-body-secondary">
        `access_analysis_result` is a SINGLE object, not an array: it describes
        one access relationship reaching the analyzed identity from outside.
      </Box>
      {shapeItems.length > 0 && (
        <JsonPathKeyValues
          finding={finding}
          items={shapeItems}
          columns={2}
          ariaLabel="Access type and level"
        />
      )}

      <Box variant="h4">Accessors ({countAt(finding, ACCESSORS_PATH)})</Box>
      <AccessorsTable finding={finding} />

      <Box variant="h4">
        Granted privileges (
        {countAt(finding, "access_analysis_result.granted_privileges")})
      </Box>
      <GrantedPrivileges
        finding={finding}
        basePath="access_analysis_result.granted_privileges"
      />

      <Box variant="h4">
        Condition keys ({countAt(finding, "access_analysis_result.condition_keys")})
      </Box>
      <ConditionKeys finding={finding} basePath="access_analysis_result.condition_keys" />

      <Box variant="h4">Additional restrictions ({countAt(finding, RESTRICTIONS_PATH)})</Box>
      <RestrictionsTable finding={finding} />
    </SpaceBetween>
  );
}

// ===========================================================================
// ACCESS ANALYSIS TAB — section 2: Permission analysis
// ===========================================================================

/**
 * The four-level table. NOTE THE NESTING: `privilege_attack_info_list` hangs off
 * EACH SERVICE, not off the permission_analysis_result, even though
 * `total_potential_attacks_count` is aggregated at the parent level. The full
 * four-level path appears in every annotation, e.g.
 * permission_analysis_results[0].service_privilege_analysis_list[2]
 *   .privilege_attack_info_list[0].privilege_info_list[1].name
 */
function PrivilegeInfoTable({
  finding,
  basePath,
}: {
  finding: OcsfFinding;
  basePath: string;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }
  const p = (index: number, child: string): string => indexPath(basePath, index, child);

  return (
    <Table
      variant="embedded"
      wrapLines
      items={indices}
      trackBy={(index) => String(index)}
      ariaLabels={{ tableLabel: "Privileges enabling this technique" }}
      columnDefinitions={[
        {
          id: "name",
          header: "Privilege",
          isRowHeader: true,
          cell: (index) => (
            <PathValue finding={finding} path={p(index, "name")}>
              <Box variant="awsui-inline-code">
                {formatValue(getByPath(finding, p(index, "name")))}
              </Box>
            </PathValue>
          ),
        },
        {
          id: "type",
          header: "Type",
          cell: (index) => (
            <PathValue
              finding={finding}
              path={p(index, "type")}
              note={siblingNote(p(index, "type"), p(index, "type_id"))}
            >
              <Badge color="grey">
                {siblingCaption(
                  PRIVILEGE_TYPE_ID,
                  getByPath(finding, p(index, "type")),
                  getByPath(finding, p(index, "type_id")),
                )}
              </Badge>
            </PathValue>
          ),
        },
        {
          id: "unused",
          header: "Unused",
          cell: (index) => (
            <PathValue finding={finding} path={p(index, "is_unused")}>
              {getByPath(finding, p(index, "is_unused")) === true ? (
                <Badge color="severity-medium">Unused</Badge>
              ) : (
                <Badge color="grey">Used</Badge>
              )}
            </PathValue>
          ),
        },
        {
          id: "last-used",
          header: "Last used",
          cell: (index) =>
            getByPath(finding, p(index, "last_used_time")) !== undefined ? (
              <PathValue finding={finding} path={p(index, "last_used_time")}>
                {formatOcsfTime(getByPath(finding, p(index, "last_used_time")))}
              </PathValue>
            ) : (
              <PathValue
                finding={finding}
                path={p(index, "is_unused")}
                note={p(index, "is_unused")}
              >
                <StatusIndicator type="error">Never used</StatusIndicator>
              </PathValue>
            ),
        },
      ]}
    />
  );
}

/** One MITRE ATT&CK mapping for one service. */
function AttackMapping({
  finding,
  basePath,
}: {
  finding: OcsfFinding;
  basePath: string;
}): React.JSX.Element {
  const techniqueUidPath = `${basePath}.attack.technique.uid`;
  const srcUrlPath = `${basePath}.attack.technique.src_url`;
  const srcUrl = getByPath(finding, srcUrlPath);

  return (
    <SpaceBetween size="s">
      <JsonPathKeyValues
        finding={finding}
        columns={2}
        items={presentItems(finding, [
          {
            label: "Tactic",
            value: (
              <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                <Box>{formatValue(getByPath(finding, `${basePath}.attack.tactic.name`))}</Box>
                <Badge color="grey">
                  {formatValue(getByPath(finding, `${basePath}.attack.tactic.uid`))}
                </Badge>
              </SpaceBetween>
            ),
            pathNote: `${basePath}.attack.tactic.name, ${basePath}.attack.tactic.uid`,
          },
          {
            label: "Technique",
            value:
              typeof srcUrl === "string" ? (
                <Link href={srcUrl} external target="_blank">
                  {`${formatValue(
                    getByPath(finding, `${basePath}.attack.technique.name`),
                  )} (${formatValue(getByPath(finding, techniqueUidPath))})`}
                </Link>
              ) : (
                <Box>
                  {`${formatValue(
                    getByPath(finding, `${basePath}.attack.technique.name`),
                  )} (${formatValue(getByPath(finding, techniqueUidPath))})`}
                </Box>
              ),
            pathNote:
              typeof srcUrl === "string"
                ? `${basePath}.attack.technique.name, ${techniqueUidPath}, ${srcUrlPath}`
                : `${basePath}.attack.technique.name, ${techniqueUidPath}`,
          },
          { label: "Sub-technique", path: `${basePath}.attack.sub_technique.name` },
          { label: "ATT&CK version", path: `${basePath}.attack.version` },
        ])}
        ariaLabel="Attack technique"
      />
      <PrivilegeInfoTable finding={finding} basePath={`${basePath}.privilege_info_list`} />
    </SpaceBetween>
  );
}

/**
 * The per-service privilege table — the natural table body for this class.
 * Read/write/execute counts mirror the `privilege_info.type_id` members 1/2/3.
 */
function ServicePrivilegeTable({
  finding,
  basePath,
}: {
  finding: OcsfFinding;
  basePath: string;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }
  const p = (index: number, child: string): string => indexPath(basePath, index, child);

  return (
    <SpaceBetween size="m">
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Service privilege analysis" }}
        columnDefinitions={[
          {
            id: "service",
            header: "Service",
            isRowHeader: true,
            cell: (index) => (
              <PathValue finding={finding} path={p(index, "name")}>
                <Box variant="awsui-inline-code">
                  {formatValue(getByPath(finding, p(index, "name")))}
                </Box>
              </PathValue>
            ),
          },
          {
            id: "analyzed",
            header: "Analyzed",
            cell: (index) => (
              <PathValue finding={finding} path={p(index, "analyzed_privileges_count")} />
            ),
          },
          {
            id: "unused",
            header: "Unused",
            cell: (index) => {
              const percent = unusedPercent(
                getNumber(finding, p(index, "analyzed_privileges_count")),
                getNumber(finding, p(index, "unused_privileges_count")),
              );
              return (
                <PathValue
                  finding={finding}
                  path={p(index, "unused_privileges_count")}
                  note={
                    percent === null
                      ? p(index, "unused_privileges_count")
                      : `${p(
                          index,
                          "unused_privileges_count",
                        )}, percentage calculated against ${p(
                          index,
                          "analyzed_privileges_count",
                        )}`
                  }
                >
                  <Badge color={unusedBadgeColor(percent)}>
                    {percent === null
                      ? formatValue(getByPath(finding, p(index, "unused_privileges_count")))
                      : `${formatValue(
                          getByPath(finding, p(index, "unused_privileges_count")),
                        )} (${percent}%)`}
                  </Badge>
                </PathValue>
              );
            },
          },
          {
            id: "read",
            header: "Read Privilege Count",
            cell: (index) => <PathValue finding={finding} path={p(index, "read_count")} />,
          },
          {
            id: "write",
            header: "Write Privilege Count",
            cell: (index) => <PathValue finding={finding} path={p(index, "write_count")} />,
          },
          {
            id: "execute",
            header: "Execute Privilege Count",
            cell: (index) => <PathValue finding={finding} path={p(index, "execute_count")} />,
          },
          {
            id: "last-used",
            header: "Last used",
            cell: (index) =>
              getByPath(finding, p(index, "last_used_time")) !== undefined ? (
                <PathValue finding={finding} path={p(index, "last_used_time")}>
                  {formatOcsfTime(getByPath(finding, p(index, "last_used_time")))}
                </PathValue>
              ) : (
                // The timestamp is ABSENT, so the annotation names the attribute
                // that IS present and read: all_privileges_unused.
                <PathValue
                  finding={finding}
                  path={p(index, "all_privileges_unused")}
                  note={p(index, "all_privileges_unused")}
                >
                  <StatusIndicator type="error">Never used</StatusIndicator>
                </PathValue>
              ),
          },
          {
            id: "status",
            header: "Status",
            cell: (index) => (
              <PathValue finding={finding} path={p(index, "all_privileges_unused")}>
                {getByPath(finding, p(index, "all_privileges_unused")) === true ? (
                  <Badge color="severity-high">Fully unused</Badge>
                ) : (
                  <Badge color="grey">Partially used</Badge>
                )}
              </PathValue>
            ),
          },
        ]}
      />

      {/*
        Attack mappings hang off EACH SERVICE row. Cloudscape table expansion
        yields child rows rather than a detail pane, so each service's mappings
        are rendered as an ExpandableSection beneath the table.
      */}
      {indices.map((index) => {
        const attackBase = p(index, "privilege_attack_info_list");
        const attackIndices = rowIndices(finding, attackBase);
        if (attackIndices.length === 0) {
          return null;
        }
        return (
          <ExpandableSection
            key={attackBase}
            variant="footer"
            headerText={`${formatValue(
              getByPath(finding, p(index, "name")),
            )} - attack mappings (${attackIndices.length})`}
          >
            <SpaceBetween size="l">
              {attackIndices.map((attackIndex) => (
                <AttackMapping
                  key={indexPath(attackBase, attackIndex)}
                  finding={finding}
                  basePath={indexPath(attackBase, attackIndex)}
                />
              ))}
            </SpaceBetween>
          </ExpandableSection>
        );
      })}
    </SpaceBetween>
  );
}

/** Name / value table over a `key_value_object[]`. */
function KeyValueObjectTable({
  finding,
  basePath,
  label,
}: {
  finding: OcsfFinding;
  basePath: string;
  label: string;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <Table
      variant="embedded"
      wrapLines
      items={indices}
      trackBy={(index) => String(index)}
      ariaLabels={{ tableLabel: label }}
      columnDefinitions={[
        {
          id: "name",
          header: "Name",
          isRowHeader: true,
          cell: (index) => (
            <PathValue finding={finding} path={indexPath(basePath, index, "name")} />
          ),
        },
        {
          id: "value",
          header: "Value",
          cell: (index) => (
            <PathValue finding={finding} path={indexPath(basePath, index, "value")} />
          ),
        },
      ]}
    />
  );
}

function PermissionAnalysisTabSection({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  const basePath = "permission_analysis_results";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <SpaceBetween size="m">
      <Box variant="h3">Permission analysis</Box>
      <Box variant="p" color="text-body-secondary">
        `permission_analysis_results` is an ARRAY - one element per analyzed
        policy. Attack mappings nest under each SERVICE inside an element, while
        `total_potential_attacks_count` is aggregated at the element level.
      </Box>

      {indices.map((index) => {
        const p = (child: string): string => indexPath(basePath, index, child);
        return (
          <ExpandableSection
            key={indexPath(basePath, index)}
            defaultExpanded={index === 0}
            headerText={formatValue(getByPath(finding, p("policy.name")))}
          >
            <SpaceBetween size="l">
              <JsonPathKeyValues
                finding={finding}
                columns={2}
                items={presentItems(finding, [
                  { label: "Policy", path: p("policy.name") },
                  { label: "Policy type", path: p("policy.type") },
                  { label: "Policy ID", path: p("policy.uid") },
                  { label: "Version", path: p("policy.version") },
                  {
                    label: "Applied",
                    value: booleanIndicator(
                      finding,
                      p("policy.is_applied"),
                      "Applied",
                      "Not applied",
                    ),
                    pathNote: p("policy.is_applied"),
                  },
                  { label: "Group", path: p("policy.group.name") },
                  { label: "Description", path: p("policy.desc") },
                ])}
                ariaLabel={`Analyzed policy ${index + 1}`}
              />

              {getByPath(finding, p("policy.data")) !== undefined && (
                <ExpandableSection headerText="Policy document">
                  <PathPre finding={finding} path={p("policy.data")} />
                </ExpandableSection>
              )}

              <JsonPathKeyValues
                finding={finding}
                columns={4}
                items={privilegeUsageItems(finding, indexPath(basePath, index))}
                ariaLabel={`Privilege usage ${index + 1}`}
              />

              <GrantedPrivileges finding={finding} basePath={p("granted_privileges")} />

              {countAt(finding, p("condition_keys")) > 0 && (
                <SpaceBetween size="s">
                  <Box variant="h4">
                    Condition keys ({countAt(finding, p("condition_keys"))})
                  </Box>
                  <KeyValueObjectTable
                    finding={finding}
                    basePath={p("condition_keys")}
                    label="Policy condition keys"
                  />
                </SpaceBetween>
              )}

              <SpaceBetween size="s">
                <Box variant="h4">
                  Service privileges (
                  {countAt(finding, p("service_privilege_analysis_list"))})
                </Box>
                <ServicePrivilegeTable
                  finding={finding}
                  basePath={p("service_privilege_analysis_list")}
                />
              </SpaceBetween>
            </SpaceBetween>
          </ExpandableSection>
        );
      })}
    </SpaceBetween>
  );
}

// ===========================================================================
// ACCESS ANALYSIS TAB — section 3: Identity activity
// ===========================================================================

function ProgrammaticCredentialsTable({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  const basePath = "identity_activity_metrics.programmatic_credentials";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }
  const p = (index: number, child: string): string => indexPath(basePath, index, child);

  return (
    <Table
      variant="embedded"
      wrapLines
      items={indices}
      trackBy={(index) => String(index)}
      ariaLabels={{ tableLabel: "Programmatic credentials" }}
      columnDefinitions={[
        {
          id: "uid",
          header: "Credential ID",
          isRowHeader: true,
          cell: (index) => (
            <PathValue finding={finding} path={p(index, "uid")}>
              <Box variant="awsui-inline-code">
                {formatValue(getByPath(finding, p(index, "uid")))}
              </Box>
            </PathValue>
          ),
        },
        {
          // FREE TEXT: there is no type_id sibling on programmatic_credential
          // despite the schema description implying one, so no translation.
          id: "type",
          header: "Type",
          cell: (index) => <PathValue finding={finding} path={p(index, "type")} />,
        },
        {
          id: "last-used",
          header: "Last used",
          cell: (index) => (
            <PathValue finding={finding} path={p(index, "last_used_time")}>
              <DormancyValue finding={finding} path={p(index, "last_used_time")} />
            </PathValue>
          ),
        },
      ]}
    />
  );
}

/**
 * The identity lifecycle strip, in chronological order. Four of the five
 * attributes are timestamps, and `password_last_used_time` being absent is
 * itself informative for a role, so it renders as "Not applicable" rather than
 * as a blank (rules.json 2008 rule 2, section 3).
 */
function identityLifecycleItems(finding: OcsfFinding): KvItem[] {
  const firstSeenPath = "identity_activity_metrics.first_seen_time";
  const passwordPath = "identity_activity_metrics.password_last_used_time";
  const ageDays = ageInDays(getByPath(finding, firstSeenPath));

  const items: KvItem[] = presentItems(finding, [
    {
      label: "First seen",
      value: (
        <SpaceBetween size="xxxs">
          <Box>{formatOcsfTime(getByPath(finding, firstSeenPath))}</Box>
          {ageDays !== null && (
            <Box variant="small" color="text-body-secondary">
              {`Identity age ${ageDays} days (derived)`}
            </Box>
          )}
        </SpaceBetween>
      ),
      pathNote: firstSeenPath,
    },
    {
      label: "Last seen (all activity)",
      value: <DormancyValue finding={finding} path="identity_activity_metrics.last_seen_time" />,
      pathNote: "identity_activity_metrics.last_seen_time",
    },
    {
      label: "Last authentication",
      value: (
        <DormancyValue
          finding={finding}
          path="identity_activity_metrics.last_authentication_time"
        />
      ),
      pathNote: "identity_activity_metrics.last_authentication_time",
    },
  ]);

  // Absent on purpose for a role. Say so, and annotate the absence honestly.
  items.push(
    getByPath(finding, passwordPath) !== undefined
      ? {
          label: "Password last used",
          value: formatOcsfTime(getByPath(finding, passwordPath)),
          pathNote: passwordPath,
        }
      : {
          label: "Password last used",
          value: (
            <StatusIndicator type="info">
              Not applicable (no password-based authentication)
            </StatusIndicator>
          ),
          pathNote: absentNote(passwordPath),
        },
  );

  return items;
}

function IdentityActivityTabSection({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  if (getByPath(finding, "identity_activity_metrics") === undefined) {
    return null;
  }
  const credentialCount = countAt(
    finding,
    "identity_activity_metrics.programmatic_credentials",
  );

  return (
    <SpaceBetween size="m">
      <Box variant="h3">Identity activity</Box>
      <JsonPathKeyValues
        finding={finding}
        columns={2}
        items={identityLifecycleItems(finding)}
        ariaLabel="Identity lifecycle"
      />
      {credentialCount > 0 && (
        <SpaceBetween size="s">
          <Box variant="h4">Programmatic credentials ({credentialCount})</Box>
          <ProgrammaticCredentialsTable finding={finding} />
        </SpaceBetween>
      )}
    </SpaceBetween>
  );
}

// ===========================================================================
// ACCESS ANALYSIS TAB — section 4: Accessible applications
// ===========================================================================

function ApplicationsTabSection({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  const basePath = "applications";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }
  const p = (index: number, child: string): string => indexPath(basePath, index, child);

  return (
    <SpaceBetween size="m">
      <Box variant="h3">Accessible applications ({indices.length})</Box>
      <Box variant="p" color="text-body-secondary">
        For identity-centric analysis these are the applications the analyzed
        identity can reach.
      </Box>

      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Accessible applications" }}
        columnDefinitions={[
          {
            id: "name",
            header: "Name",
            isRowHeader: true,
            cell: (index) => <PathValue finding={finding} path={p(index, "name")} />,
          },
          {
            id: "uid",
            header: "ID",
            cell: (index) => <PathValue finding={finding} path={p(index, "uid")} />,
          },
          {
            id: "type",
            header: "Type",
            cell: (index) => <PathValue finding={finding} path={p(index, "type")} />,
          },
          {
            id: "owner",
            header: "Owner",
            cell: (index) => <PathValue finding={finding} path={p(index, "owner.name")} />,
          },
          {
            id: "criticality",
            header: "Criticality",
            cell: (index) => <PathValue finding={finding} path={p(index, "criticality")} />,
          },
          {
            id: "risk",
            header: "Risk",
            cell: (index) => (
              <PathValue
                finding={finding}
                path={p(index, "risk_level")}
                note={`${siblingNote(p(index, "risk_level"), p(index, "risk_level_id"))}, ${p(
                  index,
                  "risk_score",
                )}`}
              >
                <SpaceBetween size="xs" direction="horizontal" alignItems="center">
                  {enumBadge(
                    finding,
                    RISK_LEVEL_ID,
                    p(index, "risk_level"),
                    p(index, "risk_level_id"),
                    riskBadgeColor,
                  )}
                  <Box>{formatValue(getByPath(finding, p(index, "risk_score")))}</Box>
                </SpaceBetween>
              </PathValue>
            ),
          },
          {
            id: "region",
            header: "Region",
            cell: (index) => <PathValue finding={finding} path={p(index, "region")} />,
          },
        ]}
      />

      {indices.map((index) => (
        <ExpandableSection
          key={indexPath(basePath, index)}
          variant="footer"
          headerText={`${formatValue(getByPath(finding, p(index, "name")))} - application detail`}
        >
          <SpaceBetween size="s">
            <JsonPathKeyValues
              finding={finding}
              columns={2}
              items={presentItems(finding, [
                { label: "Description", path: p(index, "desc") },
                { label: "Version", path: p(index, "version") },
                { label: "Group", path: p(index, "group.name") },
                { label: "Hostname", path: p(index, "hostname") },
                { label: "URL", path: p(index, "url.url_string") },
                { label: "Labels", path: p(index, "labels") },
              ])}
              ariaLabel={`Application detail ${index + 1}`}
            />
            {countAt(finding, p(index, "tags")) > 0 && (
              <ExpandableSection
                headerText={`Tags (${countAt(finding, p(index, "tags"))})`}
                defaultExpanded
              >
                <KeyValueObjectTable
                  finding={finding}
                  basePath={p(index, "tags")}
                  label="Application tags"
                />
              </ExpandableSection>
            )}
          </SpaceBetween>
        </ExpandableSection>
      ))}
    </SpaceBetween>
  );
}

// ---- The Access Analysis tab --------------------------------------------

function AccessAnalysisTab({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  return (
    <SpaceBetween size="xl">
      <ExternalAccessTabSection finding={finding} />
      <PermissionAnalysisTabSection finding={finding} />
      <IdentityActivityTabSection finding={finding} />
      <ApplicationsTabSection finding={finding} />
    </SpaceBetween>
  );
}

// ===========================================================================
// RESOURCES TAB (rules.json 2008 rule 3)
// ===========================================================================

/**
 * `resources[]` carries a DUAL meaning on this class, and `role_id` is what
 * disambiguates a row — so the Role column is never hidden and the tab opens
 * with an explicit note about the two readings.
 */
function ResourcesTab({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const basePath = "resources";
  const indices = rowIndices(finding, basePath);
  const p = (index: number, child: string): string => indexPath(basePath, index, child);

  if (indices.length === 0) {
    return (
      <Box variant="p" color="text-body-secondary">
        This finding carries no resources.
      </Box>
    );
  }

  return (
    <SpaceBetween size="m">
      <Box variant="p" color="text-body-secondary">
        For identity-centric analysis these are resources the analyzed identity
        can access. For resource-centric analysis this is the resource being
        analyzed plus the related resources in the access chain. The Role column
        disambiguates which reading applies to each row.
      </Box>

      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Resources in the access chain" }}
        columnDefinitions={[
          {
            id: "name",
            header: "Name",
            isRowHeader: true,
            cell: (index) => <PathValue finding={finding} path={p(index, "name")} />,
          },
          {
            id: "type",
            header: "Type",
            cell: (index) => <PathValue finding={finding} path={p(index, "type")} />,
          },
          {
            id: "uid",
            header: "ID",
            cell: (index) => <PathValue finding={finding} path={p(index, "uid")} />,
          },
          {
            id: "arn",
            header: "ARN",
            cell: (index) => <PathValue finding={finding} path={p(index, "uid_alt")} />,
          },
          {
            id: "role",
            header: "Role",
            cell: (index) => (
              <PathValue
                finding={finding}
                path={p(index, "role")}
                note={siblingNote(p(index, "role"), p(index, "role_id"))}
              >
                {enumBadge(
                  finding,
                  RESOURCE_ROLE_ID,
                  p(index, "role"),
                  p(index, "role_id"),
                  resourceRoleBadgeColor,
                )}
              </PathValue>
            ),
          },
          {
            id: "criticality",
            header: "Criticality",
            cell: (index) => (
              <PathValue
                finding={finding}
                path={p(index, "criticality")}
                note={siblingNote(p(index, "criticality"), p(index, "criticality_id"))}
              >
                {enumBadge(
                  finding,
                  CRITICALITY_ID,
                  p(index, "criticality"),
                  p(index, "criticality_id"),
                  criticalityBadgeColor,
                )}
              </PathValue>
            ),
          },
          {
            id: "region",
            header: "Region",
            cell: (index) => <PathValue finding={finding} path={p(index, "region")} />,
          },
          {
            id: "partition",
            header: "Cloud partition",
            cell: (index) => (
              <PathValue finding={finding} path={p(index, "cloud_partition")} />
            ),
          },
          {
            id: "provider",
            header: "Provider",
            cell: (index) => <PathValue finding={finding} path={p(index, "provider")} />,
          },
          {
            id: "owner",
            header: "Owner",
            cell: (index) => (
              <PathValue finding={finding} path={p(index, "owner.account.uid")} />
            ),
          },
        ]}
      />

      {indices.map((index) => (
        <ExpandableSection
          key={indexPath(basePath, index)}
          variant="footer"
          headerText={`${formatValue(getByPath(finding, p(index, "name")))} - resource detail`}
        >
          <SpaceBetween size="s">
            <JsonPathKeyValues
              finding={finding}
              columns={2}
              items={presentItems(finding, [
                { label: "Zone", path: p(index, "zone") },
                { label: "Namespace", path: p(index, "namespace") },
                { label: "Group", path: p(index, "group.name") },
                { label: "Version", path: p(index, "version") },
                { label: "Hostname", path: p(index, "hostname") },
                { label: "IP", path: p(index, "ip") },
                { label: "Owner", path: p(index, "owner.name") },
                { label: "User", path: p(index, "user.name") },
                { label: "Device", path: p(index, "device.name") },
                { label: "Labels", path: p(index, "labels") },
                {
                  label: "Is backed up",
                  ...(getByPath(finding, p(index, "is_backed_up")) !== undefined
                    ? {
                        value: booleanIndicator(
                          finding,
                          p(index, "is_backed_up"),
                          "Backed up",
                          "Not backed up",
                        ),
                        pathNote: p(index, "is_backed_up"),
                      }
                    : { path: p(index, "is_backed_up") }),
                },
              ])}
              ariaLabel={`Resource detail ${index + 1}`}
            />

            {countAt(finding, p(index, "tags")) > 0 && (
              <ExpandableSection
                headerText={`Tags (${countAt(finding, p(index, "tags"))})`}
                defaultExpanded
              >
                <KeyValueObjectTable
                  finding={finding}
                  basePath={p(index, "tags")}
                  label="Resource tags"
                />
              </ExpandableSection>
            )}

            {getByPath(finding, p(index, "data")) !== undefined && (
              <ExpandableSection headerText={humanizeKey("resource_data")}>
                <PathPre finding={finding} path={p(index, "data")} />
              </ExpandableSection>
            )}
          </SpaceBetween>
        </ExpandableSection>
      ))}
    </SpaceBetween>
  );
}

// ---- The panel ----------------------------------------------------------

export const IamAnalysisFindingPanel: React.FC<FindingPanelProps> = ({ finding }) => (
  <FindingLayout
    finding={finding}
    bucket="IAM analysis"
    // rules.json 2008 rule 5: the security_control and incident profiles are NOT
    // applied, so confidence is the only extra scoring attribute worth showing
    // and it goes in the collapsed metadata tail rather than in Access analysis.
    extraMetadataItems={[
      { label: "Confidence", path: "confidence" },
      { label: "Confidence score", path: "confidence_score" },
      { label: "Status code", path: "status_code" },
      { label: "Status detail", path: "status_detail" },
      { label: "Cloud partition", path: "cloud.cloud_partition" },
      { label: "Organization", path: "cloud.org.uid" },
    ]}
    extraMetadataPlacement="extended"
    overviewSections={[
      {
        title: "Access analysis",
        content: <AccessAnalysisSection finding={finding} />,
        viewDetailsTabId: CATEGORY_TAB_ID,
      },
      {
        title: `Observables (${countAt(finding, "observables")})`,
        content: <ObservablesSection finding={finding} />,
      },
      {
        title: `Analyst notes (${countAt(finding, "notes")})`,
        content: <AnalystNotesSection finding={finding} />,
      },
    ]}
    categoryTab={{ content: <AccessAnalysisTab finding={finding} /> }}
    resourcesTabContent={<ResourcesTab finding={finding} />}
  />
);

