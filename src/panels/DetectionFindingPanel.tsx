// ---------------------------------------------------------------------------
// OCSF class 2004 — Detection Finding.
// Security Hub product-view buckets: Threat AND Bucket policy.
//
// ONE panel serves BOTH buckets. reference/rules.json (class 2004 rule 1, and
// "Category-specific requirements" > Threat > Bucket policy rule 1) is explicit
// that Bucket policy is the same class with a different subset of attributes
// populated, so "every section is conditional on the presence of its source
// attribute". That is implemented literally here: every optional row goes
// through `present()`, which drops any row whose JSON path does not resolve in
// THIS document. A section with no surviving rows renders nothing rather than an
// empty shell, and — crucially for this project — no annotation is ever shown
// for a path that does not exist.
//
// Tabs (rules.json class 2004): Overview · Threat · Resources.
//
// Overview > Threat field order is normative (rules.json Threat rule 1):
//   [Bucket public access group, promoted for the Bucket policy shape] ->
//   Detection name + analytic-type Badge -> Confidence -> Risk level -> Impact
//   -> Verdict -> Alert -> Attack tactics & techniques (X) -> Kill chain phase
//   -> Evidence artifacts (X), essentials only -> Anomaly analysis (X) ->
//   "View details"
//
// Threat tab (rules.json Threat rule 2): three sections — Detection, Evidence
// artifacts, Anomaly analysis — plus a fourth, Malware, when `malware` is
// present.
//
// Header, the mandated metadata block, Remediation, the Overview Resources
// section and "Show JSON" are inherited from FindingLayout.
// ---------------------------------------------------------------------------

import type * as React from "react";

import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import Link from "@cloudscape-design/components/link";
import Popover from "@cloudscape-design/components/popover";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";

import { CATEGORY_TAB_ID, FindingLayout } from "@/components/FindingLayout";
import {
  JsonPath,
  JsonPathKeyValueGroups,
  JsonPathKeyValues,
  type KvGroup,
  type KvItem,
} from "@/components/JsonPathKeyValue";
import {
  lookupEnum,
  severityToBadgeColor,
  siblingCaption,
  type OcsfEnumMap,
  IMPACT_ID,
  RISK_LEVEL_ID,
  SEVERITY_ID,
} from "@/ocsf/enums";
import {
  countAt,
  formatOcsfTime,
  formatValue,
  getArray,
  getByPath,
  getNumber,
  getObject,
  getString,
  indexPath,
} from "@/ocsf/paths";
import type { FindingPanelProps, OcsfFinding } from "@/types";

// ---- Enums local to class 2004 -------------------------------------------
// These live here rather than in @/ocsf/enums because they are attribute-level
// enums used by no other class. Values are from the OCSF 1.9.0 dictionary.

/** finding_info.analytic.type_id */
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

/** finding_info.analytic.state_id */
const ANALYTIC_STATE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Active",
  2: "Suppressed",
  3: "Experimental",
  99: "Other",
};

/** finding_info.kill_chain[].phase_id */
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

/** verdict_id — the same enum at the event level and per evidence. */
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

/** resources[].role_id */
const RESOURCE_ROLE_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Target",
  2: "Actor",
  3: "Affected",
  4: "Related",
  99: "Other",
};

/** resources[].criticality_id — note 4 is "Very High", NOT "Critical". */
const RESOURCE_CRITICALITY_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Low",
  2: "Medium",
  3: "High",
  4: "Very High",
  99: "Other",
};

// ---- Small pure helpers ---------------------------------------------------

/** "src_endpoint" -> "Src endpoint". Used for data-driven row labels. */
function humanizeKey(key: string): string {
  const spaced = key.split("_").join(" ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/** True when `path` resolves to something in this document. */
function has(finding: OcsfFinding, path: string): boolean {
  return getByPath(finding, path) !== undefined;
}

/**
 * THE conditional-rendering primitive for this panel.
 *
 * rules.json requires every 2004 section to be conditional on the presence of
 * its source attribute, because the Threat bucket and the Bucket policy bucket
 * populate very different subsets. Filtering the declared rows down to the ones
 * whose `path` actually resolves gives that for free — and it is also the
 * guarantee that this panel never annotates a value with a path that is not in
 * the document. Rows carrying an explicit `value` (a Badge, a StatusIndicator)
 * still declare `path`, so they are guarded on exactly the attribute they show.
 */
function present(finding: OcsfFinding, items: readonly KvItem[]): KvItem[] {
  return items.filter((item) => item.path === undefined || has(finding, item.path));
}

/**
 * The annotation for a row that displays more than one attribute (e.g.
 * "Confidence" shows `confidence` and appends `confidence_score`). Only the
 * paths actually present are named, so the annotation never over-claims.
 */
function pathsNote(finding: OcsfFinding, paths: readonly string[]): string {
  const shown = paths.filter((path) => has(finding, path));
  return (shown.length > 0 ? shown : paths).join(", ");
}

/** Indices of the elements at `basePath` — the item list for a nested Table. */
function rowIndices(finding: OcsfFinding, basePath: string): number[] {
  return getArray(finding, basePath).map((_element, index) => index);
}

/** "660000" -> "11 minutes". Whole units only; used for the `duration` field. */
function formatDurationMs(ms: number | undefined): string {
  if (ms === undefined || ms < 0) {
    return "-";
  }
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) {
    return seconds === 1 ? "1 second" : `${seconds} seconds`;
  }
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) {
    return minutes === 1 ? "1 minute" : `${minutes} minutes`;
  }
  const hours = Math.round(minutes / 60);
  return hours === 1 ? "1 hour" : `${hours} hours`;
}

/** A caption with a numeric score appended when the score is present. */
function withScore(caption: string, score: number | undefined): string {
  return score === undefined ? caption : `${caption} (score ${score})`;
}

// ---- Enum -> Cloudscape mappings specific to 2004 ------------------------

/** confidence_id: 3 High -> warning, 2 Medium -> info, 1 Low -> stopped. */
function confidenceIndicatorType(
  confidenceId: unknown,
): React.ComponentProps<typeof StatusIndicator>["type"] {
  switch (confidenceId) {
    case 3:
      return "warning";
    case 2:
      return "info";
    case 1:
      return "stopped";
    default:
      return "stopped";
  }
}

/**
 * risk_level_id -> a severity-style Badge colour. The enum starts at 0 = Info,
 * NOT 0 = Unknown, which is the one place class 2004 breaks the pattern every
 * other `*_id` on the class follows.
 */
function riskLevelBadgeColor(riskLevelId: unknown): React.ComponentProps<typeof Badge>["color"] {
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

/** impact_id -> a severity-style Badge colour (0 = Unknown here). */
function impactBadgeColor(impactId: unknown): React.ComponentProps<typeof Badge>["color"] {
  switch (impactId) {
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

/** verdict_id: 2 True Positive -> error, 4 Suspicious -> warning, 1/5 -> success. */
function verdictIndicatorType(
  verdictId: unknown,
): React.ComponentProps<typeof StatusIndicator>["type"] {
  switch (verdictId) {
    case 2:
      return "error";
    case 4:
      return "warning";
    case 1:
    case 5:
      return "success";
    default:
      return "info";
  }
}

/** finding_info.analytic.state_id: 1 Active -> success, 2 Suppressed -> stopped. */
function analyticStateIndicatorType(
  stateId: unknown,
): React.ComponentProps<typeof StatusIndicator>["type"] {
  switch (stateId) {
    case 1:
      return "success";
    case 2:
      return "stopped";
    case 3:
      return "info";
    default:
      return "stopped";
  }
}

/**
 * An anomaly's `observed_pattern`. The deviation vocabulary GuardDuty and other
 * analytics emit for "this is the part that is abnormal" is highlighted; a
 * baseline pattern stays neutral.
 */
const DEVIATION_PATTERNS = ["RARE", "UNSEEN", "UNUSUAL"] as const;

function observedPatternBadge(pattern: unknown): React.JSX.Element {
  const text = formatValue(pattern);
  const isDeviation =
    typeof pattern === "string" &&
    DEVIATION_PATTERNS.some((candidate) => candidate === pattern.toUpperCase());
  return <Badge color={isDeviation ? "severity-high" : "grey"}>{text}</Badge>;
}

// ---- Rich value renderers -------------------------------------------------

function verdictIndicator(finding: OcsfFinding, basePath: string): React.JSX.Element {
  const verdictId = getByPath(finding, `${basePath}_id`);
  return (
    <StatusIndicator type={verdictIndicatorType(verdictId)}>
      {siblingCaption(VERDICT_ID, getByPath(finding, basePath), verdictId)}
    </StatusIndicator>
  );
}

/** is_public: the headline fact of a Bucket policy finding. */
function isPublicIndicator(finding: OcsfFinding, path: string): React.JSX.Element {
  const isPublic = getByPath(finding, path) === true;
  return (
    <StatusIndicator type={isPublic ? "error" : "success"}>
      {isPublic ? "Public" : "Not public"}
    </StatusIndicator>
  );
}

function isEncryptedIndicator(finding: OcsfFinding, path: string): React.JSX.Element {
  const isEncrypted = getByPath(finding, path) === true;
  return (
    <StatusIndicator type={isEncrypted ? "success" : "warning"}>
      {isEncrypted ? "Encrypted" : "Not encrypted"}
    </StatusIndicator>
  );
}

/**
 * One table cell: the value at `path` with its JSON path beneath it.
 *
 * A Table cell's label is its column header, so neither JsonPathKeyValues nor
 * JsonPathKeyValueRow fits — both emit a label of their own. The annotation is
 * therefore attached with the exported `JsonPath` escape hatch.
 *
 * A table column cannot be dropped for one row the way `present()` drops an
 * absent KvItem, so absence is handled here instead: only the paths that
 * actually resolve in THIS document are annotated, and a cell with no resolving
 * source renders the "-" placeholder with NO annotation at all. That upholds
 * this panel's invariant — an annotation is only ever shown for a path that is
 * really in the document — across the Threat and Bucket policy shapes alike,
 * which populate very different subsets of `resources[]`.
 *
 * `sourcePaths` is for a cell fed by a sibling pair (role + role_id): the value
 * comes from whichever is present, so the annotation must name exactly those.
 */
function PathCell({
  finding,
  path,
  sourcePaths,
  children,
}: {
  finding: OcsfFinding;
  /** The path the default value is read from, and the annotation fallback. */
  path: string;
  /** Every attribute this cell draws on. Defaults to `[path]`. */
  sourcePaths?: readonly string[];
  /** Rich rendering of the value; defaults to the formatted raw value. */
  children?: React.ReactNode;
}): React.JSX.Element {
  const resolved = (sourcePaths ?? [path]).filter((candidate) => has(finding, candidate));

  return (
    <SpaceBetween size="xxxs">
      <Box>{children ?? formatValue(getByPath(finding, path))}</Box>
      {resolved.length > 0 && <JsonPath path={resolved.join(", ")} />}
    </SpaceBetween>
  );
}

/** A sub-section heading inside the Threat tab, house style. */
function SubSection({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <SpaceBetween size="xs">
      <Box variant="h4">{title}</Box>
      {children}
    </SpaceBetween>
  );
}

// ---- Shape discrimination -------------------------------------------------

/**
 * Class 2004 covers two Security Hub buckets and the panel is handed only the
 * finding, so the bucket is derived from the document's own shape.
 *
 * rules.json (Threat > Bucket policy rule 1) states the discriminator outright:
 * on a Bucket policy finding `finding_info.analytic`, `finding_info.attacks`,
 * `finding_info.kill_chain`, `anomaly_analyses`, `malware` and `count` are
 * typically ABSENT, while `evidences[0].databucket` describes the bucket whose
 * configuration changed. Deriving it means the panel needs no per-sample prop
 * and the header bucket label can never disagree with the data.
 */
function isBucketPolicyShape(finding: OcsfFinding): boolean {
  const hasThreatAnalytics =
    getObject(finding, "finding_info.analytic") !== undefined ||
    countAt(finding, "finding_info.attacks") > 0 ||
    countAt(finding, "anomaly_analyses") > 0;
  return (
    !hasThreatAnalytics && getObject(finding, "evidences[0].databucket") !== undefined
  );
}

function detectionBucket(finding: OcsfFinding): string {
  return isBucketPolicyShape(finding) ? "Bucket policy" : "Threat";
}

// ---- Attack tactics & techniques (MITRE) ---------------------------------

/**
 * One MITRE entity (tactic / technique / sub-technique / mitigation) as
 * "Name (UID)", with the uid linking to its src_url when the producer supplied
 * one. Returns no rows when the entity is absent.
 */
function attackEntityItems(
  finding: OcsfFinding,
  basePath: string,
  label: string,
): KvItem[] {
  const namePath = `${basePath}.name`;
  const uidPath = `${basePath}.uid`;
  const srcUrlPath = `${basePath}.src_url`;
  if (!has(finding, namePath) && !has(finding, uidPath)) {
    return [];
  }

  const uid = getString(finding, uidPath);
  const srcUrl = getString(finding, srcUrlPath);
  const name = formatValue(getByPath(finding, namePath));

  return [
    {
      label,
      path: has(finding, namePath) ? namePath : uidPath,
      pathNote: pathsNote(finding, [namePath, uidPath, srcUrlPath]),
      value: (
        <SpaceBetween size="xxs" direction="horizontal" alignItems="center">
          <Box>{name}</Box>
          {uid !== undefined &&
            (srcUrl !== undefined ? (
              <Link href={srcUrl} external target="_blank">
                {uid}
              </Link>
            ) : (
              <Box variant="awsui-inline-code">{uid}</Box>
            ))}
        </SpaceBetween>
      ),
    },
  ];
}

/**
 * "Attack tactics & techniques (X)". `withMitigation` adds the Mitigation row,
 * which rules.json asks for on the Threat tab but not in the Overview summary.
 */
function AttackTactics({
  finding,
  withMitigation,
}: {
  finding: OcsfFinding;
  withMitigation: boolean;
}): React.JSX.Element | null {
  const basePath = "finding_info.attacks";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Attack tactics & techniques (${indices.length})`}>
      <SpaceBetween size="m">
        {indices.map((index) => {
          const entryPath = indexPath(basePath, index);
          const items: KvItem[] = [
            ...attackEntityItems(finding, `${entryPath}.tactic`, "Tactic"),
            ...attackEntityItems(finding, `${entryPath}.technique`, "Technique"),
            ...attackEntityItems(finding, `${entryPath}.sub_technique`, "Sub-technique"),
            ...(withMitigation
              ? attackEntityItems(finding, `${entryPath}.mitigation`, "Mitigation")
              : []),
            ...present(finding, [
              { label: "MITRE version", path: `${entryPath}.version` },
            ]),
          ];

          return (
            <SpaceBetween size="xxs" key={entryPath}>
              <Box variant="strong">
                {formatValue(
                  getByPath(finding, `${entryPath}.tactic.name`) ??
                    getByPath(finding, `${entryPath}.technique.name`),
                )}
              </Box>
              <JsonPathKeyValues
                finding={finding}
                items={items}
                ariaLabel={`Attack ${index + 1}`}
              />
            </SpaceBetween>
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

/** "Kill chain (X)" — the full phase list, for the Threat tab. */
function KillChain({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "finding_info.kill_chain";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Kill chain (${indices.length})`}>
      <JsonPathKeyValues
        finding={finding}
        items={indices.map((index) => ({
          label: `Phase ${index + 1}`,
          path: indexPath(basePath, index, "phase"),
          pathNote: pathsNote(finding, [
            indexPath(basePath, index, "phase"),
            indexPath(basePath, index, "phase_id"),
          ]),
          value: siblingCaption(
            KILL_CHAIN_PHASE_ID,
            getByPath(finding, indexPath(basePath, index, "phase")),
            getByPath(finding, indexPath(basePath, index, "phase_id")),
          ),
        }))}
        ariaLabel="Kill chain phases"
      />
    </ExpandableSection>
  );
}

// ---- Bucket access configuration (the Bucket policy payload) -------------

/**
 * The account-level vs bucket-level S3 Block Public Access matrix.
 *
 * rules.json (Bucket policy rule 2) requires this specific shape: a table with
 * Setting / Account level / Bucket level columns, a StatusIndicator per cell,
 * and the FULL JSON path of the boolean rendered in every cell. The source is
 * `evidences[i].databucket.data`, which is free-form vendor JSON, so the keys
 * are the producer's camelCase — not OCSF attribute names.
 */
const BLOCK_PUBLIC_ACCESS_SETTINGS: readonly { key: string; label: string }[] = [
  { key: "blockPublicAcls", label: "Block public ACLs" },
  { key: "ignorePublicAcls", label: "Ignore public ACLs" },
  { key: "blockPublicPolicy", label: "Block public policy" },
  { key: "restrictPublicBuckets", label: "Restrict public buckets" },
];

function blockedIndicator(finding: OcsfFinding, path: string): React.JSX.Element {
  const value = getByPath(finding, path);
  if (typeof value !== "boolean") {
    return <StatusIndicator type="stopped">Not reported</StatusIndicator>;
  }
  return (
    <StatusIndicator type={value ? "success" : "error"}>
      {value ? "Blocked" : "Not blocked"}
    </StatusIndicator>
  );
}

function BucketAccessConfiguration({
  finding,
  evidenceIndex,
  defaultExpanded,
}: {
  finding: OcsfFinding;
  evidenceIndex: number;
  defaultExpanded: boolean;
}): React.JSX.Element | null {
  const configPath = indexPath(
    "evidences",
    evidenceIndex,
    "databucket.data.s3Bucket.publicAccess.permissionConfiguration",
  );
  const accountPath = `${configPath}.accountLevelPermissions.blockPublicAccess`;
  const bucketPath = `${configPath}.bucketLevelPermissions.blockPublicAccess`;
  if (!has(finding, accountPath) && !has(finding, bucketPath)) {
    return null;
  }

  const rows = BLOCK_PUBLIC_ACCESS_SETTINGS.map((setting, index) => ({ ...setting, index }));
  const summaryPath = indexPath(
    "evidences",
    evidenceIndex,
    "databucket.data.s3Bucket.publicAccess.effectivePermission",
  );
  const uploadsPath = indexPath(
    "evidences",
    evidenceIndex,
    "databucket.data.s3Bucket.allowsUnencryptedObjectUploads",
  );

  return (
    <ExpandableSection
      headerText="Bucket access configuration"
      defaultExpanded={defaultExpanded}
    >
      <SpaceBetween size="s">
        <JsonPathKeyValues
          finding={finding}
          items={present(finding, [
            { label: "Effective permission", path: summaryPath },
            { label: "Allows unencrypted object uploads", path: uploadsPath },
          ])}
          columns={2}
          ariaLabel="Bucket public access summary"
        />
        <Table
          variant="embedded"
          wrapLines
          items={rows}
          trackBy={(row) => row.key}
          ariaLabels={{ tableLabel: "Block public access settings" }}
          columnDefinitions={[
            {
              id: "setting",
              header: "Setting",
              isRowHeader: true,
              cell: (row) => <Box>{row.label}</Box>,
            },
            {
              id: "account",
              header: "Account level",
              cell: (row) => (
                <PathCell finding={finding} path={`${accountPath}.${row.key}`}>
                  {blockedIndicator(finding, `${accountPath}.${row.key}`)}
                </PathCell>
              ),
            },
            {
              id: "bucket",
              header: "Bucket level",
              cell: (row) => (
                <PathCell finding={finding} path={`${bucketPath}.${row.key}`}>
                  {blockedIndicator(finding, `${bucketPath}.${row.key}`)}
                </PathCell>
              ),
            },
          ]}
        />
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- Evidence artifacts ---------------------------------------------------

/**
 * The label for one evidence: the API operation when there is one, else the
 * evidence's own name, else its ordinal. rules.json Threat rule 2 asks for
 * exactly this fallback chain.
 */
function evidenceTitle(finding: OcsfFinding, index: number): string {
  const operation = getString(finding, indexPath("evidences", index, "api.operation"));
  if (operation !== undefined) {
    return operation;
  }
  const name = getString(finding, indexPath("evidences", index, "name"));
  return name ?? `Evidence ${index + 1}`;
}

/**
 * The Overview summary of one evidence: the 3-5 most identifying sub-fields
 * present on it, and nothing else — the full breakdown lives in the Threat tab.
 */
function evidenceSummaryItems(finding: OcsfFinding, index: number): KvItem[] {
  const p = (child: string): string => indexPath("evidences", index, child);
  return present(finding, [
    { label: "API operation", path: p("api.operation") },
    { label: "Service", path: p("api.service.name") },
    { label: "Actor", path: p("actor.user.account.uid") },
    { label: "Source IP", path: p("src_endpoint.ip") },
    { label: "Data bucket", path: p("databucket.name") },
    { label: "Query", path: p("query.hostname") },
    {
      label: "Verdict",
      path: p("verdict"),
      value: verdictIndicator(finding, p("verdict")),
    },
  ]);
}

/**
 * The Threat tab breakdown of one evidence: only the sub-objects actually
 * present, each as its own titled group, in the order rules.json lists them.
 */
function evidenceDetailGroups(finding: OcsfFinding, index: number): KvGroup[] {
  const p = (child: string): string => indexPath("evidences", index, child);

  const candidates: readonly KvGroup[] = [
    {
      title: "Evidence",
      items: present(finding, [
        { label: "Name", path: p("name") },
        { label: "ID", path: p("uid") },
        {
          label: "Verdict",
          path: p("verdict"),
          pathNote: pathsNote(finding, [p("verdict"), p("verdict_id")]),
          value: verdictIndicator(finding, p("verdict")),
        },
      ]),
    },
    {
      title: "Actor",
      items: present(finding, [
        { label: "User name", path: p("actor.user.name") },
        { label: "User ID", path: p("actor.user.uid") },
        { label: "User type", path: p("actor.user.type") },
        { label: "Account", path: p("actor.user.account.uid") },
        { label: "Account type", path: p("actor.user.account.type") },
        {
          label: "Session created",
          path: p("actor.session.created_time"),
          value: formatOcsfTime(getByPath(finding, p("actor.session.created_time"))),
        },
        { label: "MFA used", path: p("actor.session.is_mfa") },
        { label: "Process name", path: p("actor.process.name") },
        { label: "Process command line", path: p("actor.process.cmd_line") },
        { label: "Process ID", path: p("actor.process.pid") },
      ]),
    },
    {
      title: "API",
      items: present(finding, [
        { label: "Operation", path: p("api.operation") },
        { label: "Service", path: p("api.service.name") },
        { label: "Version", path: p("api.version") },
        { label: "Response code", path: p("api.response.code") },
        { label: "Response error", path: p("api.response.error") },
      ]),
    },
    {
      title: "Source endpoint",
      items: present(finding, [
        { label: "IP", path: p("src_endpoint.ip") },
        { label: "Port", path: p("src_endpoint.port") },
        { label: "Domain", path: p("src_endpoint.domain") },
        { label: "Country", path: p("src_endpoint.location.country") },
        { label: "City", path: p("src_endpoint.location.city") },
        { label: "Autonomous system", path: p("src_endpoint.autonomous_system.name") },
        { label: "AS number", path: p("src_endpoint.autonomous_system.number") },
        { label: "Intermediate IPs", path: p("src_endpoint.intermediate_ips") },
      ]),
    },
    {
      title: "Destination endpoint",
      items: present(finding, [
        { label: "IP", path: p("dst_endpoint.ip") },
        { label: "Port", path: p("dst_endpoint.port") },
        { label: "Service name", path: p("dst_endpoint.svc_name") },
      ]),
    },
    {
      title: "DNS query",
      items: present(finding, [
        { label: "Hostname", path: p("query.hostname") },
        { label: "Type", path: p("query.type") },
        { label: "Class", path: p("query.class") },
        { label: "Opcode", path: p("query.opcode") },
        { label: "Packet ID", path: p("query.packet_uid") },
      ]),
    },
    {
      title: "Connection",
      items: present(finding, [
        { label: "Direction", path: p("connection_info.direction") },
        { label: "Protocol", path: p("connection_info.protocol_name") },
        { label: "Boundary", path: p("connection_info.boundary") },
      ]),
    },
    {
      title: "File",
      items: present(finding, [
        { label: "Name", path: p("file.name") },
        { label: "Path", path: p("file.path") },
        { label: "Type", path: p("file.type") },
        { label: "SHA-256", path: p("file.hashes[0].value") },
      ]),
    },
    {
      title: "Data bucket",
      items: present(finding, [
        { label: "Name", path: p("databucket.name") },
        { label: "ARN", path: p("databucket.uid") },
        { label: "Type", path: p("databucket.type") },
        {
          label: "Public access",
          path: p("databucket.is_public"),
          value: isPublicIndicator(finding, p("databucket.is_public")),
        },
        {
          label: "Encryption",
          path: p("databucket.is_encrypted"),
          value: isEncryptedIndicator(finding, p("databucket.is_encrypted")),
        },
        { label: "Encryption algorithm", path: p("databucket.encryption_details.algorithm") },
        { label: "Key length", path: p("databucket.encryption_details.key_length") },
        { label: "Owner account", path: p("databucket.owner.account.uid") },
        { label: "Owner name", path: p("databucket.owner.name") },
        { label: "Region", path: p("databucket.region") },
        { label: "Cloud partition", path: p("databucket.cloud_partition") },
        {
          label: "Created time",
          path: p("databucket.created_time"),
          value: formatOcsfTime(getByPath(finding, p("databucket.created_time"))),
        },
        { label: "Size (bytes)", path: p("databucket.size") },
      ]),
    },
  ];

  return candidates.filter((group) => group.items.length > 0);
}

/**
 * `evidences[i].resources[]` — resources RELATED to the triggering activity.
 * Deliberately called out as distinct from the top-level `resources[]`, which
 * per rules.json class 2004 rule 2 are the TARGET of the activity.
 */
function EvidenceRelatedResources({
  finding,
  evidenceIndex,
}: {
  finding: OcsfFinding;
  evidenceIndex: number;
}): React.JSX.Element | null {
  const basePath = indexPath("evidences", evidenceIndex, "resources");
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <SpaceBetween size="xxs">
      <Box variant="awsui-key-label">Related resources ({indices.length})</Box>
      <Box variant="small" color="text-body-secondary">
        Resources related to the triggering activity. The Resources tab lists the
        resources that were its target.
      </Box>
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Related resources" }}
        columnDefinitions={[
          {
            id: "name",
            header: "Name",
            isRowHeader: true,
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "name")} />
            ),
          },
          {
            id: "type",
            header: "Type",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "type")} />
            ),
          },
          {
            id: "uid",
            header: "ID",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "uid")} />
            ),
          },
        ]}
      />
    </SpaceBetween>
  );
}

/** "Evidence artifacts (X)" for the Overview tab: essentials only. */
function EvidenceSummary({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, "evidences");
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Evidence artifacts (${indices.length})`}>
      <SpaceBetween size="m">
        {indices.map((index) => (
          <SpaceBetween size="xxs" key={indexPath("evidences", index)}>
            <Box variant="strong">{evidenceTitle(finding, index)}</Box>
            <JsonPathKeyValues
              finding={finding}
              items={evidenceSummaryItems(finding, index)}
              columns={2}
              ariaLabel={`Evidence ${index + 1} summary`}
            />
          </SpaceBetween>
        ))}
      </SpaceBetween>
    </ExpandableSection>
  );
}

/** Threat tab SECTION 2 — the full evidence breakdown. */
function EvidenceArtifactsSection({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, "evidences");
  if (indices.length === 0) {
    return null;
  }

  const bucketPolicyShape = isBucketPolicyShape(finding);

  return (
    <SpaceBetween size="s">
      <Box variant="h3">Evidence artifacts</Box>
      <SpaceBetween size="xxxs">
        <Box>
          {indices.length === 1
            ? "1 evidence artifact triggered this detection."
            : `${indices.length} evidence artifacts triggered this detection.`}
        </Box>
        <Box variant="small" color="text-body-secondary">
          Derived from evidences
        </Box>
      </SpaceBetween>
      {indices.map((index) => (
        <ExpandableSection
          key={indexPath("evidences", index)}
          variant="container"
          headerText={evidenceTitle(finding, index)}
          defaultExpanded={index === 0}
        >
          <SpaceBetween size="m">
            <JsonPathKeyValueGroups
              finding={finding}
              groups={evidenceDetailGroups(finding, index)}
              columns={2}
              ariaLabel={`Evidence artifact ${index + 1}`}
            />
            <BucketAccessConfiguration
              finding={finding}
              evidenceIndex={index}
              defaultExpanded={bucketPolicyShape}
            />
            <EvidenceRelatedResources finding={finding} evidenceIndex={index} />
          </SpaceBetween>
        </ExpandableSection>
      ))}
    </SpaceBetween>
  );
}

// ---- Anomaly analysis (unique to class 2004) -----------------------------

/**
 * A baselines / anomalies table. `anomaly_analyses[i].baselines[]` and
 * `...anomalies[]` are the same `observation` shape, so one renderer serves
 * both — the caption makes the contrast explicit, per rules.json.
 */
function ObservationTable({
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
    <ExpandableSection headerText={`${label} (${indices.length})`}>
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: label }}
        columnDefinitions={[
          {
            id: "observation_type",
            header: "Observation type",
            isRowHeader: true,
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath(basePath, index, "observation_type")}
              />
            ),
          },
          {
            id: "observation_parameter",
            header: "Parameter",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath(basePath, index, "observation_parameter")}
              />
            ),
          },
          {
            id: "observed_pattern",
            header: "Observed pattern",
            cell: (index) => (
              <PathCell
                finding={finding}
                path={indexPath(basePath, index, "observed_pattern")}
              >
                {observedPatternBadge(
                  getByPath(finding, indexPath(basePath, index, "observed_pattern")),
                )}
              </PathCell>
            ),
          },
          {
            id: "observations",
            header: "Observations",
            cell: (index) => {
              const path = indexPath(basePath, index, "observations");
              const observations = getArray(finding, path);
              const joined = observations.map((entry) => formatValue(entry)).join(", ");
              return (
                <PathCell finding={finding} path={path}>
                  {observations.length > 1 ? (
                    <Popover
                      dismissButton={false}
                      position="top"
                      size="medium"
                      triggerType="text"
                      header={`Observations (${observations.length})`}
                      content={
                        <SpaceBetween size="xxs">
                          {observations.map((entry, entryIndex) => (
                            <Box key={indexPath(path, entryIndex)}>{formatValue(entry)}</Box>
                          ))}
                        </SpaceBetween>
                      }
                    >
                      {formatValue(observations[0])} and {observations.length - 1} more
                    </Popover>
                  ) : (
                    joined
                  )}
                </PathCell>
              );
            },
          },
        ]}
      />
    </ExpandableSection>
  );
}

/** "Anomaly analysis (X)" for the Overview tab: targets plus counts. */
function AnomalySummary({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, "anomaly_analyses");
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Anomaly analysis (${indices.length})`}>
      <SpaceBetween size="m">
        {indices.map((index) => {
          const entryPath = indexPath("anomaly_analyses", index);
          const anomalyCount = countAt(finding, `${entryPath}.anomalies`);
          const baselineCount = countAt(finding, `${entryPath}.baselines`);
          return (
            <JsonPathKeyValues
              key={entryPath}
              finding={finding}
              items={[
                ...present(finding, [
                  {
                    label: "Analysis target",
                    path: `${entryPath}.analysis_targets[0].name`,
                  },
                  {
                    label: "Target type",
                    path: `${entryPath}.analysis_targets[0].type`,
                  },
                ]),
                {
                  label: "Deviations detected",
                  value: String(anomalyCount),
                  pathNote: `Count of ${entryPath}.anomalies`,
                },
                {
                  label: "Baselines",
                  value: String(baselineCount),
                  pathNote: `Count of ${entryPath}.baselines`,
                },
              ]}
              columns={2}
              ariaLabel={`Anomaly analysis ${index + 1}`}
            />
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

/** Threat tab SECTION 3 — rendered only when `anomaly_analyses` is present. */
function AnomalyAnalysisSection({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element | null {
  const indices = rowIndices(finding, "anomaly_analyses");
  if (indices.length === 0) {
    return null;
  }

  return (
    <SpaceBetween size="s">
      <Box variant="h3">Anomaly analysis</Box>
      <Box color="text-body-secondary">
        The baseline of normal activity the analytic learned, and the deviations from
        it that triggered this finding. `anomaly_analyses` is defined by no OCSF class
        other than 2004.
      </Box>
      {indices.map((index) => {
        const entryPath = indexPath("anomaly_analyses", index);
        const targetsPath = `${entryPath}.analysis_targets`;
        const targetIndices = rowIndices(finding, targetsPath);
        return (
          <SpaceBetween size="m" key={entryPath}>
            {targetIndices.length > 0 && (
              <SubSection title={`Analysis targets (${targetIndices.length})`}>
                <Table
                  variant="embedded"
                  wrapLines
                  items={targetIndices}
                  trackBy={(targetIndex) => String(targetIndex)}
                  ariaLabels={{ tableLabel: "Analysis targets" }}
                  columnDefinitions={[
                    {
                      id: "name",
                      header: "Name",
                      isRowHeader: true,
                      cell: (targetIndex) => (
                        <PathCell
                          finding={finding}
                          path={indexPath(targetsPath, targetIndex, "name")}
                        />
                      ),
                    },
                    {
                      id: "type",
                      header: "Type",
                      cell: (targetIndex) => (
                        <PathCell
                          finding={finding}
                          path={indexPath(targetsPath, targetIndex, "type")}
                        />
                      ),
                    },
                  ]}
                />
              </SubSection>
            )}
            <ObservationTable
              finding={finding}
              basePath={`${entryPath}.baselines`}
              label="Normal (baseline)"
            />
            <ObservationTable
              finding={finding}
              basePath={`${entryPath}.anomalies`}
              label="Deviation detected"
            />
          </SpaceBetween>
        );
      })}
    </SpaceBetween>
  );
}

// ---- Malware (Threat tab SECTION 4, conditional) -------------------------

/**
 * Flatten `malware_scan_info` from the keys the document actually has, so the
 * scan-details rows and their annotations are generated from real attributes
 * rather than a hardcoded field list.
 */
function malwareScanItems(finding: OcsfFinding): KvItem[] {
  const scan = getObject(finding, "malware_scan_info");
  if (!scan) {
    return [];
  }
  return Object.keys(scan).map((key) => ({
    label: humanizeKey(key),
    path: `malware_scan_info.${key}`,
  }));
}

/**
 * Threat tab SECTION 4, appended only when `malware` is present. Neither of the
 * registered 2004 samples reports malware, so this renders nothing for them —
 * which is the point: rules.json requires the section to exist for producers
 * that do report it, and to stay invisible for producers that do not.
 */
function MalwareSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "malware";
  const indices = rowIndices(finding, basePath);
  const scanItems = malwareScanItems(finding);
  if (indices.length === 0 && scanItems.length === 0) {
    return null;
  }

  return (
    <SpaceBetween size="s">
      <Box variant="h3">Malware</Box>
      {indices.length > 0 && (
        <Table
          variant="embedded"
          wrapLines
          items={indices}
          trackBy={(index) => String(index)}
          ariaLabels={{ tableLabel: "Malware" }}
          columnDefinitions={[
            {
              id: "name",
              header: "Name",
              isRowHeader: true,
              cell: (index) => (
                <PathCell finding={finding} path={indexPath(basePath, index, "name")} />
              ),
            },
            {
              id: "classifications",
              header: "Classifications",
              cell: (index) => (
                <PathCell
                  finding={finding}
                  path={indexPath(basePath, index, "classifications")}
                />
              ),
            },
            {
              id: "severity",
              header: "Severity",
              cell: (index) => (
                <PathCell finding={finding} path={indexPath(basePath, index, "severity")}>
                  <Badge
                    color={severityToBadgeColor(
                      getByPath(finding, indexPath(basePath, index, "severity_id")),
                    )}
                  >
                    {siblingCaption(
                      SEVERITY_ID,
                      getByPath(finding, indexPath(basePath, index, "severity")),
                      getByPath(finding, indexPath(basePath, index, "severity_id")),
                    )}
                  </Badge>
                </PathCell>
              ),
            },
            {
              id: "path",
              header: "Path",
              cell: (index) => (
                <PathCell finding={finding} path={indexPath(basePath, index, "path")} />
              ),
            },
            {
              id: "provider",
              header: "Provider",
              cell: (index) => (
                <PathCell finding={finding} path={indexPath(basePath, index, "provider")} />
              ),
            },
            {
              id: "num_infected",
              header: "Infected files",
              cell: (index) => (
                <PathCell
                  finding={finding}
                  path={indexPath(basePath, index, "num_infected")}
                />
              ),
            },
          ]}
        />
      )}
      {scanItems.length > 0 && (
        <ExpandableSection headerText="Scan details">
          <JsonPathKeyValues
            finding={finding}
            items={scanItems}
            columns={2}
            ariaLabel="Malware scan details"
          />
        </ExpandableSection>
      )}
    </SpaceBetween>
  );
}

// ---- Threat tab SECTION 1: Detection -------------------------------------

function detectionItems(finding: OcsfFinding): KvItem[] {
  return present(finding, [
    { label: "Detection name", path: "finding_info.analytic.name" },
    {
      label: "Analytic type",
      path: "finding_info.analytic.type",
      pathNote: pathsNote(finding, [
        "finding_info.analytic.type",
        "finding_info.analytic.type_id",
      ]),
      value: (
        <Badge color="grey">
          {siblingCaption(
            ANALYTIC_TYPE_ID,
            getByPath(finding, "finding_info.analytic.type"),
            getByPath(finding, "finding_info.analytic.type_id"),
          )}
        </Badge>
      ),
    },
    { label: "Analytic ID", path: "finding_info.analytic.uid" },
    { label: "Analytic version", path: "finding_info.analytic.version" },
    {
      label: "Analytic state",
      path: "finding_info.analytic.state",
      pathNote: pathsNote(finding, [
        "finding_info.analytic.state",
        "finding_info.analytic.state_id",
      ]),
      value: (
        <StatusIndicator
          type={analyticStateIndicatorType(
            getByPath(finding, "finding_info.analytic.state_id"),
          )}
        >
          {siblingCaption(
            ANALYTIC_STATE_ID,
            getByPath(finding, "finding_info.analytic.state"),
            getByPath(finding, "finding_info.analytic.state_id"),
          )}
        </StatusIndicator>
      ),
    },
    { label: "Category", path: "finding_info.analytic.category" },
    { label: "Algorithm", path: "finding_info.analytic.algorithm" },
    { label: "Description", path: "finding_info.analytic.desc" },
    { label: "Finding types", path: "finding_info.types" },
    { label: "Data sources", path: "finding_info.data_sources" },
    {
      label: "Source URL",
      path: "finding_info.src_url",
      value: (
        <Link href={getString(finding, "finding_info.src_url") ?? "#"} external target="_blank">
          Detector documentation
        </Link>
      ),
    },
  ]);
}

/**
 * The three independent score triads side by side. They are genuinely separate
 * dimensions in OCSF — how sure the analytic is, how much risk the activity
 * carries, and how much harm it could do — so they are shown together to make
 * that legible, each with its own annotation.
 */
function scoreGroups(finding: OcsfFinding): KvGroup[] {
  const groups: readonly KvGroup[] = [
    {
      title: "Confidence",
      items: present(finding, [
        {
          label: "Level",
          path: "confidence",
          pathNote: pathsNote(finding, ["confidence", "confidence_score"]),
          value: (
            <StatusIndicator type={confidenceIndicatorType(finding.confidence_id)}>
              {withScore(
                formatValue(getByPath(finding, "confidence")),
                getNumber(finding, "confidence_score"),
              )}
            </StatusIndicator>
          ),
        },
      ]),
    },
    {
      title: "Risk",
      items: present(finding, [
        {
          label: "Level",
          path: "risk_level",
          pathNote: pathsNote(finding, ["risk_level", "risk_score"]),
          value: (
            <Badge color={riskLevelBadgeColor(finding.risk_level_id)}>
              {withScore(
                siblingCaption(RISK_LEVEL_ID, finding.risk_level, finding.risk_level_id),
                getNumber(finding, "risk_score"),
              )}
            </Badge>
          ),
        },
      ]),
    },
    {
      title: "Impact",
      items: present(finding, [
        {
          label: "Level",
          path: "impact",
          pathNote: pathsNote(finding, ["impact", "impact_score"]),
          value: (
            <Badge color={impactBadgeColor(finding.impact_id)}>
              {withScore(
                siblingCaption(IMPACT_ID, finding.impact, finding.impact_id),
                getNumber(finding, "impact_score"),
              )}
            </Badge>
          ),
        },
      ]),
    },
  ];
  return groups.filter((group) => group.items.length > 0);
}

function DetectionSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const items = detectionItems(finding);
  const scores = scoreGroups(finding);
  const riskDetailItems = present(finding, [
    { label: "Risk details", path: "risk_details" },
  ]);
  const hasAttacks = countAt(finding, "finding_info.attacks") > 0;
  const hasKillChain = countAt(finding, "finding_info.kill_chain") > 0;

  if (
    items.length === 0 &&
    scores.length === 0 &&
    riskDetailItems.length === 0 &&
    !hasAttacks &&
    !hasKillChain
  ) {
    return null;
  }

  return (
    <SpaceBetween size="s">
      <Box variant="h3">Detection</Box>
      {items.length > 0 && (
        <JsonPathKeyValues finding={finding} items={items} ariaLabel="Detection analytic" />
      )}
      <AttackTactics finding={finding} withMitigation />
      <KillChain finding={finding} />
      {scores.length > 0 && (
        <SubSection title="Scores">
          <SpaceBetween size="s">
            <JsonPathKeyValueGroups
              finding={finding}
              groups={scores}
              columns={3}
              ariaLabel="Detection scores"
            />
            {riskDetailItems.length > 0 && (
              <JsonPathKeyValues finding={finding} items={riskDetailItems} />
            )}
          </SpaceBetween>
        </SubSection>
      )}
    </SpaceBetween>
  );
}

// ---- Overview > Threat section -------------------------------------------

/**
 * rules.json Bucket policy rule 2: on a Bucket policy finding, promote the
 * bucket's public-access facts to the TOP of the Threat section, before the
 * generic threat fields.
 */
function bucketAccessItems(finding: OcsfFinding): KvItem[] {
  return present(finding, [
    {
      label: "Is public",
      path: "evidences[0].databucket.is_public",
      value: isPublicIndicator(finding, "evidences[0].databucket.is_public"),
    },
    { label: "Bucket", path: "evidences[0].databucket.name" },
    { label: "Bucket ARN", path: "evidences[0].databucket.uid" },
    { label: "API operation", path: "evidences[0].api.operation" },
    { label: "Performed by", path: "evidences[0].actor.user.account.uid" },
  ]);
}

/** The generic Threat fields, in the order rules.json Threat rule 1 mandates. */
function threatOverviewItems(finding: OcsfFinding): KvItem[] {
  return present(finding, [
    {
      label: "Detection name",
      path: "finding_info.analytic.name",
      pathNote: pathsNote(finding, [
        "finding_info.analytic.name",
        "finding_info.analytic.type",
      ]),
      value: (
        <SpaceBetween size="xxs" direction="horizontal" alignItems="center">
          <Box>{formatValue(getByPath(finding, "finding_info.analytic.name"))}</Box>
          <Badge color="grey">
            {siblingCaption(
              ANALYTIC_TYPE_ID,
              getByPath(finding, "finding_info.analytic.type"),
              getByPath(finding, "finding_info.analytic.type_id"),
            )}
          </Badge>
        </SpaceBetween>
      ),
    },
    {
      label: "Confidence",
      path: "confidence",
      pathNote: pathsNote(finding, ["confidence", "confidence_score"]),
      value: (
        <StatusIndicator type={confidenceIndicatorType(finding.confidence_id)}>
          {withScore(
            formatValue(getByPath(finding, "confidence")),
            getNumber(finding, "confidence_score"),
          )}
        </StatusIndicator>
      ),
    },
    {
      label: "Risk level",
      path: "risk_level",
      pathNote: pathsNote(finding, ["risk_level", "risk_score"]),
      value: (
        <Badge color={riskLevelBadgeColor(finding.risk_level_id)}>
          {withScore(
            siblingCaption(RISK_LEVEL_ID, finding.risk_level, finding.risk_level_id),
            getNumber(finding, "risk_score"),
          )}
        </Badge>
      ),
    },
    {
      label: "Impact",
      path: "impact",
      pathNote: pathsNote(finding, ["impact", "impact_score"]),
      value: (
        <Badge color={impactBadgeColor(finding.impact_id)}>
          {withScore(
            siblingCaption(IMPACT_ID, finding.impact, finding.impact_id),
            getNumber(finding, "impact_score"),
          )}
        </Badge>
      ),
    },
    {
      label: "Verdict",
      path: "verdict",
      pathNote: pathsNote(finding, ["verdict", "verdict_id"]),
      value: verdictIndicator(finding, "verdict"),
    },
    {
      label: "Alert",
      path: "is_alert",
      value:
        getByPath(finding, "is_alert") === true ? (
          <StatusIndicator type="warning">Alert</StatusIndicator>
        ) : (
          <Box>No</Box>
        ),
    },
  ]);
}

function ThreatOverviewSection({
  finding,
}: {
  finding: OcsfFinding;
}): React.JSX.Element {
  const bucketPolicyShape = isBucketPolicyShape(finding);
  const bucketItems = bucketAccessItems(finding);
  const genericItems = threatOverviewItems(finding);
  const killChainItems = present(finding, [
    {
      label: "Kill chain phase",
      path: "finding_info.kill_chain[0].phase",
      pathNote: pathsNote(finding, [
        "finding_info.kill_chain[0].phase",
        "finding_info.kill_chain[0].phase_id",
      ]),
      value: siblingCaption(
        KILL_CHAIN_PHASE_ID,
        getByPath(finding, "finding_info.kill_chain[0].phase"),
        getByPath(finding, "finding_info.kill_chain[0].phase_id"),
      ),
    },
  ]);

  return (
    <SpaceBetween size="s">
      {bucketPolicyShape && bucketItems.length > 0 && (
        <SubSection title="Bucket public access">
          <JsonPathKeyValues
            finding={finding}
            items={bucketItems}
            ariaLabel="Bucket public access"
          />
        </SubSection>
      )}
      {genericItems.length > 0 && (
        <JsonPathKeyValues finding={finding} items={genericItems} ariaLabel="Threat summary" />
      )}
      <AttackTactics finding={finding} withMitigation={false} />
      {killChainItems.length > 0 && (
        <JsonPathKeyValues finding={finding} items={killChainItems} />
      )}
      <EvidenceSummary finding={finding} />
      <AnomalySummary finding={finding} />
    </SpaceBetween>
  );
}

// ---- Observables and analyst notes (rules.json class 2004 rule 3) --------

/**
 * `observables[]` — the indicators this finding turns on, collected in one
 * place. `observables[i].name` is itself an OCSF attribute path, which is why
 * the column carries both the value and its own annotation: the cell shows a
 * path INTO the document and is annotated with the path OF the cell.
 */
function ObservablesSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "observables";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Observables (${indices.length})`} defaultExpanded>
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
              <PathCell finding={finding} path={indexPath(basePath, index, "name")}>
                <Box variant="awsui-inline-code">
                  {formatValue(getByPath(finding, indexPath(basePath, index, "name")))}
                </Box>
              </PathCell>
            ),
          },
          {
            id: "type",
            header: "Type",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "type")} />
            ),
          },
          {
            id: "value",
            header: "Value",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "value")} />
            ),
          },
        ]}
      />
    </ExpandableSection>
  );
}

/**
 * `notes[]` — new in OCSF 1.9.0 and the replacement for the `comment` attribute
 * deprecated in the same release. rules.json is explicit that `comment` must
 * never be rendered, so it is not read anywhere in this panel.
 */
function AnalystNotesSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "notes";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Analyst notes (${indices.length})`} defaultExpanded>
      <SpaceBetween size="m">
        {indices.map((index) => (
          <JsonPathKeyValues
            key={indexPath(basePath, index)}
            finding={finding}
            items={present(finding, [
              { label: "Note", path: indexPath(basePath, index, "comment") },
              { label: "Title", path: indexPath(basePath, index, "title") },
              { label: "Owner", path: indexPath(basePath, index, "owner.name") },
              {
                label: "Created time",
                path: indexPath(basePath, index, "created_time"),
                value: formatOcsfTime(
                  getByPath(finding, indexPath(basePath, index, "created_time")),
                ),
              },
            ])}
            columns={2}
            ariaLabel={`Analyst note ${index + 1}`}
          />
        ))}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- Overview metadata deviations ----------------------------------------

/**
 * Show aggregation and correlation fields whenever the producer provides them.
 */
function aggregationMetadataItems(finding: OcsfFinding): KvItem[] {
  // Count and aggregation windows are OCSF data, not vendor-specific behavior.
  const start = has(finding, "start_time_dt") ? "start_time_dt" : "start_time";
  const end = has(finding, "end_time_dt") ? "end_time_dt" : "end_time";
  return present(finding, [
    { label: "Count", path: "count" },
    { label: "Aggregation window start", path: start, value: formatOcsfTime(getByPath(finding, start)) },
    { label: "Aggregation window end", path: end, value: formatOcsfTime(getByPath(finding, end)) },
    { label: "Duration", path: "duration", value: formatDurationMs(getNumber(finding, "duration")) },
    { label: "Correlation ID", path: "metadata.correlation_uid" },
    { label: "Producer event code", path: "metadata.event_code" },
  ]);
}

// ---- Resources tab -------------------------------------------------------

/**
 * rules.json class 2004 rule 2 renames `resources[]` to "Affected Resources"
 * for this class and asks for a TABLE of the eight identifying columns, with the
 * remaining attributes revealed on expansion. FindingLayout's default Resources
 * body is a card list, so the whole body is replaced here.
 *
 * The expansion is one Cloudscape ExpandableSection per resource beneath the
 * table rather than an in-table expando: Cloudscape's `expandableRows` needs a
 * parent/child item hierarchy, which a flat resource list does not have, and it
 * would squeeze the detail rows into a single column.
 */
function resourceRoleCell(finding: OcsfFinding, index: number): React.JSX.Element {
  const rolePath = indexPath("resources", index, "role");
  const roleIdPath = indexPath("resources", index, "role_id");
  return (
    <PathCell finding={finding} path={rolePath} sourcePaths={[rolePath, roleIdPath]}>
      {siblingCaption(
        RESOURCE_ROLE_ID,
        getByPath(finding, rolePath),
        getByPath(finding, roleIdPath),
      )}
    </PathCell>
  );
}

function resourceCriticalityCell(finding: OcsfFinding, index: number): React.JSX.Element {
  const path = indexPath("resources", index, "criticality");
  const idPath = indexPath("resources", index, "criticality_id");
  const criticalityId = getByPath(finding, idPath);
  const caption = siblingCaption(
    RESOURCE_CRITICALITY_ID,
    getByPath(finding, path),
    criticalityId,
  );
  return (
    <PathCell finding={finding} path={path} sourcePaths={[path, idPath]}>
      {has(finding, path) || has(finding, idPath) ? (
        <Badge color={severityToBadgeColor(criticalityId)}>{caption}</Badge>
      ) : (
        <Box>{lookupEnum(RESOURCE_CRITICALITY_ID, criticalityId)}</Box>
      )}
    </PathCell>
  );
}

/** Tags of one resource, as the nested Key / Value table rules.json asks for. */
function ResourceTags({
  finding,
  resourceIndex,
}: {
  finding: OcsfFinding;
  resourceIndex: number;
}): React.JSX.Element | null {
  const basePath = indexPath("resources", resourceIndex, "tags");
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <SubSection title={`Tags (${indices.length})`}>
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Resource tags" }}
        columnDefinitions={[
          {
            id: "key",
            header: "Key",
            isRowHeader: true,
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "name")} />
            ),
          },
          {
            id: "value",
            header: "Value",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "value")} />
            ),
          },
        ]}
      />
    </SubSection>
  );
}

function resourceExtendedItems(finding: OcsfFinding, index: number): KvItem[] {
  const p = (child: string): string => indexPath("resources", index, child);
  return present(finding, [
    { label: "Cloud partition", path: p("cloud_partition") },
    { label: "Provider", path: p("provider") },
    { label: "Zone", path: p("zone") },
    { label: "Hostname", path: p("hostname") },
    { label: "IP", path: p("ip") },
    { label: "Namespace", path: p("namespace") },
    { label: "Version", path: p("version") },
    { label: "Labels", path: p("labels") },
    { label: "Is backed up", path: p("is_backed_up") },
    { label: "Owner name", path: p("owner.account.name") },
    {
      label: "Created time",
      path: p("created_time"),
      value: formatOcsfTime(getByPath(finding, p("created_time"))),
    },
  ]);
}

function AffectedResourcesTab({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const indices = rowIndices(finding, "resources");
  if (indices.length === 0) {
    return (
      <Box color="text-body-secondary" variant="p">
        This finding reports no affected resources.
      </Box>
    );
  }

  const p = (index: number, child: string): string => indexPath("resources", index, child);

  return (
    <SpaceBetween size="l">
      <SpaceBetween size="xs">
        <Box variant="h3">Affected resources</Box>
        <Box color="text-body-secondary">
          The resources that were the target of the activity that triggered this
          detection. Resources merely related to the activity are listed per evidence
          on the Threat tab.
        </Box>
        <Table
          variant="embedded"
          wrapLines
          items={indices}
          trackBy={(index) => String(index)}
          ariaLabels={{ tableLabel: "Affected resources" }}
          columnDefinitions={[
            {
              id: "name",
              header: "Name",
              isRowHeader: true,
              cell: (index) => <PathCell finding={finding} path={p(index, "name")} />,
            },
            {
              id: "type",
              header: "Type",
              cell: (index) => <PathCell finding={finding} path={p(index, "type")} />,
            },
            {
              id: "uid",
              header: "ID",
              cell: (index) => <PathCell finding={finding} path={p(index, "uid")} />,
            },
            {
              id: "uid_alt",
              header: "ARN",
              cell: (index) => <PathCell finding={finding} path={p(index, "uid_alt")} />,
            },
            {
              id: "region",
              header: "Region",
              cell: (index) => <PathCell finding={finding} path={p(index, "region")} />,
            },
            {
              id: "role",
              header: "Role",
              cell: (index) => resourceRoleCell(finding, index),
            },
            {
              id: "criticality",
              header: "Criticality",
              cell: (index) => resourceCriticalityCell(finding, index),
            },
            {
              id: "owner",
              header: "Owner",
              cell: (index) => (
                <PathCell finding={finding} path={p(index, "owner.account.uid")} />
              ),
            },
          ]}
        />
      </SpaceBetween>

      {indices.map((index) => {
        const extendedItems = resourceExtendedItems(finding, index);
        return (
          <ExpandableSection
            key={indexPath("resources", index)}
            variant="container"
            headerText={formatValue(getByPath(finding, p(index, "name")))}
            defaultExpanded={index === 0}
          >
            <SpaceBetween size="m">
              {extendedItems.length > 0 && (
                <JsonPathKeyValues
                  finding={finding}
                  items={extendedItems}
                  columns={2}
                  ariaLabel={`Resource ${index + 1} details`}
                />
              )}
              <ResourceTags finding={finding} resourceIndex={index} />
            </SpaceBetween>
          </ExpandableSection>
        );
      })}
    </SpaceBetween>
  );
}

// ---- The Threat tab ------------------------------------------------------

function ThreatTab({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  return (
    <SpaceBetween size="l">
      <DetectionSection finding={finding} />
      <EvidenceArtifactsSection finding={finding} />
      <AnomalyAnalysisSection finding={finding} />
      <MalwareSection finding={finding} />
    </SpaceBetween>
  );
}

// ---- The panel ----------------------------------------------------------

export const DetectionFindingPanel: React.FC<FindingPanelProps> = ({ finding }) => (
  <FindingLayout
    finding={finding}
    bucket={detectionBucket(finding)}
    extraMetadataItems={aggregationMetadataItems(finding)}
    extraMetadataPlacement="extended"
    overviewSections={[
      {
        title: "Threat",
        content: <ThreatOverviewSection finding={finding} />,
        viewDetailsTabId: CATEGORY_TAB_ID,
      },
      {
        title: "Observables",
        content: <ObservablesSection finding={finding} />,
      },
      {
        title: "Analyst notes",
        content: <AnalystNotesSection finding={finding} />,
      },
    ].filter(
      (section) => section.title === "Threat" || section.content !== null,
    )}
    categoryTab={{ content: <ThreatTab finding={finding} /> }}
    resourcesTabContent={<AffectedResourcesTab finding={finding} />}
  />
);

