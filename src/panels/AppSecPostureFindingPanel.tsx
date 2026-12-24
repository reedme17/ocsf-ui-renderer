// ---------------------------------------------------------------------------
// OCSF class 2007 — Application Security Posture Finding.
// Security Hub bucket: Application security (extends the Vulnerabilities view).
//
// Tabs (reference/rules.json, class 2007): Overview | Application | Resources.
//
// Overview "Application security" section (rules.json class 2007 rule 1), in
// order: Application (name + uid, version/type Badges) -> Business criticality
// -> Application risk (risk_level + risk_score Badge, risk_level_id map where
// 0 is Info) -> Owner -> Weakness (CWE Link, or CVE + CVSS when CVE-based;
// just_one constraint) -> Vulnerability title -> Category -> Fix available ->
// Fix coverage -> Affected code (X) -> Affected packages (X) -> Dependency
// chain -> Compliance. Then "View details" -> Application tab.
//
// Application TAB (rule 2) is four sections:
//   1. Application  — identity, SBOM, resource relationships (graph as tables)
//   2. Vulnerabilities — one expandable per vulnerabilities[i]
//   3. Compliance   — status, control, standards, checks
//   4. Detection    — the analytic that produced the finding
//
// The at_least_one constraint (rule 5) is over application/compliance/
// remediation/vulnerabilities: each section is individually conditional so an
// absent object produces no empty shell.
//
// Header, the mandated metadata block, Remediation, the Resources section/tab
// and "Show JSON" are inherited from FindingLayout. Every optional row is
// emitted only when its attribute is present, so a path is never annotated onto
// a value that is not there.
// ---------------------------------------------------------------------------

import type * as React from "react";

import Badge, { type BadgeProps } from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import Link from "@cloudscape-design/components/link";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";

import { CATEGORY_TAB_ID, FindingLayout } from "@/components/FindingLayout";
import {
  JsonPath,
  JsonPathKeyValues,
  type KvItem,
} from "@/components/JsonPathKeyValue";
import { RISK_LEVEL_ID, siblingCaption } from "@/ocsf/enums";
import {
  formatOcsfTime,
  formatValue,
  getArray,
  getByPath,
  indexPath,
} from "@/ocsf/paths";
import type { FindingPanelProps, OcsfFinding } from "@/types";

// ---- Small pure helpers ---------------------------------------------------

/** Indices of the array at `basePath` — the iteration list for a section. */
function rowIndices(finding: OcsfFinding, basePath: string): number[] {
  return getArray(finding, basePath).map((_element, index) => index);
}

/** True when the object/value at `path` is present. */
function present(finding: OcsfFinding, path: string): boolean {
  return getByPath(finding, path) !== undefined;
}

/**
 * `application.risk_level_id` uses the RISK_LEVEL scale (0 = Info, NOT the
 * severity map). Map it onto the shared severity Badge colours by rank.
 */
function riskLevelToBadgeColor(riskLevelId: unknown): BadgeProps["color"] {
  switch (riskLevelId) {
    case 4:
      return "severity-critical";
    case 3:
      return "severity-high";
    case 2:
      return "severity-medium";
    case 1:
      return "severity-low";
    default: // 0 Info, 99 Other, absent
      return "grey";
  }
}

/** `fix_coverage_id`: 1 Complete -> green, 2 Partial -> medium, 3 None -> high. */
function fixCoverageToBadgeColor(coverageId: unknown): BadgeProps["color"] {
  switch (coverageId) {
    case 1:
      return "green";
    case 2:
      return "severity-medium";
    case 3:
      return "severity-high";
    default:
      return "grey";
  }
}

// ---- Path-annotated table cell -------------------------------------------

/**
 * One table cell: the value at `path` with its JSON path beneath it. A table
 * cell's label is its column header, so the KvItem mechanism does not fit and
 * the annotation is attached with the exported `JsonPath` escape hatch.
 */
function PathCell({
  finding,
  path,
  children,
}: {
  finding: OcsfFinding;
  path: string;
  children?: React.ReactNode;
}): React.JSX.Element {
  return (
    <SpaceBetween size="xxxs">
      <Box>{children ?? formatValue(getByPath(finding, path))}</Box>
      <JsonPath path={path} />
    </SpaceBetween>
  );
}

/** A section heading + body inside a tab, matching FindingLayout's house style. */
function TabSection({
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

/** A bolded sub-heading + its JSON path, used to title a per-item block. */
function ItemHeading({
  finding,
  path,
}: {
  finding: OcsfFinding;
  path: string;
}): React.JSX.Element {
  return (
    <SpaceBetween size="xxxs">
      <Box variant="h4">{formatValue(getByPath(finding, path))}</Box>
      <JsonPath path={path} />
    </SpaceBetween>
  );
}

// ---- Weakness (the just_one {cwe, cve, advisory} constraint) --------------

/**
 * The "Weakness" row. The vulnerability object carries EXACTLY ONE of cwe / cve
 * / advisory (OCSF just_one constraint), so the present one is rendered:
 *   - CWE: uid as an external Link to cwe.src_url, caption beneath.
 *   - CVE: uid plus its highest CVSS base score as a severity Badge.
 * Emitted only when one is present, so no unresolved path is ever annotated.
 */
function weaknessItems(finding: OcsfFinding, vulnPath: string): KvItem[] {
  const cwePath = `${vulnPath}.cwe`;
  if (present(finding, cwePath)) {
    const uid = getByPath(finding, `${cwePath}.uid`);
    const srcUrl = getByPath(finding, `${cwePath}.src_url`);
    return [
      {
        label: "Weakness",
        value:
          typeof srcUrl === "string" ? (
            <Link href={srcUrl} external target="_blank">
              {formatValue(uid)}
            </Link>
          ) : (
            formatValue(uid)
          ),
        pathNote: `${cwePath}.uid, ${cwePath}.src_url`,
      },
      { label: "Weakness description", path: `${cwePath}.caption` },
    ];
  }

  const cvePath = `${vulnPath}.cve`;
  if (present(finding, cvePath)) {
    const items: KvItem[] = [{ label: "CVE", path: `${cvePath}.uid` }];
    const scorePath = `${cvePath}.cvss[0].base_score`;
    if (present(finding, scorePath)) {
      items.push({ label: "CVSS base score", path: scorePath });
    }
    return items;
  }

  return [];
}

// ---- Fix availability / coverage ------------------------------------------

function fixItems(finding: OcsfFinding, vulnPath: string): KvItem[] {
  const items: KvItem[] = [];

  const fixAvailPath = `${vulnPath}.is_fix_available`;
  const fixAvail = getByPath(finding, fixAvailPath);
  if (fixAvail !== undefined) {
    items.push({
      label: "Fix available",
      value: (
        <StatusIndicator type={fixAvail === true ? "success" : "warning"}>
          {formatValue(fixAvail)}
        </StatusIndicator>
      ),
      path: fixAvailPath,
    });
  }

  const coveragePath = `${vulnPath}.fix_coverage`;
  const coverageIdPath = `${vulnPath}.fix_coverage_id`;
  if (present(finding, coveragePath) || present(finding, coverageIdPath)) {
    const coverageId = getByPath(finding, coverageIdPath);
    items.push({
      label: "Fix coverage",
      value: (
        <Badge color={fixCoverageToBadgeColor(coverageId)}>
          {siblingCaption(
            { 0: "Unknown", 1: "Complete", 2: "Partial", 3: "None", 99: "Other" },
            getByPath(finding, coveragePath),
            coverageId,
          )}
        </Badge>
      ),
      pathNote: `${coveragePath}, ${coverageIdPath}`,
    });
  }

  return items;
}

// ---- Affected code (SAST payload) -----------------------------------------

/**
 * "Affected code (X)" — the SAST payload. One block per entry: bolded file name,
 * then File path, Location (line/col ranges DERIVED from four source paths, all
 * annotated), Rule (name + uid), Rule category, Owner. `detailed` adds the extra
 * attributes rule 2 lists for the Application tab.
 */
function AffectedCode({
  finding,
  vulnPath,
  detailed,
}: {
  finding: OcsfFinding;
  vulnPath: string;
  detailed: boolean;
}): React.JSX.Element | null {
  const basePath = `${vulnPath}.affected_code`;
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Affected code (${indices.length})`} defaultExpanded>
      <SpaceBetween size="m">
        <JsonPath path={basePath} />
        {indices.map((index) => {
          const p = (child: string): string => indexPath(basePath, index, child);

          const startLine = getByPath(finding, p("start_line"));
          const endLine = getByPath(finding, p("end_line"));
          const startCol = getByPath(finding, p("start_column"));
          const endCol = getByPath(finding, p("end_column"));

          const items: KvItem[] = [
            { label: "File path", path: p("file.path") },
            {
              label: "Location",
              value: `line ${formatValue(startLine)}-${formatValue(endLine)}, col ${formatValue(
                startCol,
              )}-${formatValue(endCol)}`,
              pathNote: [
                p("start_line"),
                p("end_line"),
                p("start_column"),
                p("end_column"),
              ].join(", "),
            },
            {
              label: "Rule",
              value: `${formatValue(getByPath(finding, p("rule.name")))} (${formatValue(
                getByPath(finding, p("rule.uid")),
              )})`,
              pathNote: `${p("rule.name")}, ${p("rule.uid")}`,
            },
          ];
          if (present(finding, p("rule.category"))) {
            items.push({ label: "Rule category", path: p("rule.category") });
          }
          if (present(finding, p("owner.name"))) {
            items.push({ label: "Owner", path: p("owner.name") });
          }
          if (detailed && present(finding, p("file.type"))) {
            items.push({ label: "File type", path: p("file.type") });
          }
          if (detailed && present(finding, p("remediation.desc"))) {
            items.push({ label: "Remediation", path: p("remediation.desc") });
          }

          return (
            <SpaceBetween size="xs" key={indexPath(basePath, index)}>
              <ItemHeading finding={finding} path={p("file.name")} />
              <JsonPathKeyValues
                finding={finding}
                items={items}
                ariaLabel={`Affected code ${index + 1}`}
              />
            </SpaceBetween>
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- Affected packages (SCA payload) --------------------------------------

function AffectedPackages({
  finding,
  vulnPath,
  detailed,
}: {
  finding: OcsfFinding;
  vulnPath: string;
  detailed: boolean;
}): React.JSX.Element | null {
  const basePath = `${vulnPath}.affected_packages`;
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Affected packages (${indices.length})`} defaultExpanded>
      <SpaceBetween size="m">
        <JsonPath path={basePath} />
        {indices.map((index) => {
          const p = (child: string): string => indexPath(basePath, index, child);

          const items: KvItem[] = [
            {
              label: "Installed version / Fixed in version",
              value: `${formatValue(getByPath(finding, p("version")))} / ${formatValue(
                getByPath(finding, p("fixed_in_version")),
              )}`,
              pathNote: `${p("version")}, ${p("fixed_in_version")}`,
            },
          ];
          const optional: readonly (readonly [string, string])[] = [
            ["Package URL", p("purl")],
            ["Package manager", p("package_manager")],
            ["License", p("license")],
            ["Path", p("path")],
            ["Type", p("type")],
          ];
          for (const [label, path] of optional) {
            if (present(finding, path)) {
              items.push({ label, path });
            }
          }
          if (detailed) {
            for (const [label, path] of [
              ["Architecture", p("architecture")],
              ["CPE", p("cpe_name")],
              ["Vendor", p("vendor_name")],
              ["UID", p("uid")],
            ] as const) {
              if (present(finding, path)) {
                items.push({ label, path });
              }
            }
            if (present(finding, p("remediation.desc"))) {
              items.push({ label: "Remediation", path: p("remediation.desc") });
            }
          }

          return (
            <SpaceBetween size="xs" key={indexPath(basePath, index)}>
              <ItemHeading finding={finding} path={p("name")} />
              <JsonPathKeyValues
                finding={finding}
                items={items}
                ariaLabel={`Affected package ${index + 1}`}
              />
            </SpaceBetween>
          );
        })}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- Overview > Application security section ------------------------------

/** application.version + application.type as grey Badges beside the app name. */
function applicationHeadItems(finding: OcsfFinding): KvItem[] {
  const versionBadge = present(finding, "application.version") ? (
    <Badge color="grey">{formatValue(getByPath(finding, "application.version"))}</Badge>
  ) : null;
  const typeBadge = present(finding, "application.type") ? (
    <Badge color="grey">{formatValue(getByPath(finding, "application.type"))}</Badge>
  ) : null;

  const items: KvItem[] = [
    {
      label: "Application",
      value: (
        <SpaceBetween size="xxxs">
          <Box variant="strong">{formatValue(getByPath(finding, "application.name"))}</Box>
          <Box color="text-body-secondary" fontSize="body-s">
            {formatValue(getByPath(finding, "application.uid"))}
          </Box>
          {(versionBadge || typeBadge) && (
            <SpaceBetween size="xxs" direction="horizontal">
              {versionBadge}
              {typeBadge}
            </SpaceBetween>
          )}
        </SpaceBetween>
      ),
      pathNote: "application.name, application.uid, application.version, application.type",
    },
  ];

  if (present(finding, "application.criticality")) {
    items.push({
      label: "Business criticality",
      value: <Badge color="blue">{formatValue(getByPath(finding, "application.criticality"))}</Badge>,
      path: "application.criticality",
    });
  }

  if (present(finding, "application.risk_level_id") || present(finding, "application.risk_score")) {
    const riskId = getByPath(finding, "application.risk_level_id");
    items.push({
      label: "Application risk",
      value: (
        <Badge color={riskLevelToBadgeColor(riskId)}>
          {`${siblingCaption(
            RISK_LEVEL_ID,
            getByPath(finding, "application.risk_level"),
            riskId,
          )} (${formatValue(getByPath(finding, "application.risk_score"))})`}
        </Badge>
      ),
      pathNote: "application.risk_level, application.risk_level_id, application.risk_score",
    });
  }

  if (present(finding, "application.owner.name")) {
    items.push({
      label: "Owner",
      value: `${formatValue(getByPath(finding, "application.owner.name"))}${
        present(finding, "application.owner.email_addr")
          ? ` (${formatValue(getByPath(finding, "application.owner.email_addr"))})`
          : ""
      }`,
      pathNote: "application.owner.name, application.owner.email_addr",
    });
  }

  return items;
}

/** The compliance summary rows shared by Overview and the Application tab. */
function complianceSummaryItems(finding: OcsfFinding): KvItem[] {
  const items: KvItem[] = [];
  if (present(finding, "compliance.status") || present(finding, "compliance.status_id")) {
    const passId = getByPath(finding, "compliance.status_id");
    items.push({
      label: "Compliance status",
      value: (
        <StatusIndicator type={passId === 1 ? "success" : passId === 2 ? "warning" : "error"}>
          {siblingCaption(
            { 0: "Unknown", 1: "Pass", 2: "Warning", 3: "Fail", 99: "Other" },
            getByPath(finding, "compliance.status"),
            passId,
          )}
        </StatusIndicator>
      ),
      pathNote: "compliance.status, compliance.status_id",
    });
  }
  for (const [label, path] of [
    ["Control", "compliance.control"],
    ["Standards", "compliance.standards"],
    ["Requirements", "compliance.requirements"],
  ] as const) {
    if (present(finding, path)) {
      items.push({ label, path });
    }
  }
  return items;
}

function ApplicationSecurityOverview({
  finding,
  vulnPath,
}: {
  finding: OcsfFinding;
  vulnPath: string;
}): React.JSX.Element {
  const summaryItems: KvItem[] = [
    ...weaknessItems(finding, vulnPath),
    ...(present(finding, `${vulnPath}.title`)
      ? [{ label: "Vulnerability title", path: `${vulnPath}.title` }]
      : []),
    ...(present(finding, `${vulnPath}.category`)
      ? [{ label: "Category", path: `${vulnPath}.category` }]
      : []),
    ...fixItems(finding, vulnPath),
  ];

  return (
    <SpaceBetween size="m">
      <JsonPathKeyValues
        finding={finding}
        items={applicationHeadItems(finding)}
        ariaLabel="Application summary"
      />
      {summaryItems.length > 0 && (
        <JsonPathKeyValues
          finding={finding}
          items={summaryItems}
          ariaLabel="Weakness summary"
        />
      )}
      <AffectedCode finding={finding} vulnPath={vulnPath} detailed={false} />
      <AffectedPackages finding={finding} vulnPath={vulnPath} detailed={false} />
      {present(finding, `${vulnPath}.dependency_chain`) && (
        <JsonPathKeyValues
          finding={finding}
          items={[{ label: "Dependency chain", path: `${vulnPath}.dependency_chain` }]}
          ariaLabel="Dependency chain"
        />
      )}
      {complianceSummaryItems(finding).length > 0 && (
        <JsonPathKeyValues
          finding={finding}
          items={complianceSummaryItems(finding)}
          ariaLabel="Compliance summary"
        />
      )}
    </SpaceBetween>
  );
}

// ---- Application tab: Section 1 (Application identity + SBOM + graph) ------

/** A generic key/value Table over an array of objects, with per-cell paths. */
function ObjectTable({
  finding,
  basePath,
  columns,
  ariaLabel,
}: {
  finding: OcsfFinding;
  basePath: string;
  columns: readonly (readonly [string, string])[]; // [header, childPath]
  ariaLabel: string;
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
      ariaLabels={{ tableLabel: ariaLabel }}
      columnDefinitions={columns.map(([header, child], columnIndex) => ({
        id: `${ariaLabel}-${String(columnIndex)}`,
        header,
        isRowHeader: columnIndex === 0,
        cell: (index: number) => (
          <PathCell finding={finding} path={indexPath(basePath, index, child)} />
        ),
      }))}
    />
  );
}

function SbomSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  if (!present(finding, "application.sbom")) {
    return null;
  }
  const items: KvItem[] = [
    { label: "Format", path: "application.sbom.type" },
    { label: "Spec version", path: "application.sbom.version" },
  ];
  if (present(finding, "application.sbom.uid")) {
    items.push({ label: "SBOM ID", path: "application.sbom.uid" });
  }
  if (present(finding, "application.sbom.created_time")) {
    items.push({
      label: "Generated",
      value: formatOcsfTime(getByPath(finding, "application.sbom.created_time")),
      pathNote: "application.sbom.created_time",
    });
  }
  if (present(finding, "application.sbom.product.name")) {
    items.push({ label: "Generator", path: "application.sbom.product.name" });
  }
  if (present(finding, "application.sbom.package.name")) {
    items.push({
      label: "Root package",
      value: `${formatValue(getByPath(finding, "application.sbom.package.name"))} ${formatValue(
        getByPath(finding, "application.sbom.package.version"),
      )}`,
      pathNote: "application.sbom.package.name, application.sbom.package.version",
    });
  }

  const componentIndices = rowIndices(finding, "application.sbom.software_components");

  return (
    <ExpandableSection headerText="Software Bill of Materials">
      <SpaceBetween size="m">
        <JsonPathKeyValues finding={finding} items={items} columns={2} ariaLabel="SBOM" />
        {componentIndices.length > 0 && (
          <SpaceBetween size="xs">
            <Box variant="h5">{`Software components (${componentIndices.length})`}</Box>
            <ObjectTable
              finding={finding}
              basePath="application.sbom.software_components"
              ariaLabel="Software components"
              columns={[
                ["Name", "name"],
                ["Version", "version"],
                ["Type", "type"],
                ["License", "license"],
                ["Package URL", "purl"],
                ["Relationship", "relationship"],
              ]}
            />
          </SpaceBetween>
        )}
      </SpaceBetween>
    </ExpandableSection>
  );
}

function RelationshipSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const base = "application.resource_relationship";
  if (!present(finding, base)) {
    return null;
  }
  const items: KvItem[] = [];
  for (const [label, child] of [
    ["Graph name", "name"],
    ["Description", "desc"],
    ["Directed", "is_directed"],
    ["Query language", "query_language"],
  ] as const) {
    if (present(finding, `${base}.${child}`)) {
      items.push({ label, path: `${base}.${child}` });
    }
  }

  return (
    <ExpandableSection headerText="Application relationships">
      <SpaceBetween size="m">
        {items.length > 0 && (
          <JsonPathKeyValues finding={finding} items={items} columns={2} ariaLabel="Graph" />
        )}
        {rowIndices(finding, `${base}.nodes`).length > 0 && (
          <SpaceBetween size="xs">
            <Box variant="h5">Nodes</Box>
            <ObjectTable
              finding={finding}
              basePath={`${base}.nodes`}
              ariaLabel="Graph nodes"
              columns={[
                ["Name", "name"],
                ["ID", "uid"],
                ["Type", "type"],
              ]}
            />
          </SpaceBetween>
        )}
        {rowIndices(finding, `${base}.edges`).length > 0 && (
          <SpaceBetween size="xs">
            <Box variant="h5">Edges</Box>
            <ObjectTable
              finding={finding}
              basePath={`${base}.edges`}
              ariaLabel="Graph edges"
              columns={[
                ["Source", "source"],
                ["Target", "target"],
                ["Relation", "relation"],
              ]}
            />
          </SpaceBetween>
        )}
      </SpaceBetween>
    </ExpandableSection>
  );
}

function ApplicationSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  if (!present(finding, "application")) {
    return null;
  }

  const items: KvItem[] = [];
  const rows: readonly (readonly [string, string])[] = [
    ["Name", "application.name"],
    ["Application ID", "application.uid"],
    ["Type", "application.type"],
    ["Version", "application.version"],
    ["Description", "application.desc"],
    ["Business criticality", "application.criticality"],
    ["Owner", "application.owner.name"],
    ["Owner email", "application.owner.email_addr"],
    ["Group", "application.group.name"],
    ["Hostname", "application.hostname"],
    ["Region", "application.region"],
  ];
  for (const [label, path] of rows) {
    if (present(finding, path)) {
      items.push({ label, path });
    }
  }
  if (present(finding, "application.url.url_string")) {
    const url = getByPath(finding, "application.url.url_string");
    items.push({
      label: "URL",
      value:
        typeof url === "string" ? (
          <Link href={url} external target="_blank">
            {url}
          </Link>
        ) : (
          formatValue(url)
        ),
      path: "application.url.url_string",
    });
  }
  if (present(finding, "application.product.name")) {
    items.push({
      label: "Product",
      value: `${formatValue(getByPath(finding, "application.product.name"))} ${formatValue(
        getByPath(finding, "application.product.version"),
      )}`,
      pathNote: "application.product.name, application.product.vendor_name, application.product.version",
    });
  }
  if (present(finding, "application.labels")) {
    items.push({ label: "Labels", path: "application.labels" });
  }

  return (
    <TabSection title="Application">
      <SpaceBetween size="m">
        <JsonPathKeyValues finding={finding} items={items} columns={2} ariaLabel="Application" />
        {rowIndices(finding, "application.tags").length > 0 && (
          <SpaceBetween size="xs">
            <Box variant="h5">Tags</Box>
            <ObjectTable
              finding={finding}
              basePath="application.tags"
              ariaLabel="Application tags"
              columns={[
                ["Name", "name"],
                ["Value", "value"],
              ]}
            />
          </SpaceBetween>
        )}
        <SbomSection finding={finding} />
        <RelationshipSection finding={finding} />
      </SpaceBetween>
    </TabSection>
  );
}

// ---- Application tab: Section 2 (Vulnerabilities) -------------------------

function VulnerabilityDetail({
  finding,
  index,
}: {
  finding: OcsfFinding;
  index: number;
}): React.JSX.Element {
  const vulnPath = indexPath("vulnerabilities", index);

  const detailItems: KvItem[] = [
    ...weaknessItems(finding, vulnPath),
    ...(present(finding, `${vulnPath}.desc`)
      ? [{ label: "Description", path: `${vulnPath}.desc` }]
      : []),
    ...(present(finding, `${vulnPath}.severity`)
      ? [{ label: "Severity (vendor-assigned)", path: `${vulnPath}.severity` }]
      : []),
    ...(present(finding, `${vulnPath}.category`)
      ? [{ label: "Category", path: `${vulnPath}.category` }]
      : []),
    ...(present(finding, `${vulnPath}.vendor_name`)
      ? [{ label: "Vendor", path: `${vulnPath}.vendor_name` }]
      : []),
    ...fixItems(finding, vulnPath),
    ...(present(finding, `${vulnPath}.is_exploit_available`)
      ? [
          {
            label: "Exploit available",
            value: (
              <StatusIndicator
                type={
                  getByPath(finding, `${vulnPath}.is_exploit_available`) === true
                    ? "error"
                    : "success"
                }
              >
                {formatValue(getByPath(finding, `${vulnPath}.is_exploit_available`))}
              </StatusIndicator>
            ),
            path: `${vulnPath}.is_exploit_available`,
          },
        ]
      : []),
  ];

  // References as one annotated Link per element.
  const referenceRows: KvItem[] = getArray(finding, `${vulnPath}.references`).map(
    (ref, refIndex) => {
      const path = indexPath(`${vulnPath}.references`, refIndex);
      return {
        label: refIndex === 0 ? "References" : "",
        ...(typeof ref === "string"
          ? {
              value: (
                <Link href={ref} external target="_blank">
                  {ref}
                </Link>
              ),
            }
          : {}),
        path,
      };
    },
  );

  const uidPath = present(finding, `${vulnPath}.cwe.uid`)
    ? `${vulnPath}.cwe.uid`
    : `${vulnPath}.cve.uid`;
  const title = `${formatValue(getByPath(finding, uidPath))} — ${formatValue(
    getByPath(finding, `${vulnPath}.title`),
  )}`;

  return (
    <ExpandableSection headerText={title} defaultExpanded={index === 0} variant="container">
      <SpaceBetween size="m">
        <JsonPath path={vulnPath} />
        <JsonPathKeyValues
          finding={finding}
          items={[...detailItems, ...referenceRows]}
          ariaLabel={`Vulnerability ${index + 1}`}
        />
        <AffectedCode finding={finding} vulnPath={vulnPath} detailed />
        <AffectedPackages finding={finding} vulnPath={vulnPath} detailed />
        {present(finding, `${vulnPath}.dependency_chain`) && (
          <JsonPathKeyValues
            finding={finding}
            items={[{ label: "Dependency chain", path: `${vulnPath}.dependency_chain` }]}
            ariaLabel="Dependency chain"
          />
        )}
      </SpaceBetween>
    </ExpandableSection>
  );
}

function VulnerabilitiesSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, "vulnerabilities");
  if (indices.length === 0) {
    return null;
  }
  return (
    <TabSection title="Vulnerabilities">
      <SpaceBetween size="m">
        {indices.map((index) => (
          <VulnerabilityDetail
            key={indexPath("vulnerabilities", index)}
            finding={finding}
            index={index}
          />
        ))}
      </SpaceBetween>
    </TabSection>
  );
}

// ---- Application tab: Section 3 (Compliance) ------------------------------

function ComplianceSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  if (!present(finding, "compliance")) {
    return null;
  }

  const items = [...complianceSummaryItems(finding)];
  for (const [label, path] of [
    ["Category", "compliance.category"],
    ["Description", "compliance.desc"],
  ] as const) {
    if (present(finding, path)) {
      items.push({ label, path });
    }
  }

  const checkIndices = rowIndices(finding, "compliance.checks");

  return (
    <TabSection title="Compliance">
      <SpaceBetween size="m">
        <JsonPathKeyValues finding={finding} items={items} ariaLabel="Compliance" />
        {checkIndices.length > 0 && (
          <ExpandableSection headerText={`Checks (${checkIndices.length})`} defaultExpanded>
            <ObjectTable
              finding={finding}
              basePath="compliance.checks"
              ariaLabel="Compliance checks"
              columns={[
                ["ID", "uid"],
                ["Name", "name"],
                ["Status", "status"],
                ["Severity", "severity"],
                ["Standards", "standards"],
              ]}
            />
          </ExpandableSection>
        )}
      </SpaceBetween>
    </TabSection>
  );
}

// ---- Application tab: Section 4 (Detection) -------------------------------

function DetectionSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const base = "finding_info.analytic";
  if (!present(finding, base)) {
    return null;
  }
  const items: KvItem[] = [];
  for (const [label, child] of [
    ["Analytic name", "name"],
    ["Analytic ID", "uid"],
    ["Type", "type"],
    ["State", "state"],
    ["Version", "version"],
    ["Category", "category"],
  ] as const) {
    if (present(finding, `${base}.${child}`)) {
      items.push({ label, path: `${base}.${child}` });
    }
  }
  return (
    <TabSection title="Detection">
      <JsonPathKeyValues finding={finding} items={items} columns={2} ariaLabel="Detection" />
    </TabSection>
  );
}

// ---- Application tab -------------------------------------------------------

function ApplicationTab({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  return (
    <SpaceBetween size="xl">
      <ApplicationSection finding={finding} />
      <VulnerabilitiesSection finding={finding} />
      <ComplianceSection finding={finding} />
      <DetectionSection finding={finding} />
    </SpaceBetween>
  );
}

// ---- Resources tab extras --------------------------------------------------

/**
 * The rules ask the Resources tab to add Role and Criticality badges (both
 * class-specific enums) plus Provider to each resource card. Present-only, so a
 * resource without them contributes no unresolved path.
 */
function resourceExtraItems(finding: OcsfFinding, resourceIndex: number): KvItem[] {
  const p = (child: string): string => indexPath("resources", resourceIndex, child);
  const items: KvItem[] = [];

  if (present(finding, p("role"))) {
    items.push({ label: "Role", path: p("role") });
  }
  if (present(finding, p("criticality"))) {
    items.push({
      label: "Criticality",
      value: <Badge color="blue">{formatValue(getByPath(finding, p("criticality")))}</Badge>,
      path: p("criticality"),
    });
  }
  if (present(finding, p("provider"))) {
    items.push({ label: "Provider", path: p("provider") });
  }
  return items;
}

// ---- The panel ------------------------------------------------------------

export const AppSecPostureFindingPanel: React.FC<FindingPanelProps> = ({ finding }) => {
  const vulnPath = "vulnerabilities[0]";
  const hasVulnerability = rowIndices(finding, "vulnerabilities").length > 0;

  // at_least_one over application/compliance/remediation/vulnerabilities: show
  // the Overview class section only when it would carry real payload.
  const hasOverviewPayload =
    present(finding, "application") ||
    hasVulnerability ||
    present(finding, "compliance");

  const overviewSections = hasOverviewPayload
    ? [
        {
          title: "Application security",
          content: <ApplicationSecurityOverview finding={finding} vulnPath={vulnPath} />,
          viewDetailsTabId: CATEGORY_TAB_ID,
        },
      ]
    : [];

  return (
    <FindingLayout
      finding={finding}
      bucket="Application security"
      overviewSections={overviewSections}
      categoryTab={{ content: <ApplicationTab finding={finding} /> }}
      resourceDetailItems={(resourceIndex) => resourceExtraItems(finding, resourceIndex)}
    />
  );
};

