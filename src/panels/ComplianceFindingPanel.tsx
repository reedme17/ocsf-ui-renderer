// ---------------------------------------------------------------------------
// OCSF class 2003 — Compliance Finding.
// Security Hub product-view bucket: Posture management.
//
// Tabs (reference/rules.json, class 2003): Overview + Resources ONLY. This
// class deliberately has NO class-specific tab ("limited information content"),
// so this panel passes no `categoryTab` — its whole class-specific payload is
// the "Compliance" section on the Overview tab.
//
// Overview > Compliance field order is normative (rules.json 2003 rule 2, and
// the legacy sample pages agree):
//   Status -> Control -> Config rule -> Control parameters (X) -> Standards ->
//   Requirements -> [Checks (X)] -> [Evidence artifacts (X)]
// Everything after Control parameters is conditional on its source attribute
// being present, so the three ported samples (which carry none of the optional
// attributes) render exactly the legacy field set and nothing more.
//
// Everything else — header, the mandated metadata block, Remediation, the
// Resources section and tab, "Show JSON" — is inherited from FindingLayout.
// ---------------------------------------------------------------------------

import type * as React from "react";

import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";

import { FindingLayout } from "@/components/FindingLayout";
import {
  JsonPath,
  JsonPathKeyValueGroups,
  JsonPathKeyValues,
  type KvGroup,
  type KvItem,
} from "@/components/JsonPathKeyValue";
import {
  complianceStatusToStatusIndicatorType,
  severityToBadgeColor,
  siblingCaption,
  COMPLIANCE_STATUS_ID,
  SEVERITY_ID,
} from "@/ocsf/enums";
import {
  formatValue,
  getArray,
  getByPath,
  getObject,
  getString,
  indexPath,
} from "@/ocsf/paths";
import type { FindingPanelProps, OcsfFinding } from "@/types";

// ---- Small pure helpers ---------------------------------------------------

/** "src_endpoint" -> "Src endpoint". Used for data-driven row labels. */
function humanizeKey(key: string): string {
  const spaced = key.split("_").join(" ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/**
 * A `compliance.status` / `compliance.status_id` pair as a StatusIndicator.
 * NOTE the scale: compliance status is Pass / Warning / Fail, a DIFFERENT enum
 * from the event-level `status_id` (New / In Progress / Resolved ...), hence the
 * dedicated mapper.
 */
function complianceStatusIndicator(
  finding: OcsfFinding,
  statusPath: string,
  statusIdPath: string,
): React.JSX.Element {
  const statusId = getByPath(finding, statusIdPath);
  return (
    <StatusIndicator type={complianceStatusToStatusIndicatorType(statusId)}>
      {siblingCaption(COMPLIANCE_STATUS_ID, getByPath(finding, statusPath), statusId)}
    </StatusIndicator>
  );
}

/** A severity sibling pair as a severity-coloured Badge. */
function severityBadge(
  finding: OcsfFinding,
  severityPath: string,
  severityIdPath: string,
): React.JSX.Element {
  const severityId = getByPath(finding, severityIdPath);
  return (
    <Badge color={severityToBadgeColor(severityId)}>
      {siblingCaption(SEVERITY_ID, getByPath(finding, severityPath), severityId)}
    </Badge>
  );
}

/**
 * "Config rule" reads finding_info.analytic.name and falls back to
 * compliance.checks[0].uid (rules.json 2003 rule 2). The path is chosen from the
 * data, so the annotation always names the attribute actually displayed.
 */
function configRuleItem(finding: OcsfFinding): KvItem {
  const path =
    getString(finding, "finding_info.analytic.name") !== undefined
      ? "finding_info.analytic.name"
      : "compliance.checks[0].uid";
  return { label: "Config rule", path };
}

/**
 * Fan an array attribute out into one path-annotated row per element, the way
 * the legacy pages did: the label sits on the first row and continuation rows
 * leave it blank, so each element still shows its OWN indexed JSON path
 * (compliance.standards[0], compliance.standards[1], ...).
 *
 * The rows are generated from the elements that actually exist, so a missing or
 * empty array contributes no rows at all and no unresolvable path.
 */
function arrayRows(finding: OcsfFinding, basePath: string, label: string): KvItem[] {
  return getArray(finding, basePath).map((_element, index) => ({
    label: index === 0 ? label : "",
    path: indexPath(basePath, index),
  }));
}

/** Indices of the elements at `basePath` — the item list for a nested Table. */
function rowIndices(finding: OcsfFinding, basePath: string): number[] {
  return getArray(finding, basePath).map((_element, index) => index);
}

// ---- Path-annotated table cell -------------------------------------------

/**
 * One table cell: the value at `path` with its JSON path beneath it. Tables are
 * the one place a value does not travel with a KeyValuePairs label, so the
 * annotation is attached here with the exported `JsonPath` escape hatch.
 */
function PathCell({
  finding,
  path,
  children,
}: {
  finding: OcsfFinding;
  path: string;
  /** Rich rendering of the value; defaults to the formatted raw value. */
  children?: React.ReactNode;
}): React.JSX.Element {
  return (
    <SpaceBetween size="xxxs">
      <Box>{children ?? formatValue(getByPath(finding, path))}</Box>
      <JsonPath path={path} />
    </SpaceBetween>
  );
}

// ---- Control parameters --------------------------------------------------

/**
 * "Control parameters (X)" — an expandable holding a nested Name / Value table
 * over compliance.control_parameters[i] (rules.json 2003 rule 2, and the legacy
 * Posture management rule 1). Rendered only when the attribute is present.
 */
function ControlParameters({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "compliance.control_parameters";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Control parameters (${indices.length})`}>
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Control parameters" }}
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

// ---- Checks --------------------------------------------------------------

/**
 * "Checks (X)" — the individual checks rolled up into this compliance result
 * (rules.json 2003 rule 2). Status and Severity render as a StatusIndicator and
 * a severity Badge respectively, each still annotated with its own path.
 */
function ComplianceChecks({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const basePath = "compliance.checks";
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Checks (${indices.length})`}>
      <Table
        variant="embedded"
        wrapLines
        items={indices}
        trackBy={(index) => String(index)}
        ariaLabels={{ tableLabel: "Compliance checks" }}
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
            id: "uid",
            header: "ID",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "uid")} />
            ),
          },
          {
            id: "status",
            header: "Status",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "status")}>
                {complianceStatusIndicator(
                  finding,
                  indexPath(basePath, index, "status"),
                  indexPath(basePath, index, "status_id"),
                )}
              </PathCell>
            ),
          },
          {
            id: "severity",
            header: "Severity",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "severity")}>
                {severityBadge(
                  finding,
                  indexPath(basePath, index, "severity"),
                  indexPath(basePath, index, "severity_id"),
                )}
              </PathCell>
            ),
          },
          {
            id: "standards",
            header: "Standards",
            cell: (index) => (
              <PathCell finding={finding} path={indexPath(basePath, index, "standards")} />
            ),
          },
        ]}
      />
    </ExpandableSection>
  );
}

// ---- Evidence artifacts --------------------------------------------------

/**
 * Flatten an object at `basePath` down to its LEAVES, one KvItem per leaf.
 *
 * Recursing to leaves rather than stopping at the first nested object matters
 * for two reasons: a leaf renders as a readable value instead of a blob of
 * JSON, and the annotation names the exact attribute shown
 * ("evidences[0].actor.user.name", not "evidences[0].actor.user"). Arrays are
 * treated as leaves — formatValue joins them, and the array path is still the
 * honest source of what is displayed.
 *
 * `labelPrefix` accumulates the humanized sub-path so a leaf label reads
 * "User name" rather than an ambiguous "Name".
 */
function leafItems(
  finding: OcsfFinding,
  basePath: string,
  labelPrefix: readonly string[] = [],
): KvItem[] {
  const object = getObject(finding, basePath);
  if (!object) {
    return [];
  }

  const items: KvItem[] = [];
  for (const key of Object.keys(object)) {
    const childPath = `${basePath}.${key}`;
    if (getObject(finding, childPath)) {
      items.push(...leafItems(finding, childPath, [...labelPrefix, key]));
    } else {
      const parts = [...labelPrefix, key];
      items.push({ label: humanizeKey(parts.join("_")), path: childPath });
    }
  }
  return items;
}

/**
 * rules.json 2003 rule 3: class 2003 is one of only two classes that can carry
 * `evidences[]` (2004 is the other). When present it is APPENDED to the
 * Compliance section — it must not become a third tab.
 *
 * The groups are derived from the keys actually present in the document rather
 * than from a hardcoded field list: each nested object (Actor, API, Source
 * endpoint, ...) becomes a titled group of its leaves, and the evidence's own
 * scalars lead. Every annotation is therefore a path built from a key that
 * provably exists, whatever shape of evidence a producer sends.
 */
function evidenceGroups(finding: OcsfFinding, index: number): KvGroup[] {
  const basePath = indexPath("evidences", index);
  const evidence = getObject(finding, basePath);
  if (!evidence) {
    return [];
  }

  const scalarItems: KvItem[] = [];
  const nestedGroups: KvGroup[] = [];

  for (const key of Object.keys(evidence)) {
    const childPath = `${basePath}.${key}`;
    if (getObject(finding, childPath)) {
      nestedGroups.push({
        title: humanizeKey(key),
        items: leafItems(finding, childPath),
      });
    } else {
      scalarItems.push({ label: humanizeKey(key), path: childPath });
    }
  }

  return scalarItems.length > 0
    ? [{ title: "Evidence", items: scalarItems }, ...nestedGroups]
    : nestedGroups;
}

function EvidenceArtifacts({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, "evidences");
  if (indices.length === 0) {
    return null;
  }

  return (
    <ExpandableSection headerText={`Evidence artifacts (${indices.length})`}>
      <SpaceBetween size="m">
        {indices.map((index) => (
          <ExpandableSection
            key={indexPath("evidences", index)}
            variant="footer"
            headerText={`Evidence ${index + 1}`}
          >
            <JsonPathKeyValueGroups
              finding={finding}
              groups={evidenceGroups(finding, index)}
              columns={2}
              ariaLabel={`Evidence artifact ${index + 1}`}
            />
          </ExpandableSection>
        ))}
      </SpaceBetween>
    </ExpandableSection>
  );
}

// ---- The Compliance section ---------------------------------------------

/** The class-specific Overview section, in the rules-mandated field order. */
function ComplianceSection({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const headItems: KvItem[] = [
    {
      label: "Status",
      value: complianceStatusIndicator(finding, "compliance.status", "compliance.status_id"),
      pathNote: "compliance.status",
    },
    { label: "Control", path: "compliance.control" },
    configRuleItem(finding),
  ];

  const listItems: KvItem[] = [
    ...arrayRows(finding, "compliance.standards", "Standards"),
    ...arrayRows(finding, "compliance.requirements", "Requirements"),
  ];

  return (
    <SpaceBetween size="s">
      <JsonPathKeyValues
        finding={finding}
        items={headItems}
        ariaLabel="Compliance result"
      />
      <ControlParameters finding={finding} />
      {listItems.length > 0 && (
        <JsonPathKeyValues
          finding={finding}
          items={listItems}
          ariaLabel="Compliance standards and requirements"
        />
      )}
      <ComplianceChecks finding={finding} />
      <EvidenceArtifacts finding={finding} />
    </SpaceBetween>
  );
}

// ---- Resource tags -------------------------------------------------------

/**
 * The legacy Resources tab showed each resource's tags as a nested Key / Value
 * table, so that is carried over as an extra row per resource card. Returns no
 * rows when the resource carries no tags (samples 2 and 3).
 */
function resourceTagRows(finding: OcsfFinding, resourceIndex: number): KvItem[] {
  const basePath = indexPath("resources", resourceIndex, "tags");
  const indices = rowIndices(finding, basePath);
  if (indices.length === 0) {
    return [];
  }

  return [
    {
      label: `Tags (${indices.length})`,
      pathNote: basePath,
      value: (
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
      ),
    },
  ];
}

// ---- The panel ----------------------------------------------------------

export const ComplianceFindingPanel: React.FC<FindingPanelProps> = ({ finding }) => (
  <FindingLayout
    finding={finding}
    bucket="Posture management"
    overviewSections={[
      {
        title: "Compliance",
        content: <ComplianceSection finding={finding} />,
      },
    ]}
    resourceDetailItems={(resourceIndex) => resourceTagRows(finding, resourceIndex)}
  />
);

