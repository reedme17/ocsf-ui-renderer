// ---------------------------------------------------------------------------
// The shell every finding panel shares. Encodes reference/rules.json rules 2-4.
//
// rule 2: title, then Severity + Status badges, then "First detected ... Last
//         updated ...", then the description.
// rule 3: tab layout — Overview first, an optional class-specific tab, then
//         Resources last (with a count in its label).
// rule 4: the Overview metadata block in a MANDATED ORDER: Type, Region,
//         Account, Age, Created time, Modified time, Product name, Company name,
//         Activity name, Status, Finding ID, Vendor attributes. Then the
//         class-specific section, then Remediation, then Resources.
//
// A panel supplies only its class-specific bits and inherits everything else.
// The design goal: a panel is mostly a DECLARATION of KvItems.
// ---------------------------------------------------------------------------

import { useState } from "react";
import type * as React from "react";

import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Container from "@cloudscape-design/components/container";
import CopyToClipboard from "@cloudscape-design/components/copy-to-clipboard";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import Header from "@cloudscape-design/components/header";
import Link from "@cloudscape-design/components/link";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Tabs from "@cloudscape-design/components/tabs";
import Toggle from "@cloudscape-design/components/toggle";

import {
  JsonPath,
  JsonPathGrid,
  JsonPathKeyValues,
  JsonPathSpanRow,
  PathMarker,
  type KvItem,
} from "@/components/JsonPathKeyValue";
import {
  formatBuckets,
  formatClassTitle,
  getCategoryTabNameForBucket,
} from "@/ocsf/classes";
import {
  severityToBadgeColor,
  siblingCaption,
  statusToBadgeColor,
  statusToStatusIndicatorType,
  SEVERITY_ID,
  STATUS_ID,
} from "@/ocsf/enums";
import {
  countAt,
  formatAge,
  formatOcsfDate,
  formatOcsfTime,
  formatValue,
  getArray,
  getByPath,
  getString,
  indexPath,
  parseOcsfTime,
  stringifyFinding,
} from "@/ocsf/paths";
import type { OcsfFinding } from "@/types";

// ---- Public props ---------------------------------------------------------

/** A titled section a panel injects into the Overview tab. */
export interface OverviewSection {
  /** Section heading, rendered as Box variant="h3". */
  title: string;
  /** The section body. Usually a <JsonPathKeyValues />. */
  content: React.ReactNode;
  /**
   * When set, a "View details" link is rendered under the section, switching to
   * the tab with this id. Pass CATEGORY_TAB_ID to point at the class tab.
   */
  viewDetailsTabId?: string;
}

export interface FindingLayoutProps {
  /** The finding being rendered. */
  finding: OcsfFinding;

  /**
   * The Security Hub bucket this sample belongs to — pass the descriptor's
   * `navSubtitle`. Shown as a secondary label in the header, and REQUIRED for
   * class 2002 to resolve its tab correctly: only the Package vulnerability
   * bucket gets a Vulnerability tab, while Code vulnerability and Network
   * reachability get Overview + Resources only (rules.json rule 3).
   */
  bucket?: string;

  /**
   * Extra metadata rows injected into the STANDARD Overview metadata block.
   * Use this rather than forking the component — e.g. GuardDuty's "Count", or
   * network reachability's "Open port range" / "Protocol".
   */
  extraMetadataItems?: readonly KvItem[];

  /**
   * Where `extraMetadataItems` land relative to the mandated order.
   *   "before-region" - immediately above Region (network reachability puts
   *                     Open port range + Protocol here, per rules.json).
   *   "after-created" - after Created time (GuardDuty's Count sits here).
   *   "extended"      - inside the collapsed "View more" section.
   * Defaults to "after-created".
   */
  extraMetadataPlacement?: "before-region" | "after-created" | "extended";

  /**
   * Class-specific Overview sections, rendered in order between the metadata
   * block and Remediation (rules.json rule 4).
   */
  overviewSections?: readonly OverviewSection[];

  /**
   * The class-specific tab that sits between Overview and Resources. Omit for
   * classes that only warrant Overview + Resources (e.g. 2003 Compliance).
   * When `name` is omitted it falls back to the registry's tab name for this
   * class + `bucket`, so a Code vulnerability sample correctly gets no tab even
   * if it passes a categoryTab.
   */
  categoryTab?: {
    name?: string;
    content: React.ReactNode;
  };

  /**
   * Replace the default Resources tab body. Defaults to a per-resource
   * breakdown driven by the common OCSF `resources[]` shape.
   */
  resourcesTabContent?: React.ReactNode;

  /**
   * Extra path-annotated rows appended to each resource card in the Resources
   * TAB. `resourceIndex` lets the callback build correctly-indexed paths via
   * indexPath("resources", i, "..."). Ignored if `resourcesTabContent` is set.
   */
  resourceDetailItems?: (resourceIndex: number) => readonly KvItem[];

  /**
   * Reference time for the "Age" field. Defaults to Date.now(). Injectable so
   * the rendered age is deterministic in tests and screenshots.
   */
  now?: number;
}

/** Stable tab ids. Pass these to `viewDetailsTabId`. */
export const OVERVIEW_TAB_ID = "overview";
export const CATEGORY_TAB_ID = "category";
export const RESOURCES_TAB_ID = "resources";

// ---- Small pure helpers ---------------------------------------------------

/** Severity as a Cloudscape Badge, coloured from severity_id. */
function severityBadge(finding: OcsfFinding): React.JSX.Element {
  const caption = siblingCaption(SEVERITY_ID, finding.severity, finding.severity_id);
  return <Badge color={severityToBadgeColor(finding.severity_id)}>{caption}</Badge>;
}

/**
 * Status as a Cloudscape Badge, coloured from status_id (New -> blue). Same
 * component and dimensions as the severity Badge beside it in the header.
 */
function statusBadge(finding: OcsfFinding): React.JSX.Element {
  const caption = siblingCaption(STATUS_ID, finding.status, finding.status_id);
  return <Badge color={statusToBadgeColor(finding.status_id)}>{caption}</Badge>;
}

/** Status as a Cloudscape StatusIndicator, typed from status_id (metadata row). */
function statusIndicator(finding: OcsfFinding): React.JSX.Element {
  const caption = siblingCaption(STATUS_ID, finding.status, finding.status_id);
  return (
    <StatusIndicator type={statusToStatusIndicatorType(finding.status_id)}>
      {caption}
    </StatusIndicator>
  );
}

/**
 * Resolve a timestamp from the first parseable candidate, and
 * return the value together with the path it actually came from.
 *
 * This exists so a fallback chain can never desync from its annotation. A
 * hardcoded annotation listing the preferred path lies whenever the fallback
 * fires — e.g. the Bucket-policy and Sensitive-data samples carry no
 * `finding_info.first_seen_time_dt`, so the value shown comes from
 * `finding_info.created_time_dt` and the annotation must say so.
 */
function resolveFirstPresent(
  finding: OcsfFinding,
  candidates: readonly string[],
): { value: unknown; path: string } {
  for (const path of candidates) {
    const value = getByPath(finding, path);
    if (parseOcsfTime(value) !== null) {
      return { value, path };
    }
  }
  // Nothing resolved: annotate the preferred path and mark it absent, so the
  // annotation never claims a path that resolves when it does not.
  return { value: undefined, path: `${candidates[0]} (absent or invalid)` };
}

/** Fallback chain for the header's "First detected" date, in preference order. */
const FIRST_DETECTED_PATHS = [
  "finding_info.first_seen_time_dt",
  "finding_info.first_seen_time",
  "finding_info.created_time_dt",
  "finding_info.created_time",
  "time_dt",
  "time",
] as const;

/** Fallback chain for the header's "Last updated" date, in preference order. */
const LAST_UPDATED_PATHS = [
  "finding_info.modified_time_dt",
  "finding_info.modified_time",
  "end_time_dt",
  "end_time",
  "time_dt",
  "time",
] as const;

/**
 * The "First detected on X. Last updated on Y." line (rules.json rule 2),
 * together with the paths the two dates were actually read from.
 */
function detectionLine(finding: OcsfFinding): { text: string; paths: string } {
  const first = resolveFirstPresent(finding, finding.class_uid === 2004
    ? ["start_time_dt", "start_time", ...FIRST_DETECTED_PATHS]
    : FIRST_DETECTED_PATHS);
  const last = resolveFirstPresent(finding, LAST_UPDATED_PATHS);
  return {
    text: `First detected on ${formatOcsfDate(first.value)}. Last updated on ${formatOcsfDate(
      last.value,
    )}.`,
    paths: `${first.path}, ${last.path}`,
  };
}

/** A section heading + body, the house-style sub-section wrapper. */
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

// ---- Header ---------------------------------------------------------------

function FindingHeader({
  finding,
  bucket,
}: {
  finding: OcsfFinding;
  bucket?: string;
}): React.JSX.Element {
  // Prefer the sample's own bucket; fall back to the class's bucket list.
  const bucketLabel = bucket ?? formatBuckets(finding.class_uid);
  const detected = detectionLine(finding);
  // Producer mappings may omit finding_info.title while providing message.
  const titlePath = ["finding_info.title", "message", "finding_info.uid"].find(path => {
    const value = getString(finding, path);
    return typeof value === "string" && value.trim().length > 0;
  });

  // The header uses the shared label | value | path grid (via JsonPathSpanRow),
  // so its JSON paths land in the SAME page-level right column as every
  // key-value row below it. Each header line's content spans the left region;
  // its path sits on the right.
  return (
    <JsonPathGrid ariaLabel="Finding header">
      <JsonPathSpanRow
        path={titlePath}
        content={
          <Header
            variant="h1"
            description={
              <Box color="text-body-secondary" fontSize="body-s">
                {formatClassTitle(finding.class_uid)}
                {bucketLabel ? ` · ${bucketLabel}` : ""}
              </Box>
            }
          >
            {titlePath ? formatValue(getByPath(finding, titlePath)) : "Untitled finding"}
          </Header>
        }
      />

      {/* rule 2: severity + status badges, then the detection line. */}
      <JsonPathSpanRow
        path={`severity / severity_id, status / status_id, ${detected.paths}`}
        content={
          <SpaceBetween size="xs" direction="horizontal" alignItems="center">
            {severityBadge(finding)}
            {statusBadge(finding)}
            <Box color="text-body-secondary" fontSize="body-s">
              {detected.text}
            </Box>
          </SpaceBetween>
        }
      />

      {/* rule 2: the description comes last in the header block. */}
      <JsonPathSpanRow
        path="finding_info.desc"
        content={<Box variant="p">{formatValue(getByPath(finding, "finding_info.desc"))}</Box>}
      />
    </JsonPathGrid>
  );
}

// ---- Overview metadata block ---------------------------------------------

/**
 * The rules-mandated metadata order. Split into the always-visible head and the
 * extended tail that sits behind "View more" (an ExpandableSection here,
 * replacing the legacy "+ View more" toggle).
 */
function metadataHeadItems(
  finding: OcsfFinding,
  now: number | undefined,
  extraBeforeRegion: readonly KvItem[],
  extraAfterCreated: readonly KvItem[],
): KvItem[] {
  const created = resolveFirstPresent(finding, [
    "finding_info.created_time_dt", "finding_info.created_time",
  ]);
  return [
    { label: "Type", path: "finding_info.types[0]" },
    ...extraBeforeRegion,
    { label: "Region", path: "cloud.region" },
    { label: "Account", path: "cloud.account.uid" },
    {
      label: "Age",
      value: formatAge(created.value, now),
      pathNote: `Calculated from ${created.path}`,
    },
    {
      label: "Created time",
      value: formatOcsfTime(created.value),
      pathNote: created.path,
    },
    ...extraAfterCreated,
  ];
}

function metadataExtendedItems(
  finding: OcsfFinding,
  extraExtended: readonly KvItem[],
): KvItem[] {
  const modified = resolveFirstPresent(finding, [
    "finding_info.modified_time_dt", "finding_info.modified_time",
  ]);
  return [
    {
      label: "Modified time",
      value: formatOcsfTime(modified.value),
      pathNote: modified.path,
    },
    { label: "Product name", path: "metadata.product.name" },
    { label: "Company name", path: "metadata.product.vendor_name" },
    { label: "Activity name", path: "activity_name" },
    { label: "Status", value: statusIndicator(finding), pathNote: "status / status_id" },
    { label: "Finding ID", path: "finding_info.uid" },
    ...extraExtended,
  ];
}

/** Vendor attributes render as their own nested rows, as the legacy pages did. */
function vendorAttributeItems(finding: OcsfFinding): KvItem[] {
  const vendor = finding.vendor_attributes;
  if (!vendor || typeof vendor !== "object") {
    return [];
  }
  return Object.keys(vendor).map((key) => ({
    label: key
      .split("_")
      .map((part, i) => (i === 0 ? part.charAt(0).toUpperCase() + part.slice(1) : part))
      .join(" "),
    path: `vendor_attributes.${key}`,
  }));
}

// ---- Remediation ---------------------------------------------------------

function RemediationSection({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const desc = getString(finding, "remediation.desc");
  const references = getArray(finding, "remediation.references");
  if (desc === undefined && references.length === 0) {
    return null;
  }

  return (
    <Section title="Remediation">
      <SpaceBetween size="s">
        {desc !== undefined && (
          <div>
            <Box variant="p">{desc}</Box>
            <PathMarker path="remediation.desc" />
          </div>
        )}
        {references.map((ref, i) =>
          typeof ref === "string" ? (
            <div key={ref}>
              <Link href={ref} external target="_blank">
                Learn more
              </Link>
              <PathMarker path={indexPath("remediation.references", i)} />
            </div>
          ) : null,
        )}
      </SpaceBetween>
    </Section>
  );
}

// ---- Resources ----------------------------------------------------------

/**
 * One resource card. `essentialOnly` renders the Overview-tab short form
 * (Type, Region, ID); the full form adds ARN, name and any panel-supplied rows.
 */
function ResourceCard({
  finding,
  index,
  essentialOnly,
  extraItems,
}: {
  finding: OcsfFinding;
  index: number;
  essentialOnly: boolean;
  extraItems?: readonly KvItem[];
}): React.JSX.Element {
  const p = (child: string): string => indexPath("resources", index, child);

  const items: KvItem[] = [
    { label: "Type", path: p("type") },
    { label: "Region", path: p("region") },
    { label: "ID", path: p("uid") },
  ];

  if (!essentialOnly) {
    if (getByPath(finding, p("uid_alt")) !== undefined) {
      items.push({ label: "ARN", path: p("uid_alt") });
    }
    if (getByPath(finding, p("name")) !== undefined) {
      items.push({ label: "Name", path: p("name") });
    }
    if (getByPath(finding, p("cloud_partition")) !== undefined) {
      items.push({ label: "Cloud partition", path: p("cloud_partition") });
    }
    if (getByPath(finding, p("owner.account.uid")) !== undefined) {
      items.push({ label: "Owner account", path: p("owner.account.uid") });
    }
    if (extraItems) {
      items.push(...extraItems);
    }
  }

  // Rendered as a per-item block — a bolded heading with its JSON-path
  // annotation, then flat key-value rows — matching the way the Vulnerability,
  // Compliance and Data Security sections render their per-item blocks (e.g.
  // affected packages, compliance checks). No Container card, so Resources reads
  // in the same format as every other section.
  return (
    <SpaceBetween size="xs">
      <Box variant="h4">{formatValue(getByPath(finding, p("type")))}</Box>
      <JsonPath path={p("type")} />
      <JsonPathKeyValues finding={finding} items={items} ariaLabel={`Resource ${index + 1}`} />
    </SpaceBetween>
  );
}

/**
 * The Resources section / tab body. Renders sensibly when `resources` is absent
 * entirely — which is the normal case for class 2005 (Incident Finding).
 */
function ResourcesList({
  finding,
  essentialOnly,
  resourceDetailItems,
}: {
  finding: OcsfFinding;
  essentialOnly: boolean;
  resourceDetailItems?: (resourceIndex: number) => readonly KvItem[];
}): React.JSX.Element {
  const resources = getArray(finding, "resources");

  if (resources.length === 0) {
    return (
      <Box color="text-body-secondary" variant="p">
        This finding has no associated resources. The OCSF class{" "}
        {formatClassTitle(finding.class_uid)} may not define a `resources` attribute.
      </Box>
    );
  }

  return (
    <SpaceBetween size="m">
      {resources.map((_resource, i) => (
        <ResourceCard
          key={indexPath("resources", i)}
          finding={finding}
          index={i}
          essentialOnly={essentialOnly}
          {...(resourceDetailItems ? { extraItems: resourceDetailItems(i) } : {})}
        />
      ))}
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

// ---- The layout ---------------------------------------------------------

export function FindingLayout({
  finding,
  bucket,
  extraMetadataItems = [],
  extraMetadataPlacement = "after-created",
  overviewSections = [],
  categoryTab,
  resourcesTabContent,
  resourceDetailItems,
  now,
}: FindingLayoutProps): React.JSX.Element {
  const [activeTabId, setActiveTabId] = useState<string>(OVERVIEW_TAB_ID);
  const [showJson, setShowJson] = useState<boolean>(false);

  const extraBeforeRegion =
    extraMetadataPlacement === "before-region" ? extraMetadataItems : [];
  const extraAfterCreated =
    extraMetadataPlacement === "after-created" ? extraMetadataItems : [];
  const extraExtended = extraMetadataPlacement === "extended" ? extraMetadataItems : [];

  const vendorItems = vendorAttributeItems(finding);
  const resourceCount = countAt(finding, "resources");
  const categoryTabName =
    categoryTab?.name ?? getCategoryTabNameForBucket(finding.class_uid, bucket);

  const overviewContent = (
    <SpaceBetween size="l">
      {/* rule 4: metadata block, in the mandated order. */}
      <JsonPathKeyValues
        finding={finding}
        items={metadataHeadItems(finding, now, extraBeforeRegion, extraAfterCreated)}
        ariaLabel="Finding metadata"
      />

      <ExpandableSection headerText="View more" variant="footer">
        <SpaceBetween size="m">
          <JsonPathKeyValues
            finding={finding}
            items={metadataExtendedItems(finding, extraExtended)}
            ariaLabel="Extended finding metadata"
          />
          {vendorItems.length > 0 && (
            <ExpandableSection headerText="Vendor attributes" defaultExpanded>
              <JsonPathKeyValues finding={finding} items={vendorItems} />
            </ExpandableSection>
          )}
        </SpaceBetween>
      </ExpandableSection>

      {/* rule 4: class-specific section(s) next. */}
      {overviewSections.map((section) => (
        <Section title={section.title} key={section.title}>
          <SpaceBetween size="s">
            {section.content}
            {section.viewDetailsTabId !== undefined && (
              <Box textAlign="center">
                <Link
                  onFollow={() => setActiveTabId(section.viewDetailsTabId as string)}
                >
                  View details
                </Link>
              </Box>
            )}
          </SpaceBetween>
        </Section>
      ))}

      {/* rule 4: then Remediation. */}
      <RemediationSection finding={finding} />

      {/* rule 4: then Resources, essential fields only. */}
      <Section title="Resources">
        <SpaceBetween size="s">
          <ResourcesList finding={finding} essentialOnly />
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

  // rule 3: Overview first, optional class tab, Resources last.
  const tabs = [
    { id: OVERVIEW_TAB_ID, label: "Overview", content: overviewContent },
    ...(categoryTab && categoryTabName
      ? [{ id: CATEGORY_TAB_ID, label: categoryTabName, content: categoryTab.content }]
      : []),
    {
      id: RESOURCES_TAB_ID,
      label: `Resources (${resourceCount})`,
      content:
        resourcesTabContent ?? (
          <ResourcesList
            finding={finding}
            essentialOnly={false}
            {...(resourceDetailItems ? { resourceDetailItems } : {})}
          />
        ),
    },
  ];

  return (
    <SpaceBetween size="l">
      <Box textAlign="right">
        <Toggle
          checked={showJson}
          onChange={(event) => setShowJson(event.detail.checked)}
        >
          Show JSON
        </Toggle>
      </Box>

      <FindingHeader finding={finding} {...(bucket !== undefined ? { bucket } : {})} />

      <Tabs
        tabs={tabs}
        activeTabId={activeTabId}
        onChange={(event) => setActiveTabId(event.detail.activeTabId)}
      />

      {showJson && <RawJson finding={finding} />}
    </SpaceBetween>
  );
}

