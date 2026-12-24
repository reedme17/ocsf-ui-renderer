// ---------------------------------------------------------------------------
// OCSF class 2006 — Data Security Finding.
// Security Hub product-view bucket: Sensitive data.
//
// Tabs (reference/rules.json, class 2006): Overview + "Sensitive data" +
// Resources. Everything class-specific hangs off `databucket`, the OCSF data
// bucket object a data-classification job (here Amazon Macie) reports against.
//
// Overview > Sensitive data (rules.json "Sensitive data" rule 1):
//   detection-category expandables (title = category + detection count) ->
//   S3 object name -> S3 object path -> Job ID -> Status (of the job)
//
// Sensitive data TAB (rules.json "Sensitive data" rule 2): three sections —
//   Detections (the SAME expandables as the Overview section)
//   S3 object   (name, path, Size, Extension, Type, Server side encryption,
//                Is public, Mime type, Modified time, Storage class, eTag)
//   Job details (Job ID, Status, Size classified, Classifier type, Source URL,
//                once per databucket.file.data_classifications[i])
//
// THE STATUS TRAP: databucket.file.data_classifications[i].status is the
// CLASSIFICATION-JOB status (Complete / Partial / Fail) and is a different enum
// from the event-level `status` (New / In Progress / ...) rendered in the header
// and metadata block by FindingLayout. They must never share a mapper, hence the
// local enum + indicator mapper below.
//
// Header, the mandated metadata block, Remediation, the Resources section and
// tab and "Show JSON" are all inherited from FindingLayout.
// ---------------------------------------------------------------------------

import type * as React from "react";

import Box from "@cloudscape-design/components/box";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import type { StatusIndicatorProps } from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";

import { CATEGORY_TAB_ID, FindingLayout } from "@/components/FindingLayout";
import {
  JsonPath,
  JsonPathKeyValueGroups,
  JsonPathKeyValues,
  type KvGroup,
  type KvItem,
} from "@/components/JsonPathKeyValue";
import { siblingCaption, type OcsfEnumMap } from "@/ocsf/enums";
import {
  formatOcsfTime,
  formatValue,
  getArray,
  getByPath,
  getNumber,
  indexPath,
} from "@/ocsf/paths";
import type { FindingPanelProps, OcsfFinding } from "@/types";

// ---- Paths --------------------------------------------------------------

/** The data bucket's file — every S3-object attribute hangs off this. */
const FILE_PATH = "databucket.file";
/** One entry per sensitive-data category the classification job detected. */
const CLASSIFICATIONS_PATH = "databucket.file.data_classifications";

// ---- Classification-job status (NOT the event-level status enum) ---------

/**
 * `data_classification.status_id`. rules.json class 2006 rule 2 fixes both the
 * captions and the indicator mapping: 1 Complete -> success, 2 Partial ->
 * warning, 3 Fail -> error.
 */
const CLASSIFICATION_STATUS_ID: OcsfEnumMap = {
  0: "Unknown",
  1: "Complete",
  2: "Partial",
  3: "Fail",
  99: "Other",
};

function classificationStatusToIndicatorType(
  statusId: unknown,
): StatusIndicatorProps["type"] {
  switch (statusId) {
    case 1:
      return "success";
    case 2:
      return "warning";
    case 3:
      return "error";
    default:
      return "info";
  }
}

// ---- Small pure helpers -------------------------------------------------
//
// ANNOTATION POLICY (deliberate, and consistent with FindingLayout, which
// annotates "cloud.region" whether or not the attribute is present):
//   * A FIXED canonical path — "databucket.file.name" — is always annotated. It
//     documents the schema location, and the value degrades to "-" when absent.
//   * An INDEXED path — "...data_classifications[0].uid" — is only annotated
//     when that element exists, because naming an element that is not in the
//     array would be a false claim rather than schema documentation. Hence every
//     array-driven section below is generated from rowIndices().

/** Indices of the elements at `basePath` — the item list for a nested Table. */
function rowIndices(finding: OcsfFinding, basePath: string): number[] {
  return getArray(finding, basePath).map((_element, index) => index);
}

/**
 * The first of `candidates` that actually resolves in this document, falling
 * back to the first candidate so the row still renders (as "-") and still shows
 * a path. Used where OCSF producers legitimately map one concept to different
 * attributes — e.g. an S3 eTag can arrive as `file.uid`, `file.hashes[0].value`
 * or `file.xattributes.eTag`. The annotation must name what was READ, so the
 * path is chosen from the data rather than hardcoded.
 */
function firstResolvingPath(finding: OcsfFinding, candidates: readonly string[]): string {
  const found = candidates.find(
    (candidate) => getByPath(finding, candidate) !== undefined,
  );
  return found ?? candidates[0] ?? "";
}

/** "1856 bytes" — the legacy byte-count rendering. Value read from `path`. */
function byteCount(finding: OcsfFinding, path: string): string {
  const size = getNumber(finding, path);
  return size === undefined ? formatValue(getByPath(finding, path)) : `${size} bytes`;
}

/** "1 occurrence" / "3 occurrences", read from `path`. */
function occurrenceCount(finding: OcsfFinding, path: string): string {
  const count = getNumber(finding, path);
  if (count === undefined) {
    return formatValue(getByPath(finding, path));
  }
  return `${count} occurrence${count === 1 ? "" : "s"}`;
}

/**
 * A timestamp row that prefers the ISO `*_time_dt` sibling and falls back to the
 * epoch `*_time` integer, annotating whichever it actually read.
 */
function timeItem(finding: OcsfFinding, label: string, basePath: string): KvItem {
  const path = firstResolvingPath(finding, [`${basePath}_dt`, basePath]);
  return { label, value: formatOcsfTime(getByPath(finding, path)), path };
}

/** A classification-job status sibling pair as a StatusIndicator. */
function classificationStatus(
  finding: OcsfFinding,
  statusPath: string,
  statusIdPath: string,
): React.JSX.Element {
  const statusId = getByPath(finding, statusIdPath);
  return (
    <StatusIndicator type={classificationStatusToIndicatorType(statusId)}>
      {siblingCaption(CLASSIFICATION_STATUS_ID, getByPath(finding, statusPath), statusId)}
    </StatusIndicator>
  );
}

/**
 * Publicly-readable data is the whole point of this finding class, so
 * `databucket.is_public === true` reads as an error rather than a bare "Yes".
 */
function isPublicIndicator(finding: OcsfFinding, path: string): React.JSX.Element {
  const isPublic = getByPath(finding, path) === true;
  return (
    <StatusIndicator type={isPublic ? "error" : "success"}>
      {isPublic ? "Yes" : "No"}
    </StatusIndicator>
  );
}

// ---- Path-annotated table cell ------------------------------------------

/**
 * One table cell: the value at `path` with its JSON path beneath it. A table
 * cell's label is its column header, so the value cannot travel with a
 * KeyValuePairs label — the annotation is attached here via the exported
 * `JsonPath` escape hatch.
 */
function PathCell({
  finding,
  path,
}: {
  finding: OcsfFinding;
  path: string;
}): React.JSX.Element {
  return (
    <SpaceBetween size="xxxs">
      <Box>{formatValue(getByPath(finding, path))}</Box>
      <JsonPath path={path} />
    </SpaceBetween>
  );
}

// ---- Detections ---------------------------------------------------------

/**
 * The detection count shown in a category's expandable title.
 *
 * Prefers the producer's own roll-up `data_classifications[i].total`. When that
 * attribute is absent the count is DERIVED by summing the per-type
 * `discovery_details[].count` values, and the annotation says so instead of
 * naming a path that does not exist (rules.json class 2006 rule 2).
 */
function detectionCountItem(finding: OcsfFinding, classificationIndex: number): KvItem {
  const totalPath = indexPath(CLASSIFICATIONS_PATH, classificationIndex, "total");
  const total = getNumber(finding, totalPath);
  if (total !== undefined) {
    return { label: "Detections", value: String(total), path: totalPath };
  }

  const detailsPath = indexPath(
    CLASSIFICATIONS_PATH,
    classificationIndex,
    "discovery_details",
  );
  const derived = rowIndices(finding, detailsPath).reduce(
    (sum, detailIndex) => sum + (getNumber(finding, indexPath(detailsPath, detailIndex, "count")) ?? 0),
    0,
  );
  return {
    label: "Detections",
    value: String(derived),
    pathNote: `Sum of ${detailsPath}[].count`,
  };
}

/** The number rendered in parentheses after a category name. */
function detectionCountLabel(finding: OcsfFinding, classificationIndex: number): string {
  const item = detectionCountItem(finding, classificationIndex);
  return typeof item.value === "string" ? item.value : "-";
}

/**
 * Where each occurrence of one detected type sits inside the object: genuinely
 * tabular nested data, so a Table rather than a key-value list. Each cell keeps
 * its own indexed path, built with indexPath() so the annotation is provably the
 * path that was read.
 */
function OccurrenceTable({
  finding,
  detailPath,
}: {
  finding: OcsfFinding;
  detailPath: string;
}): React.JSX.Element | null {
  const occurrencesPath = `${detailPath}.occurrences`;
  const indices = rowIndices(finding, occurrencesPath);
  if (indices.length === 0) {
    return null;
  }

  return (
    <Table
      variant="embedded"
      wrapLines
      items={indices}
      trackBy={(index) => String(index)}
      ariaLabels={{ tableLabel: "Occurrences" }}
      columnDefinitions={[
        {
          id: "start_line",
          header: "Line",
          isRowHeader: true,
          cell: (index) => (
            <PathCell
              finding={finding}
              path={indexPath(occurrencesPath, index, "start_line")}
            />
          ),
        },
        {
          id: "end_line",
          header: "End line",
          cell: (index) => (
            <PathCell
              finding={finding}
              path={indexPath(occurrencesPath, index, "end_line")}
            />
          ),
        },
        {
          id: "column_number",
          header: "Column",
          cell: (index) => (
            <PathCell
              finding={finding}
              path={indexPath(occurrencesPath, index, "column_number")}
            />
          ),
        },
      ]}
    />
  );
}

/** One detected data type inside a category: its count, then its occurrences. */
function DiscoveryDetail({
  finding,
  detailsPath,
  detailIndex,
}: {
  finding: OcsfFinding;
  detailsPath: string;
  detailIndex: number;
}): React.JSX.Element {
  const detailPath = indexPath(detailsPath, detailIndex);
  const typePath = indexPath(detailsPath, detailIndex, "type");
  const countPath = indexPath(detailsPath, detailIndex, "count");

  return (
    <ExpandableSection
      variant="footer"
      headerText={`${formatValue(getByPath(finding, typePath))} — ${occurrenceCount(
        finding,
        countPath,
      )}`}
    >
      <SpaceBetween size="s">
        <JsonPathKeyValues
          finding={finding}
          columns={2}
          items={[
            { label: "Type", path: typePath },
            {
              label: "Occurrences",
              value: occurrenceCount(finding, countPath),
              path: countPath,
            },
          ]}
          ariaLabel="Detected data type"
        />
        <OccurrenceTable finding={finding} detailPath={detailPath} />
      </SpaceBetween>
    </ExpandableSection>
  );
}

/** One sensitive-data category: "Personal (8)", expanded to its detected types. */
function DetectionCategory({
  finding,
  classificationIndex,
}: {
  finding: OcsfFinding;
  classificationIndex: number;
}): React.JSX.Element {
  const categoryPath = indexPath(CLASSIFICATIONS_PATH, classificationIndex, "category");
  const detailsPath = indexPath(
    CLASSIFICATIONS_PATH,
    classificationIndex,
    "discovery_details",
  );

  return (
    <ExpandableSection
      defaultExpanded
      headerText={`${formatValue(getByPath(finding, categoryPath))} (${detectionCountLabel(
        finding,
        classificationIndex,
      )})`}
    >
      <SpaceBetween size="s">
        <JsonPathKeyValues
          finding={finding}
          columns={2}
          items={[
            { label: "Category", path: categoryPath },
            detectionCountItem(finding, classificationIndex),
          ]}
          ariaLabel="Sensitive data category"
        />
        {rowIndices(finding, detailsPath).map((detailIndex) => (
          <DiscoveryDetail
            key={indexPath(detailsPath, detailIndex)}
            finding={finding}
            detailsPath={detailsPath}
            detailIndex={detailIndex}
          />
        ))}
      </SpaceBetween>
    </ExpandableSection>
  );
}

/**
 * The category expandables. Shared VERBATIM between the Overview section and the
 * Detections section of the Sensitive data tab — rules.json rule 2 requires the
 * tab to show "the same expandable section as in Overview", and sharing the
 * component is the only way that stays true as the panel evolves.
 */
function Detections({ finding }: { finding: OcsfFinding }): React.JSX.Element | null {
  const indices = rowIndices(finding, CLASSIFICATIONS_PATH);
  if (indices.length === 0) {
    return null;
  }

  return (
    <SpaceBetween size="xs">
      {indices.map((classificationIndex) => (
        <DetectionCategory
          key={indexPath(CLASSIFICATIONS_PATH, classificationIndex)}
          finding={finding}
          classificationIndex={classificationIndex}
        />
      ))}
    </SpaceBetween>
  );
}

// ---- Overview > Sensitive data ------------------------------------------

/**
 * The rows that follow the detection expandables on the Overview tab: the object
 * that was scanned, then the identity and outcome of the job that scanned it.
 * The job rows read classification 0 — the Sensitive data tab breaks every
 * classification out in full — and are omitted when there is no classification
 * at all, so no unresolvable path is ever printed.
 */
function overviewSummaryItems(finding: OcsfFinding): KvItem[] {
  const items: KvItem[] = [
    { label: "S3 object name", path: `${FILE_PATH}.name` },
    { label: "S3 object path", path: `${FILE_PATH}.path` },
  ];

  if (rowIndices(finding, CLASSIFICATIONS_PATH).length === 0) {
    return items;
  }

  const statusPath = indexPath(CLASSIFICATIONS_PATH, 0, "status");
  items.push(
    { label: "Job ID", path: indexPath(CLASSIFICATIONS_PATH, 0, "uid") },
    {
      label: "Status",
      value: classificationStatus(
        finding,
        statusPath,
        indexPath(CLASSIFICATIONS_PATH, 0, "status_id"),
      ),
      path: statusPath,
    },
  );
  return items;
}

function SensitiveDataOverview({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  return (
    <SpaceBetween size="m">
      <Detections finding={finding} />
      <JsonPathKeyValues
        finding={finding}
        items={overviewSummaryItems(finding)}
        ariaLabel="Sensitive data summary"
      />
    </SpaceBetween>
  );
}

// ---- Sensitive data tab > S3 object -------------------------------------

/**
 * The scanned object's own attributes, in the order rules.json class 2006
 * rule 2 mandates.
 *
 * Two rows resolve their path from the data rather than hardcoding it: the eTag
 * (a producer may map it to file.uid, file.hashes[0].value or
 * file.xattributes.eTag) and Modified time (ISO sibling preferred). Encryption
 * and public-access are read from the BUCKET-level objects the rules name
 * (databucket.encryption_details / databucket.is_public), not from the
 * file-level duplicates.
 */
function s3ObjectItems(finding: OcsfFinding): KvItem[] {
  return [
    { label: "S3 object name", path: `${FILE_PATH}.name` },
    { label: "S3 object path", path: `${FILE_PATH}.path` },
    {
      label: "Size",
      value: byteCount(finding, `${FILE_PATH}.size`),
      path: `${FILE_PATH}.size`,
    },
    { label: "Extension", path: `${FILE_PATH}.ext` },
    { label: "Type", path: `${FILE_PATH}.type` },
    {
      label: "Server side encryption",
      path: "databucket.encryption_details.algorithm",
    },
    {
      label: "Is public",
      value: isPublicIndicator(finding, "databucket.is_public"),
      path: "databucket.is_public",
    },
    { label: "Mime type", path: `${FILE_PATH}.mime_type` },
    timeItem(finding, "Modified time", `${FILE_PATH}.modified_time`),
    { label: "Storage class", path: `${FILE_PATH}.storage_class` },
    {
      label: "eTag",
      path: firstResolvingPath(finding, [
        `${FILE_PATH}.uid`,
        `${FILE_PATH}.hashes[0].value`,
        `${FILE_PATH}.xattributes.eTag`,
      ]),
    },
  ];
}

// ---- Sensitive data tab > Job details -----------------------------------

/**
 * One titled group per `data_classifications[i]` — the same classification job
 * can report several categories, and each carries its own status, classified
 * size and results location, so none of them may be collapsed into a single
 * "Job details" block.
 */
function jobDetailGroups(finding: OcsfFinding): KvGroup[] {
  return rowIndices(finding, CLASSIFICATIONS_PATH).map((index) => {
    const statusPath = indexPath(CLASSIFICATIONS_PATH, index, "status");
    const category = formatValue(
      getByPath(finding, indexPath(CLASSIFICATIONS_PATH, index, "category")),
    );

    return {
      title: `Classification ${index + 1} (${category})`,
      items: [
        { label: "Job ID", path: indexPath(CLASSIFICATIONS_PATH, index, "uid") },
        {
          label: "Status",
          value: classificationStatus(
            finding,
            statusPath,
            indexPath(CLASSIFICATIONS_PATH, index, "status_id"),
          ),
          path: statusPath,
        },
        {
          label: "Size classified",
          value: byteCount(finding, indexPath(CLASSIFICATIONS_PATH, index, "size")),
          path: indexPath(CLASSIFICATIONS_PATH, index, "size"),
        },
        {
          label: "Classifier type",
          path: indexPath(CLASSIFICATIONS_PATH, index, "classifier_details.type"),
        },
        { label: "Source URL", path: indexPath(CLASSIFICATIONS_PATH, index, "src_url") },
      ],
    };
  });
}

// ---- Sensitive data tab -------------------------------------------------

/** A section heading + body, the house-style sub-section wrapper. */
function TabSection({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}): React.JSX.Element {
  return (
    <SpaceBetween size="s">
      <Box variant="h4">{title}</Box>
      {children}
    </SpaceBetween>
  );
}

function SensitiveDataTab({ finding }: { finding: OcsfFinding }): React.JSX.Element {
  const jobGroups = jobDetailGroups(finding);

  return (
    <SpaceBetween size="l">
      <TabSection title="Detections">
        <Detections finding={finding} />
      </TabSection>

      <TabSection title="S3 object">
        <JsonPathKeyValues
          finding={finding}
          items={s3ObjectItems(finding)}
          ariaLabel="S3 object attributes"
        />
      </TabSection>

      {jobGroups.length > 0 && (
        <TabSection title="Job details">
          <JsonPathKeyValueGroups
            finding={finding}
            groups={jobGroups}
            columns={1}
            ariaLabel="Classification job details"
          />
        </TabSection>
      )}
    </SpaceBetween>
  );
}

// ---- Resources ----------------------------------------------------------

/**
 * Rows the legacy Resources tab added beyond FindingLayout's common set: an S3
 * bucket carries a creation time and a named owner account, an S3 object does
 * not. Each row is emitted only when its attribute exists on THAT resource, so
 * every annotation resolves.
 */
function resourceExtraItems(finding: OcsfFinding, resourceIndex: number): KvItem[] {
  const items: KvItem[] = [];
  const createdBase = indexPath("resources", resourceIndex, "created_time");
  // Either sibling is enough — timeItem() then annotates whichever it read.
  if (
    getByPath(finding, `${createdBase}_dt`) !== undefined ||
    getByPath(finding, createdBase) !== undefined
  ) {
    items.push(timeItem(finding, "Created time", createdBase));
  }
  const ownerNamePath = indexPath(
    "resources",
    resourceIndex,
    "owner.account.name",
  );
  if (getByPath(finding, ownerNamePath) !== undefined) {
    items.push({ label: "Owner name", path: ownerNamePath });
  }
  return items;
}

// ---- The panel ----------------------------------------------------------

export const DataSecurityFindingPanel: React.FC<FindingPanelProps> = ({ finding }) => (
  <FindingLayout
    finding={finding}
    bucket="Sensitive data"
    overviewSections={[
      {
        title: "Sensitive data",
        content: <SensitiveDataOverview finding={finding} />,
        viewDetailsTabId: CATEGORY_TAB_ID,
      },
    ]}
    categoryTab={{ content: <SensitiveDataTab finding={finding} /> }}
    resourceDetailItems={(resourceIndex) => resourceExtraItems(finding, resourceIndex)}
  />
);

