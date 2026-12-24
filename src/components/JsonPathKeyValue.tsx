// ---------------------------------------------------------------------------
// THE signature component of this project.
//
// Every rendered value carries the JSON path it came from, shown beneath it.
//
// LAYOUT — the custom key-value row from the reference console
// (AgentInventory.tsx / AgentInventory.scss): a fixed-width label column on the
// left, the value on the right, and a divider line between rows. Cloudscape's
// native <KeyValuePairs> stacks the label ABOVE the value in a grid, which is a
// different look; this project follows the reference's left-label / right-value
// / divider style instead, so it is a custom component — exactly as the
// reference is. The styling lives in JsonPathKeyValue.css and is built entirely
// from Cloudscape design TOKENS (referenced by their runtime CSS custom
// properties), never hardcoded colours or magic pixels, so the rows track the
// active theme.
//
// The ergonomic default — and the one panels should reach for — is to give only
// a `label` and a `path`. The value is then READ FROM THE FINDING through that
// same path, so the annotation shown is provably the annotation used. A panel
// cannot desync its label from its data.
//
//   <JsonPathKeyValues
//     finding={finding}
//     items={[
//       { label: "Region",  path: "cloud.region" },
//       { label: "Account", path: "cloud.account.uid" },
//     ]}
//   />
// ---------------------------------------------------------------------------

import type * as React from "react";

import Box from "@cloudscape-design/components/box";

import { formatValue, getByPath } from "@/ocsf/paths";
import type { OcsfFinding } from "@/types";

import "@/components/JsonPathKeyValue.css";

/**
 * One label / value / path row.
 *
 * Supply `path` alone for the common case (value read from the finding). Supply
 * `value` to render something richer — a Badge, a StatusIndicator, a Link, a
 * nested table — while STILL annotating where it came from via `path`. Supply
 * `value` with no `path` only for computed fields, and then set `pathNote` to
 * explain the derivation (the legacy pages did exactly this for "Age", which
 * showed "Calculated from finding_info.created_time_dt").
 */
export interface KvItem {
  /** The row label. */
  label: string;
  /** JSON path into the finding. Read from AND displayed as the annotation. */
  path?: string;
  /** Explicit value. When omitted and `path` is set, the value is read by path. */
  value?: React.ReactNode;
  /**
   * Annotation text shown instead of `path`. Use for derived values, e.g.
   * "Calculated from finding_info.created_time_dt".
   */
  pathNote?: string;
  /** Optional extra node rendered to the right of the label (e.g. a Popover). */
  info?: React.ReactNode;
}

/** Column count, 1-4. Passed straight to the CSS via a data-columns attribute. */
export type KvColumns = 1 | 2 | 3 | 4;

/**
 * A HIDDEN JSON-path marker. It renders nothing visible in the detail panel —
 * instead it plants the path (and, when known, the row label) in the DOM so the
 * page-level PathRail can collect every path in document order and show them in
 * its own third column. This is how the signature feature moves OUT of the panel
 * into an independent rail: the panel stays clean, the rail lists all paths.
 */
export function PathMarker({
  path,
  label,
}: {
  path?: string;
  label?: string;
}): React.JSX.Element | null {
  if (!path) {
    return null;
  }
  return (
    <span
      className="ocsf-path-marker"
      data-ocsf-path={path}
      {...(label !== undefined ? { "data-ocsf-label": label } : {})}
      >{path}</span>
  );
}

/** Resolve a KvItem into just its value node (the JSON path lives in the rail). */
function resolveKvValue(finding: OcsfFinding, item: KvItem): React.ReactNode {
  if (item.value !== undefined) {
    return item.value;
  }
  return item.path !== undefined ? formatValue(getByPath(finding, item.path)) : "-";
}

/**
 * A single key-value row: fixed-width label column + value column with a divider
 * between rows (the AgentInventory look). The JSON path no longer appears inline
 * — it is planted as a hidden PathMarker and surfaced in the page-level rail.
 */
function KvRow({
  finding,
  item,
}: {
  finding: OcsfFinding;
  item: KvItem;
}): React.JSX.Element {
  const annotation = item.pathNote ?? (item.path && item.value === undefined &&
    getByPath(finding, item.path) === undefined ? `${item.path} (absent)` : item.path);
  return (
    <div className="ocsf-kv__row">
      <div className="ocsf-kv__label">
        <Box color="text-body-secondary">
          {item.label}
          {item.info}
        </Box>
      </div>
      <div className="ocsf-kv__value">
        <PathMarker path={annotation} label={item.label} />
        <Box>{resolveKvValue(finding, item)}</Box>
      </div>
    </div>
  );
}

/** A stable-ish key for a row (label is unique within a section in practice). */
function rowKey(item: KvItem, index: number): string {
  return `${item.label}:${item.path ?? index}`;
}

export interface JsonPathKeyValuesProps {
  /** The finding every `path` is resolved against. */
  finding: OcsfFinding;
  /** The rows to render, in display order. */
  items: readonly KvItem[];
  /**
   * Retained for API compatibility with existing call sites. IGNORED: every
   * key-value list renders ONE pair per row (single column), so a row is always
   * a single label/value pair. Passing 2/3/4 has no effect.
   */
  columns?: KvColumns;
  /** Accessible name for the group, when it has no visible title. */
  ariaLabel?: string;
  /** Retained for API compatibility; ignored. */
  minColumnWidth?: number;
}

/**
 * Render a flat list of path-annotated key-value rows in the custom row style.
 *
 * This is the workhorse: most panel sections are one call to this with an array
 * of `{ label, path }`. Every panel funnels through it, so the whole app shares
 * one label/value look — always ONE pair per row.
 */
export function JsonPathKeyValues({
  finding,
  items,
  ariaLabel,
}: JsonPathKeyValuesProps): React.JSX.Element {
  return (
    <div
      className="ocsf-kv"
      data-columns={1}
      {...(ariaLabel !== undefined ? { role: "group", "aria-label": ariaLabel } : {})}
    >
      {items.map((item, index) => (
        <KvRow key={rowKey(item, index)} finding={finding} item={item} />
      ))}
    </div>
  );
}

/**
 * A header row: its CONTENT spans the full width (no label/value split) and its
 * JSON path is planted as a hidden marker for the page-level rail. Used by the
 * header block (title, badges line, description).
 */
export function JsonPathSpanRow({
  content,
  path,
}: {
  content: React.ReactNode;
  path?: string;
}): React.JSX.Element {
  return (
    <div className="ocsf-kv__row">
      <div className="ocsf-kv__span">
        <PathMarker path={path} />
        {content}
      </div>
    </div>
  );
}

/**
 * A bare grid wrapper (the shared label | value grid) that groups a set of rows
 * — JsonPathSpanRow or the internal KvRow — into one aligned column set.
 */
export function JsonPathGrid({
  children,
  ariaLabel,
}: {
  children: React.ReactNode;
  ariaLabel?: string;
}): React.JSX.Element {
  return (
    <div
      className="ocsf-kv"
      {...(ariaLabel !== undefined ? { role: "group", "aria-label": ariaLabel } : {})}
    >
      {children}
    </div>
  );
}

export interface JsonPathKeyValueRowProps {
  /** The finding the `path` is resolved against. */
  finding: OcsfFinding;
  /** The single row to render. */
  item: KvItem;
}

/**
 * A SINGLE path-annotated row, for use inside a layout that is not itself a
 * key-value list — an ExpandableSection body, a Grid column. Renders the same
 * label/value/annotation as one row of JsonPathKeyValues.
 */
export function JsonPathKeyValueRow({
  finding,
  item,
}: JsonPathKeyValueRowProps): React.JSX.Element {
  return (
    <div className="ocsf-kv">
      <KvRow finding={finding} item={item} />
    </div>
  );
}

/** One titled group of rows, for JsonPathKeyValueGroups. */
export interface KvGroup {
  /** Group heading rendered above the rows. */
  title?: string;
  items: readonly KvItem[];
}

export interface JsonPathKeyValueGroupsProps {
  finding: OcsfFinding;
  /** The titled groups to render, each stacked one above the next. */
  groups: readonly KvGroup[];
  /** Retained for API compatibility; ignored — groups always stack vertically. */
  columns?: KvColumns;
  ariaLabel?: string;
}

/**
 * Render several TITLED groups of path-annotated rows, each group STACKED one
 * above the next, and within each group ONE pair per row. Groups no longer sit
 * side by side, so a visual row is always a single label/value pair.
 */
export function JsonPathKeyValueGroups({
  finding,
  groups,
  ariaLabel,
}: JsonPathKeyValueGroupsProps): React.JSX.Element {
  return (
    <div
      className="ocsf-kv-groups"
      data-columns={1}
      {...(ariaLabel !== undefined ? { role: "group", "aria-label": ariaLabel } : {})}
    >
      {groups.map((group, groupIndex) => (
        <div key={group.title ?? `group-${String(groupIndex)}`}>
          {group.title !== undefined && (
            <div className="ocsf-kv-group__title">
              <Box variant="awsui-key-label">{group.title}</Box>
            </div>
          )}
          <div className="ocsf-kv" data-columns={1}>
            {group.items.map((item, index) => (
              <KvRow key={rowKey(item, index)} finding={finding} item={item} />
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

/**
 * A path annotation for a value rendered in a custom layout (a table cell, a
 * heading, an expandable body). No longer prints inline — it plants a hidden
 * marker so the path flows into the page-level rail with everything else.
 */
export function JsonPath({ path }: { path: string }): React.JSX.Element {
  return <PathMarker path={path} />;
}

