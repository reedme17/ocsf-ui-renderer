import { useRef, type CSSProperties } from "react";
import Alert from "@cloudscape-design/components/alert";
import {
  colorBorderDividerDefault, colorBorderDividerSecondary, colorTextBodySecondary,
  colorBorderItemSelected, fontFamilyMonospace, fontSizeBodyS,
  spaceScaledL, spaceScaledM, spaceScaledS, spaceScaledXs, spaceScaledXxs,
} from "@cloudscape-design/design-tokens";
import { ImportedFindingBoundary } from "../components/ImportedFindingBoundary";
import { PathRail } from "../components/PathRail";
import { inspectFinding } from "../ocsf/importFindings";
import { renderers } from "./renderers";
import { SchemaDetails } from "../components/SchemaDetails";
import SpaceBetween from "@cloudscape-design/components/space-between";

const tokens = {
  "--ocsf-divider": colorBorderDividerDefault,
  "--ocsf-divider-subtle": colorBorderDividerSecondary,
  "--ocsf-text-secondary": colorTextBodySecondary,
  "--ocsf-highlight": colorBorderItemSelected,
  "--ocsf-mono": fontFamilyMonospace,
  "--ocsf-small": fontSizeBodyS,
  "--ocsf-space-l": spaceScaledL,
  "--ocsf-space-m": spaceScaledM,
  "--ocsf-space-s": spaceScaledS,
  "--ocsf-space-xs": spaceScaledXs,
  "--ocsf-space-xxs": spaceScaledXxs,
} as CSSProperties;

export interface OCSFFindingViewerProps {
  /** An OCSF finding object. Basic compatibility is checked; not schema certification. */
  finding: unknown;
  /** Show the separate path rail or inline annotations. Defaults to true. */
  showPaths?: boolean;
}

/** Embeddable, sample-independent OCSF Findings viewer. No network or storage. */
export function OCSFFindingViewer({ finding, showPaths = true }: OCSFFindingViewerProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const result = inspectFinding(finding);
  if (!result.ok) return <Alert type="error" header="Unsupported finding">{result.error}</Alert>;
  const Panel = renderers[result.finding.class_uid];
  return (
    <div className={`ocsf-split${showPaths ? "" : " ocsf-split--no-paths"}`} style={tokens}>
      <div className="ocsf-panel ocsf-split__panel" ref={panelRef}>
        <ImportedFindingBoundary finding={result.finding}>
          <SpaceBetween size="m">
          {result.warnings.length > 0 && <Alert type="warning" header="Compatibility note">{result.warnings.join(" ")}</Alert>}
          <Panel finding={result.finding} />
          <SchemaDetails finding={result.finding} />
          </SpaceBetween>
        </ImportedFindingBoundary>
      </div>
      {showPaths && <PathRail panelRef={panelRef} resetKey={result.finding.class_uid} />}
    </div>
  );
}
