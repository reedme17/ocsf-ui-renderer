// ---------------------------------------------------------------------------
// The app shell.
//
// AppLayout + SideNavigation. The nav sections are the 7 active OCSF Findings
// classes in class_uid order, each header "Class Name (uid)", each item a
// registered sample with its Security Hub bucket as secondary text.
//
// The registered samples and local imports share the same descriptor and panel.
// Renderers are resolved by the standalone viewer, independent of the sample registry.
// ---------------------------------------------------------------------------

import { useRef, useState } from "react";
import Alert from "@cloudscape-design/components/alert";
import Button from "@cloudscape-design/components/button";
import FileUpload from "@cloudscape-design/components/file-upload";
import Select from "@cloudscape-design/components/select";
import FormField from "@cloudscape-design/components/form-field";
import { OCSFFindingViewer } from "@/library";
import { renderers } from "@/library/renderers";
import { TARGET_SCHEMA_VERSION } from "@/ocsf/schemaInventory";
import { MAX_FINDINGS, MAX_IMPORT_BYTES, parseImportedFindings } from "@/ocsf/importFindings";
import { getString } from "@/ocsf/paths";
import type { SampleDescriptor } from "@/types";
import type * as React from "react";

import AppLayout from "@cloudscape-design/components/app-layout";
import Box from "@cloudscape-design/components/box";
import Container from "@cloudscape-design/components/container";
import Header from "@cloudscape-design/components/header";
import Link from "@cloudscape-design/components/link";
import SideNavigation from "@cloudscape-design/components/side-navigation";
import type { SideNavigationProps } from "@cloudscape-design/components/side-navigation";
import SpaceBetween from "@cloudscape-design/components/space-between";

import {
  DEPRECATED_CLASS_NOTE,
  FINDINGS_CATEGORY_UID,
  formatBuckets,
  getClassDefinition,
} from "@/ocsf/classes";

// Loads .ocsf-panel (wide-table overflow fix) regardless of which panel mounts.
import "@/components/JsonPathKeyValue.css";
import "@/App.css";
import { SAMPLES, getSampleById, getSamplesByClass } from "@/samples";

/** Nav hrefs are "#<sample id>"; this strips the marker back to the id. */
const HREF_PREFIX = "#";
const toHref = (sampleId: string): string => `${HREF_PREFIX}${sampleId}`;
const fromHref = (href: string): string =>
  href.startsWith(HREF_PREFIX) ? href.slice(HREF_PREFIX.length) : href;

/**
 * Build the nav from the registry. Every active class gets a section, even with
 * zero samples, so the nav reads as a mirror of the OCSF Findings category.
 */
function buildNavigationItems(samples: readonly SampleDescriptor[], filtering = false): SideNavigationProps.Item[] {
  const items: SideNavigationProps.Item[] = getSamplesByClass(samples).filter(group => !filtering || group.samples.length > 0).map((group) => ({
    type: "section",
    text: `${group.classDef.className} (${group.classDef.classUid})`,
    defaultExpanded: true,
    items:
      group.samples.length > 0
        ? group.samples.map((sample) => ({
            type: "link" as const,
            // Unique finding titles prevent repeated bucket labels from producing
            // indistinguishable entries. Keep the bucket as secondary context.
            text: sample.navLabel,
            info: <Box fontSize="body-s" color="text-body-secondary">{sample.navSubtitle}</Box>,
            href: toHref(sample.id),
          }))
        : [
            {
              type: "link" as const,
              // Bucket as the link text (matching sample items).
              text: formatBuckets(group.classDef.classUid) ?? "No sample yet",
              href: toHref(`__empty_${group.classDef.classUid}`),
            },
          ],
  }));

  items.push({ type: "divider" });
  return items;
}

/** The launch / empty state, keeping the old launch screen's spirit. */
function LaunchState({ samples }: { samples: readonly SampleDescriptor[] }): React.JSX.Element {
  const sampleCount = samples.length;

  return (
    <Container
      header={
        <Header
          variant="h1"
          description={`OCSF ${TARGET_SCHEMA_VERSION} · Explore security findings and their underlying fields`}
        >
          OCSF UI Renderer
        </Header>
      }
    >
      <SpaceBetween size="l">
        <Box variant="p">
          Independent reference viewer for the OCSF{" "}
          <Link
            href={`https://schema.ocsf.io/1.10.0/categories/findings`}
            external
            target="_blank"
          >
            Findings category
          </Link>{" "}
          (category_uid {FINDINGS_CATEGORY_UID}). Pick a sample from the navigation to
          render its finding detail panel, or import your own OCSF JSON. Every displayed value is annotated with the
          JSON path it was read from. Demo fixtures are illustrative, not evidence of vendor certification or deployment.
        </Box>

        {sampleCount === 0 && (
          <Box variant="p" color="text-body-secondary">
            No samples are registered yet. Add entries to src/samples/index.ts to
            populate the navigation.
          </Box>
        )}

        <SpaceBetween size="xs">
          <Box variant="h3">OCSF Findings classes</Box>
          {getSamplesByClass(samples).map((group) => (
            <Box key={group.classDef.classUid} variant="p">
              <Box variant="strong" display="inline">
                {group.classDef.className} ({group.classDef.classUid})
              </Box>{" "}
              <Box color="text-body-secondary" display="inline">
                — {group.classDef.desc}{" "}
                {group.samples.length === 1
                  ? "1 sample."
                  : `${group.samples.length} samples.`}
              </Box>
            </Box>
          ))}
          <Box variant="p" color="text-body-secondary">
            <Box variant="strong" display="inline" color="text-body-secondary">
              {DEPRECATED_CLASS_NOTE.className} ({DEPRECATED_CLASS_NOTE.classUid})
            </Box>{" "}
            — {DEPRECATED_CLASS_NOTE.reason}
          </Box>
        </SpaceBetween>
      </SpaceBetween>
    </Container>
  );
}

/** Shown when a nav placeholder for a class with no samples is selected. */
function NoSampleState({ sampleId }: { sampleId: string }): React.JSX.Element {
  const classUid = sampleId.replace("__empty_", "");
  const group = getSamplesByClass().find(
    (g) => String(g.classDef.classUid) === classUid,
  );

  return (
    <Container
      header={
        <Header variant="h1" description={group?.classDef.desc}>
          {group
            ? `${group.classDef.className} (${group.classDef.classUid})`
            : "No sample"}
        </Header>
      }
    >
      <Box variant="p" color="text-body-secondary">
        No sample is registered for this OCSF class yet. Register one in
        src/samples/index.ts.
      </Box>
    </Container>
  );
}

export function App(): React.JSX.Element {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [imported, setImported] = useState<SampleDescriptor[]>([]);
  const [importError, setImportError] = useState("");
  const [importing, setImporting] = useState(false);
  const nextImportId = useRef(1);
  const importBusy = useRef(false);
  const [vendorFilter, setVendorFilter] = useState("");
  const [productFilter, setProductFilter] = useState("");
  const [classFilter, setClassFilter] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const samples = [...SAMPLES, ...imported];
  const vendorOf = (s: SampleDescriptor) => getString(s.data, "metadata.product.vendor_name") ?? "Unknown vendor";
  const productOf = (s: SampleDescriptor) => getString(s.data, "metadata.product.name") ?? "Unknown product";
  const sourceOf = (s: SampleDescriptor) => s.sourceLabel ?? (s.id.startsWith("imported-") ? "Imported JSON" : "Legacy example");
  const unique = (values: string[]) => [...new Set(values)].sort((a,b) => a.localeCompare(b));
  const options = (values: string[], all: string) => [{label:all,value:""}, ...unique(values).map(value=>({label:value,value}))];
  const vendors = options(samples.map(vendorOf), "All vendors");
  const products = options(samples.filter(s => !vendorFilter || vendorOf(s)===vendorFilter).map(productOf), "All products");
  const classes = options(samples.map(s => s.className), "All classes");
  const sources = options(samples.map(sourceOf), "All sources");
  const filtered = samples.filter(s => (!vendorFilter || vendorOf(s)===vendorFilter) &&
    (!productFilter || productOf(s)===productFilter) && (!classFilter || s.className===classFilter) &&
    (!sourceFilter || sourceOf(s)===sourceFilter));
  const filtering = Boolean(vendorFilter || productFilter || classFilter || sourceFilter);
  const clearFilters = () => { setVendorFilter(""); setProductFilter(""); setClassFilter(""); setSourceFilter(""); };

  const importFile = async (file: File): Promise<void> => {
    if (importBusy.current) return;
    importBusy.current = true;
    setImporting(true);
    setImportError("");
    try {
      if (file.size > MAX_IMPORT_BYTES) throw new Error("JSON must be 5 MiB or smaller.");
      const findings = parseImportedFindings(await file.text());
      if (imported.length + findings.length > MAX_FINDINGS) {
        throw new Error("Clear imported findings before adding more (maximum 100 per session).");
      }
      const added = findings.map((finding): SampleDescriptor => {
        const classDef = getClassDefinition(finding.class_uid);
        const panel = renderers[finding.class_uid];
        if (!classDef || !panel) throw new Error("No renderer is available for this class.");
        const id = `imported-${nextImportId.current++}`;
        return {
          id,
          classUid: finding.class_uid,
          className: classDef.className,
          navLabel: getString(finding, "finding_info.title") ??
            getString(finding, "finding_info_list[0].title") ??
            getString(finding, "message") ?? `Imported ${classDef.className} (${id})`,
          navSubtitle: "Imported JSON",
          data: finding,
          sourceLabel: "Imported JSON",
          panel,
        };
      });
      setImported((previous) => [...previous, ...added]);
      clearFilters();
      setSelectedId(added[0].id);
    } catch (error) {
      setImportError(error instanceof Error ? error.message : "Could not import the file.");
    } finally {
      setImporting(false);
      importBusy.current = false;
    }
  };

  const selectedSample = getSampleById(selectedId ?? undefined, filtered);
  let content: React.JSX.Element;
  if (selectedSample) {
    content = <SpaceBetween size="s">
      <Box color="text-body-secondary" fontSize="body-s">{sourceOf(selectedSample)}</Box>
      <OCSFFindingViewer key={selectedSample.id} finding={selectedSample.data} />
    </SpaceBetween>;
  } else if (selectedId && selectedId.startsWith("__empty_")) {
    content = <NoSampleState sampleId={selectedId} />;
  } else {
    content = <LaunchState samples={filtered} />;
  }

  return (
    <AppLayout
      contentType="default"
      toolsHide
      navigationHide={false}
      navigation={
        <div className="ocsf-nav">
          <Box padding={{ horizontal: "m", top: "m", bottom: "s" }}>
            <SpaceBetween size="xs">
              <FormField label="Vendor"><Select options={vendors} selectedOption={vendors.find(o=>o.value===vendorFilter) ?? vendors[0]}
                onChange={({detail})=>{setVendorFilter(detail.selectedOption.value ?? "");setProductFilter("");}} /></FormField>
              <FormField label="Product"><Select options={products} selectedOption={products.find(o=>o.value===productFilter) ?? products[0]}
                onChange={({detail})=>setProductFilter(detail.selectedOption.value ?? "")} /></FormField>
              <FormField label="Finding class"><Select options={classes} selectedOption={classes.find(o=>o.value===classFilter) ?? classes[0]}
                onChange={({detail})=>setClassFilter(detail.selectedOption.value ?? "")} /></FormField>
              <FormField label="Sample source"><Select options={sources} selectedOption={sources.find(o=>o.value===sourceFilter) ?? sources[0]}
                onChange={({detail})=>setSourceFilter(detail.selectedOption.value ?? "")} /></FormField>
              <Box color="text-body-secondary" fontSize="body-s">{filtered.length} of {samples.length} findings</Box>
              {filtering && <Button variant="link" onClick={clearFilters}>Clear filters</Button>}
              <FileUpload
                value={[]}
                accept=".json,application/json"
                onChange={({ detail }) => {
                  if (detail.value[0]) void importFile(detail.value[0]);
                }}
                constraintText="One JSON object or array; 5 MiB max. Imported locally in this browser."
                i18nStrings={{
                  uploadButtonText: () => importing ? "Importing…" : "Import OCSF JSON",
                  dropzoneText: () => "Drop JSON file here",
                  removeFileAriaLabel: (_, name) => `Remove ${name}`,
                  errorIconAriaLabel: "Error",
                }}
              />
              {importError && <Alert type="error" header="Import failed">{importError}</Alert>}
              {imported.length > 0 && (
                <Button disabled={importing} onClick={() => {
                  setImported([]);
                  clearFilters();
                  setImportError("");
                  if (selectedId?.startsWith("imported-")) setSelectedId(null);
                }}>Clear imported findings ({imported.length})</Button>
              )}
            </SpaceBetween>
          </Box>
          <SideNavigation
            header={{ text: "OCSF UI Renderer", href: HREF_PREFIX }}
            activeHref={selectedId ? toHref(selectedId) : HREF_PREFIX}
            items={buildNavigationItems(filtered, filtering)}
            onFollow={(event) => {
              event.preventDefault();
              const id = fromHref(event.detail.href);
              setSelectedId(id.length > 0 ? id : null);
            }}
          />
        </div>
      }
      content={content}
    />
  );
}

