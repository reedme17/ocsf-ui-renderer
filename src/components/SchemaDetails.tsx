import Container from "@cloudscape-design/components/container";
import ExpandableSection from "@cloudscape-design/components/expandable-section";
import Header from "@cloudscape-design/components/header";
import Box from "@cloudscape-design/components/box";
import SpaceBetween from "@cloudscape-design/components/space-between";
import { JsonPathKeyValues, type KvItem } from "./JsonPathKeyValue";
import { getByPath, formatValue, formatOcsfTime } from "../ocsf/paths";
import { getSchemaClass, getEnumCaption, TARGET_SCHEMA_VERSION } from "../ocsf/schemaInventory";
import type { OcsfFinding } from "../types";

function exact(finding: OcsfFinding, path: string, label: string, time = false): KvItem[] {
  const value = getByPath(finding, path);
  return value === undefined ? [] : [{ label, path, value: time ? formatOcsfTime(value) : formatValue(value) }];
}
function enumRows(finding: OcsfFinding, key: string, label: string): KvItem[] {
  const id = getByPath(finding, key + "_id");
  const reported = getByPath(finding, key);
  const caption = getEnumCaption(finding.class_uid, key + "_id", id);
  return [
    ...(id === undefined ? [] : [{ label: label + " ID", path: key + "_id", value: caption ? `${formatValue(id)} — ${caption} (1.10 reference)` : formatValue(id) }]),
    ...(reported === undefined ? [] : [{ label: label + " (reported)", path: key, value: formatValue(reported) }]),
  ];
}

/** Surface 1.10-specific context, with a non-validating inventory of the actual input. */
export function SchemaDetails({ finding }: { finding: OcsfFinding }) {
  const def = getSchemaClass(finding.class_uid);
  if (!def) return null;
  const rows: KvItem[] = [
    ...exact(finding, "physical_site.uid", "Site ID"),
    ...exact(finding, "physical_site.name", "Site name"),
    ...exact(finding, "physical_site.building", "Building"),
    ...exact(finding, "physical_site.floor", "Floor"),
    ...exact(finding, "physical_site.site_zone.uid", "Site zone ID"),
    ...exact(finding, "physical_site.site_zone.name", "Site zone name"),
    ...exact(finding, "physical_site.site_zone.type_id", "Site zone type ID"),
    ...exact(finding, "physical_site.site_zone.type", "Site zone type"),
    ...exact(finding, "physical_site.site_zone.is_armed", "Site zone armed"),
    ...enumRows(finding, "likelihood", "Likelihood"),
    ...exact(finding, "likelihood_score", "Likelihood score"),
    ...exact(finding, "is_declared_incident", "Declared incident"),
    ...exact(finding, "resolved_time", "Resolved time", true),
    ...exact(finding, "resolved_time_dt", "Resolved time (datetime)", true),
    ...enumRows(finding, "risk_level", "Risk level"),
    ...exact(finding, "risk_score", "Risk score"),
    ...exact(finding, "risk_details", "Risk details"),
  ];
  const fields = Object.keys(finding).sort();
  const known = fields.filter(k => Object.hasOwn(def.attributes, k));
  const unknown = fields.filter(k => !Object.hasOwn(def.attributes, k));
  const inventoryRows: KvItem[] = fields.map(k => {
    const attr = Object.hasOwn(def.attributes,k) ? def.attributes[k] : undefined;
    const path = /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(k) ? k : "[" + JSON.stringify(k) + "]";
    const caption = attr?.enum && typeof finding[k] === "number" ? attr.enum[String(finding[k])] : undefined;
    return { label: k, pathNote: path, value: attr
      ? `${attr.type}${attr.array ? "[]" : ""}${caption ? " — " + caption : ""}`
      : "Outside the core inventory (extension, older field or unmapped)" };
  });
  return <Container header={<Header variant="h2">Schema details</Header>}>
    <SpaceBetween size="m">
      {rows.length > 0 && <JsonPathKeyValues finding={finding} items={rows} ariaLabel="Reported schema context" />}
      <Box color="text-body-secondary" fontSize="body-s">OCSF {TARGET_SCHEMA_VERSION} reference · {known.length} reported core or profile fields · {unknown.length} other fields. See the original JSON for the complete reported values. This inventory is not full schema validation.</Box>
      <ExpandableSection headerText="Reported field inventory">
        <JsonPathKeyValues finding={finding} items={inventoryRows} ariaLabel="Reported attribute inventory" />
      </ExpandableSection>
    </SpaceBetween>
  </Container>;
}
