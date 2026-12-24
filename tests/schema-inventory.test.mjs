import test from "node:test";
import assert from "node:assert/strict";
import { TARGET_SCHEMA_VERSION, getSchemaClass, getEnumCaption } from "../src/ocsf/schemaInventory.ts";
import { inspectFinding } from "../src/ocsf/importFindings.ts";
import { schema110Fixtures } from "../src/samples/schema110Fixtures.ts";
test("v1.10.0 inventory covers the seven non-deprecated Findings classes", () => {
  assert.equal(TARGET_SCHEMA_VERSION, "1.10.0");
  assert.equal(getSchemaClass(2001), undefined);
  for (let uid = 2002; uid <= 2008; uid++) {
    const def = getSchemaClass(uid);
    assert.ok(def, String(uid));
    assert.ok(def.profiles.includes("physical_site"), String(uid));
    assert.equal(def.attributes.physical_site.type, "physical_site");
    assert.equal(def.attributes.severity_id.enum["4"], "High");
    assert.equal(def.attributes.time_dt.type, "datetime_t");
  }
});
test("new findings fields and class-scoped enum captions are present", () => {
  assert.equal(getEnumCaption(2004, "likelihood_id", 4), "High");
  assert.equal(getEnumCaption(2004, "likelihood_id", 3), "Moderate");
  assert.equal(getSchemaClass(2005).attributes.is_declared_incident.type, "boolean_t");
  assert.equal(getSchemaClass(2005).attributes.resolved_time.type, "timestamp_t");
  assert.equal(getEnumCaption(2005, "status_id", 3), "On Hold");
  assert.equal(getEnumCaption(2004, "status_id", 3), "Suppressed");
  for (const uid of [2002,2003,2004,2006,2007,2008])
    assert.ok(getSchemaClass(uid).attributes.risk_score, String(uid));
});
test("1.10 fixtures and legacy version handling preserve values", () => {
  for (const f of schema110Fixtures) {
    const r = inspectFinding(f);
    assert.ok(r.ok);
    assert.equal(r.finding, f);
    assert.equal(r.warnings.length,0);
  }
  const f = schema110Fixtures[2];
  for(const version of ["1.9.0","1.10.0"]) assert.equal(inspectFinding({...f,metadata:{version}}).warnings.length,0);
  for(const version of ["1.1.0","1.5.0","1.11.0-dev"]) assert.equal(inspectFinding({...f,metadata:{version}}).warnings.length,1);
  assert.equal(inspectFinding({...f,metadata:{}}).warnings.length,1);
});
