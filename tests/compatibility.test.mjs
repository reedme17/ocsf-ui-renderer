import test from "node:test";
import assert from "node:assert/strict";
import { inspectFinding, parseImportedFindings } from "../src/ocsf/importFindings.ts";
import { portableFixtures } from "../src/samples/portableFixtures.ts";
test("portable fixtures: all seven classes, independent producer shapes, original data retained", () => {
  assert.deepEqual(new Set(portableFixtures.map(x=>x.class_uid)), new Set([2002,2003,2004,2005,2006,2007,2008]));
  assert.deepEqual(parseImportedFindings(JSON.stringify(portableFixtures)), portableFixtures);
  for (const finding of portableFixtures) {
    const result = inspectFinding(finding);
    assert.equal(result.ok, true);
    assert.equal(result.finding, finding);
    assert.equal(result.warnings.length, finding.metadata.version === "1.9.0" ? 0 : 1);
  }
});
test("vendor extension and omitted cloud fields remain intact", () => {
  const network = portableFixtures[2], endpoint = portableFixtures[3];
  assert.equal(network.cloud, undefined);
  assert.equal(endpoint.cloud, undefined);
  assert.equal(inspectFinding(network).finding.unmapped.source_format_note, "Fictional network extension");
  assert.equal(inspectFinding(endpoint).finding.evidences[1].process.pid, 1234);
});
test("direct API rejects incompatible IDs and malformed data", () => {
  for (const finding of [null, {}, [], {category_uid:2,class_uid:2004,type_uid:200201},
    {category_uid:2,class_uid:2004,activity_id:"1"}, {category_uid:2,class_uid:2004,type_uid:"200401"}]) {
    assert.equal(inspectFinding(finding).ok, false);
  }
});
