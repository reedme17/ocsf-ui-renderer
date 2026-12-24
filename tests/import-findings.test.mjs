import test from "node:test";
import assert from "node:assert/strict";
import { MAX_IMPORT_BYTES, parseImportedFindings } from "../src/ocsf/importFindings.ts";

const finding = { category_uid: 2, class_uid: 2002, activity_id: 1, type_uid: 200201 };
test("all seven active classes route with no data mutation", () => {
  const entries = Array.from({ length: 7 }, (_, i) => ({
    ...finding, class_uid: 2002 + i, type_uid: (2002 + i) * 100 + 1,
  }));
  assert.deepEqual(parseImportedFindings(JSON.stringify(entries)), entries);
  assert.deepEqual(parseImportedFindings("\uFEFF" + JSON.stringify(finding)), [finding]);
});
test("invalid JSON, shapes and inconsistent classifications are rejected", () => {
  for (const text of ["{", "null", "[]", "[1]", '{"category_uid":2,"class_uid":2001}',
    '{"category_uid":1,"class_uid":2002}', JSON.stringify({ ...finding, type_uid: 1 }),
    JSON.stringify({ ...finding, class_uid: "2002" })]) {
    assert.throws(() => parseImportedFindings(text));
  }
});
test("oversized, excessive, deeply nested and prototype-sensitive inputs are rejected", () => {
  assert.throws(() => parseImportedFindings(" ".repeat(MAX_IMPORT_BYTES + 1)));
  assert.throws(() => parseImportedFindings(JSON.stringify(Array(101).fill(finding))));
  assert.throws(() => parseImportedFindings('{"category_uid":2,"class_uid":2002,"__proto__":{}}'));
  let nested = {};
  for (let i = 0; i < 45; i++) nested = { nested };
  assert.throws(() => parseImportedFindings(JSON.stringify({ ...finding, nested })), /nested/);
});
