// Reproducible static React smoke test. No public example JSON is bundled.
// Optionally pass a directory containing authorized public reference records.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { OCSFFindingViewer, inspectFinding, parseImportedFindings } from "../dist-lib/index.js";
import { schema110Fixtures } from "../src/samples/schema110Fixtures.ts";
import { portableFixtures } from "../src/samples/portableFixtures.ts";
const render = f => renderToStaticMarkup(createElement(OCSFFindingViewer,{ finding:f }));
const escape = s => s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#x27;");
function check(f, label) {
  const inspect = inspectFinding(f);
  assert.ok(inspect.ok,label);
  const html = render(f);
  assert.ok(html.includes("Schema details"), label);
  assert.ok(!html.includes("Unsupported finding"),label);
  const title = f.finding_info?.title ?? f.finding_info_list?.[0]?.title ?? f.message ?? f.finding_info?.uid;
  if (typeof title === "string") assert.ok(html.includes(escape(title)),label+" title");
  if (f.physical_site?.name) assert.ok(html.includes(escape(f.physical_site.name)),label+" site");
  if (f.metadata?.correlation_uid) assert.ok(html.includes(escape(f.metadata.correlation_uid)),label+" correlation");
  if (f.likelihood_id !== undefined) assert.ok(html.includes('data-ocsf-path="likelihood_id"'),label+" likelihood ID");
  if (f.resolved_time !== undefined) assert.ok(html.includes('data-ocsf-path="resolved_time"'),label+" resolved time");
}
for (const [i,f] of [...schema110Fixtures,...portableFixtures].entries()) check(f,"Fixture "+i);
console.log("15 synthetic fixtures rendered using the built package.");
if(process.argv[2]) {
  let count=0;
  for (const name of readdirSync(process.argv[2]).filter(n=>n.endsWith(".json"))) {
    for (const f of parseImportedFindings(readFileSync(join(process.argv[2],name),"utf8"))){
      check(f,name); console.log("PASS",name,f.metadata?.version,f.class_uid); count++;
    }
  }
  console.log(count+" local external reference records passed (static rendering; no redistribution).");
}
