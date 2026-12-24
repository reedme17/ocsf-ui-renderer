// Generate a compact, reproducible top-level attribute inventory from a
// checkout of an official OCSF release. This is not a full JSON Schema compiler.
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const root = process.argv[2];
if (!root) throw new Error("Usage: node scripts/generate-schema.mjs /path/to/ocsf-schema");
const read = p => JSON.parse(readFileSync(join(root, p), "utf8"));
const version = read("version.json").version;
const dictionary = read("dictionary.json").attributes;
const base = read("events/base_event.json");
const finding = read("events/findings/finding.json");
const categories = read("categories.json").attributes;
const categoryUid = categories.findings.uid;
const fields = readdirSync(join(root, "events/findings")).filter(p => p.endsWith(".json"));
const classes = {};
const merge = (target, source) => {
  for (const [key, attrs] of Object.entries(source ?? {})) {
    if (key === "$include") continue;
    const old = target[key] ?? {};
    target[key] = { ...old, ...attrs, ...(attrs.enum || old.enum ? { enum: { ...old.enum, ...attrs.enum } } : {}) };
  }
};
for (const file of fields.sort()) {
  const schema = read("events/findings/" + file);
  if (!Number.isInteger(schema.uid) || schema["@deprecated"]) continue;
  const chain = schema.extends === "finding" ? [base, finding, schema] : [base, schema];
  const attrs = {};
  const profiles = new Set(chain.flatMap(x => x.profiles ?? []));
  // Include profile attributes as available optional fields. A profile may
  // impose extra requirements when active, which this inventory does not check.
  for (const p of profiles) {
    const data = read("profiles/" + p + ".json");
    merge(attrs, data.attributes);
  }
  for (const cls of chain) merge(attrs, cls.attributes);
  const output = {};
  for (const [key, a] of Object.entries(attrs).sort(([a], [b]) => a.localeCompare(b))) {
    const d = dictionary[key] ?? {};
    const type = a.type ?? d.type ?? "unknown";
    const en = {...d.enum, ...a.enum};
    const item = { label: a.caption ?? d.caption ?? key, type,
      array: a.is_array ?? d.is_array ?? false,
      ...(a.requirement ? { requirement: a.requirement } : {}),
      ...(Object.keys(en).length ? { enum: Object.fromEntries(Object.entries(en).map(([n, v]) => [n, v.caption ?? n])) } : {}) };
    output[key] = item;
    if (profiles.has("datetime") && type === "timestamp_t" && !item.array)
      output[key + "_dt"] = {label: item.label + " (datetime)", type: "datetime_t", array: false};
  }
  classes[categoryUid * 1000 + schema.uid] = { name: schema.caption, attributes: output, profiles: [...profiles].sort() };
}
const doc = { source: "https://github.com/ocsf/ocsf-schema/tree/v" + version, version, classes };
writeFileSync(new URL("../src/ocsf/schema-inventory.json", import.meta.url), JSON.stringify(doc, null, 2) + "\n");
console.log("Generated OCSF " + version + ": " + Object.keys(classes).join(", "));
