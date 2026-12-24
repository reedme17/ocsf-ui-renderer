// Detect new stable upstream tags. This command is read-only and never updates
// or claims compatibility with new schema versions automatically.
import { readFileSync } from "node:fs";
const pinned = JSON.parse(readFileSync(new URL("../src/ocsf/schema-inventory.json", import.meta.url),"utf8")).version;
const url = "https://api.github.com/repos/ocsf/ocsf-schema/tags?per_page=100";
const response = await fetch(url, {headers: {"Accept":"application/vnd.github+json", ...(process.env.GITHUB_TOKEN ? {Authorization:"Bearer "+process.env.GITHUB_TOKEN} : {})}, signal:AbortSignal.timeout(20000)});
if(!response.ok) throw new Error("Upstream tag lookup failed: "+response.status);
const tags = await response.json();
const versions = tags.map(t=>t.name).filter(t=>/^v\d+\.\d+\.\d+$/.test(t)).map(t=>t.slice(1));
const compare = (a,b) => {const x=a.split(".").map(Number), y=b.split(".").map(Number);return x[0]-y[0] || x[1]-y[1] || x[2]-y[2];};
const latest = versions.sort(compare).at(-1);
if(!latest) throw new Error("No stable tags returned.");
console.log("Pinned schema:",pinned,"Latest stable tag:",latest);
if(compare(latest,pinned)>0){console.error("New OCSF release detected. Review the release diff and regenerate inventory after review."); process.exitCode=1;}
