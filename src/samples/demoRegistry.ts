import { OCSF_FINDING_CLASSES, getClassDefinition } from "../ocsf/classes";
import type { OcsfClassUid, SampleDescriptor } from "../types";
import { renderers } from "../library/renderers";
import { portableFixtures } from "./portableFixtures";
import { schema110Fixtures } from "./schema110Fixtures";
import { syntheticCode, syntheticNetwork } from "./syntheticFindings";
import { getString } from "../ocsf/paths";

export const SAMPLES: readonly SampleDescriptor[] = [...portableFixtures, syntheticCode, syntheticNetwork, ...schema110Fixtures].map((finding, i) => {
  const uid = finding.class_uid as OcsfClassUid;
  const classDef = getClassDefinition(uid)!;
  return {
    id: `demo-${i+1}`, classUid:uid, className:classDef.className,
    navLabel:getString(finding,"finding_info.title") ?? getString(finding,"message") ?? classDef.className,
    navSubtitle: `${getString(finding,"metadata.product.name") ?? getString(finding,"metadata.product.vendor_name") ?? "Example producer"} · Synthetic`,
    data:finding, panel:renderers[uid],
    sourceLabel: i === 2 ? "AlphaSOC documentation pattern (synthetic)" : i === 3 ? "Cisco community mapping pattern (synthetic)" : i === 12 ? "AWS exposure documentation pattern (synthetic)" : "Synthetic fixture",
  };
});
export function getSamplesByClass(samples: readonly SampleDescriptor[] = SAMPLES) {
  return OCSF_FINDING_CLASSES.map(classDef => ({classDef, samples:samples.filter(s => s.classUid === classDef.classUid)}));
}
export function getSampleById(id: string | undefined, samples: readonly SampleDescriptor[] = SAMPLES) {
  return samples.find(s => s.id === id);
}
