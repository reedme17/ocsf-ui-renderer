// Fictional, vendor-neutral UI fixtures. Not captured customer or product data.
// Intended for rendering tests, not a claim of certified schema conformance.
import type { OcsfFinding } from "@/types";

const common: OcsfFinding = {
  activity_id: 1, activity_name: "Create",
  category_uid: 2, category_name: "Findings",
  severity_id: 3, severity: "Medium", status_id: 1, status: "New",
  time: 1760000000000,
  metadata: { version: "1.9.0", product: { name: "Example Scanner", vendor_name: "Example Vendor" } },
  cloud: { provider: "Example Cloud", region: "example-region", account: { uid: "example-account" } },
};

export const syntheticCode: OcsfFinding = {
  ...common, class_uid: 2002, class_name: "Vulnerability Finding", type_uid: 200201,
  type_name: "Vulnerability Finding: Create",
  finding_info: {
    uid: "example-code-finding",
    title: "Synthetic code finding: unchecked input",
    desc: "Illustrative code location from a fictional application.",
    created_time: 1760000000000,
  },
  vulnerabilities: [{
    cwe: { uid: "CWE-20", caption: "Improper Input Validation" },
    affected_code: [{
      file: { name: "example.ts", path: "src/example.ts" },
      start_line: 12, end_line: 15,
      rule: { uid: "example-input-check" },
    }],
  }],
  remediation: { desc: "Validate input before processing." },
  resources: [{ type: "Source repository", name: "Example repository", uid: "example-repo" }],
};

export const syntheticNetwork: OcsfFinding = {
  ...common, class_uid: 2002, class_name: "Vulnerability Finding", type_uid: 200201,
  type_name: "Vulnerability Finding: Create",
  finding_info: {
    uid: "example-network-finding",
    title: "Synthetic reachability finding: service exposure",
    desc: "Illustrative service reachability; no network topology is provided.",
    created_time: 1760000000000,
  },
  // port and protocol follow this project's existing reachability discriminator.
  // Producers may carry these details in vendor-specific extensions instead.
  vulnerabilities: [{ port: 443, protocol: "TCP" }],
  resources: [{ type: "Service", name: "Example service", uid: "example-service" }],
  remediation: { desc: "Review whether inbound network access is required." },
};

export const syntheticCompliance: OcsfFinding = {
  ...common, class_uid: 2003, class_name: "Compliance Finding", type_uid: 200301,
  type_name: "Compliance Finding: Create",
  finding_info: {
    uid: "example-compliance-finding",
    title: "Synthetic compliance finding: logging disabled",
    desc: "Fictional compliance control for a generic workload.",
    created_time: 1760000000000,
  },
  compliance: { control: "example-logging-control", status: "Fail", status_id: 3 },
  resources: [{ type: "Workload", name: "Example workload", uid: "example-workload" }],
  remediation: { desc: "Enable and verify audit logging." },
};
