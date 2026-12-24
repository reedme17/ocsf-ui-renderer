// All values are fictional, including the producer names. No captured events.
// The two detection shapes are modeled on publicly documented producer patterns,
// not verbatim examples or proof of integration. See COMPATIBILITY.md.
import type { OcsfClassUid, OcsfFinding } from "../types";

const common = (uid: OcsfClassUid, label: string, producer: string): OcsfFinding => ({
  category_uid: 2, category_name: "Findings", class_uid: uid, class_name: label,
  activity_id: 1, activity_name: "Create", type_uid: uid * 100 + 1,
  time: 1760000000000, severity_id: 3, severity: "Medium",
  metadata: { version: "1.9.0", product: { name: producer, vendor_name: "Fictional Lab" } },
  status_id: 1, status: "New",
});

const info = (uid: string, title: string) => ({
  uid, title, desc: "Synthetic test finding; no real event or customer data.", created_time: 1760000000000,
});
const resource = (uid: string, type: string, name: string) => ({ uid, type, name });

export const portableFixtures = [
  {
    ...common(2002, "Vulnerability Finding", "Package Scanner"),
    finding_info: info("portable-vuln", "Outdated dependency in an application"),
    vulnerabilities: [{ cve: {uid: "CVE-2024-0001"}, affected_packages: [{name:"example-lib", version:"1.0.0"}] }],
    resources: [resource("app-1", "Application", "Example application")],
    remediation: { desc: "Install a supported dependency version." },
  },
  {
    ...common(2003, "Compliance Finding", "Cloud Policy Scanner"),
    finding_info: info("portable-compliance", "Audit log retention below policy"),
    compliance: { control: "logging-retention", status_id: 3, status: "Fail" },
    cloud: { provider: "Fictional cloud", region: "example-region" },
    resources: [resource("storage-1", "Storage", "Example audit log store")],
  },
  {
    ...common(2004, "Detection Finding", "Network Analytics"),
    metadata: { version: "1.5.0", product: { vendor_name: "Fictional Network Lab" },
      event_code: "finding-raw", correlation_uid: "correlation-example-1", profiles: ["datetime"] },
    finding_info: { ...info("portable-network", "Unexpected outbound network activity"),
      related_events: [{uid:"portable-network-detail", title:"Synthetic correlated network finding", type_uid:200401}] },
    count: 8, start_time_dt: "2025-10-09T08:45:00Z", end_time_dt: "2025-10-09T08:50:00Z",
    evidences: [{src_endpoint:{hostname:"workstation.example", ip:"192.0.2.10"},
      dst_endpoint:{ip:"198.51.100.10"}, http_request:{url:{hostname:"service.example",url_string:"https://service.example/"}}}],
    observables: [{ name:"evidences[0].src_endpoint.ip", type_id:2, type:"IP Address", value:"192.0.2.10"}],
    unmapped: { source_format_note: "Fictional network extension" },
  },
  {
    ...common(2004, "Detection Finding", "Endpoint Monitor"),
    metadata: { version: "1.1.0", product: { name: "Endpoint Monitor", vendor_name: "Fictional Endpoint Lab" } },
    finding_info: info("portable-endpoint", "Unexpected executable in a temporary directory"),
    evidences: [{file:{name:"example.bin",path:"/tmp/example.bin",size:1200}},
      {process:{pid:1234,name:"example-process",file:{name:"example.bin",path:"/tmp/example.bin"}}}],
    resources: [resource("endpoint-1","Endpoint","Example workstation")],
  },
  {
    ...common(2005, "Incident Finding", "Incident Correlator"),
    message: "Correlated access incident",
    incident_uid: "portable-incident",
    finding_info_list: [info("portable-incident-child", "Unusual login pattern")],
  },
  {
    ...common(2006, "Data Security Finding", "Data Classifier"),
    finding_info: info("portable-data", "Sensitive information in a test document"),
    databucket: { name:"example-documents", file: { name:"synthetic.txt", data_classifications: [
      { uid:"classification-1", name:"Example classification", status_id:1, total:3 },
    ] } },
    resources: [resource("doc-1","Document","synthetic.txt")],
  },
  {
    ...common(2007, "Application Security Posture Finding", "Repository Scanner"),
    finding_info: info("portable-appsec", "Dependency policy requires review"),
    application: { name:"Example application", uid:"app-1", product:{name:"Example Build System"} },
    remediation: { desc:"Review the repository dependency policy." },
    resources: [resource("repo-1","Repository","example-repository")],
  },
  {
    ...common(2008, "IAM Analysis Finding", "Identity Auditor"),
    finding_info: info("portable-iam", "Overbroad permissions on a test service account"),
    access_analysis_result: { access_type:"Unused Access", granted_privileges: [{name:"example.read"}] },
    resources: [resource("identity-1","Service account","example-service-account")],
  },
] satisfies OcsfFinding[];
