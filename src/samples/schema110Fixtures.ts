// Fictional renderer scenarios for the 1.10 release. These test presentation
// and schema field lookup, not complete event conformance.
import type { OcsfClassUid, OcsfFinding } from "../types";

const base = (uid: OcsfClassUid, className: string, title: string): OcsfFinding => ({
  category_uid: 2, category_name: "Findings", class_uid: uid, class_name: className,
  activity_id: 1, activity_name: "Create", type_uid: uid * 100 + 1,
  severity_id: 3, status_id: 1, time: 1784653200000,
  metadata: { version: "1.10.0", product: { vendor_name: "Fictional 1.10 Lab", name: "Schema scenarios" }, profiles: ["physical_site"] },
  ...(uid === 2005 ? { message: title, finding_info_list: [{uid:"example-child",title:"Related synthetic finding"}] } :
    { finding_info: { uid: `synthetic-110-${uid}`, title, desc: "Fictional 1.10 renderer fixture." }, resources: [{ uid:"example-asset", name:"Example asset", type:"Device" }] }),
  physical_site: { uid:"site-example", name:"Example site", building:"Building B", floor:"2",
    site_zone:{ name:"Secure workshop", type_id:3, type:"Restricted", is_armed:false } },
});

export const schema110Fixtures: OcsfFinding[] = [
  { ...base(2002,"Vulnerability Finding","Dependency finding with site context"), vulnerabilities:[{cve:{uid:"CVE-2099-0001"}}], risk_level_id:3, risk_score:75 },
  { ...base(2003,"Compliance Finding","Control finding with site context"), compliance:{ control:"example-control",status_id:3,status:"Fail" },risk_level_id:2,risk_score:50 },
  { ...base(2004,"Detection Finding","Exposure finding with likelihood and site context"), likelihood_id:4,likelihood:"High",likelihood_score:80, risk_level_id:3, risk_score:75,
    finding_info:{uid:"example-exposure",title:"Service exposure with likelihood",related_events:[{uid:"example-related",title:"Synthetic related finding",type_uid:200201}],related_events_count:1},
    impact_id:3, is_alert:true },
  { ...base(2005,"Incident Finding","Resolved incident with declared status"), activity_id:3, activity_name:"Close",type_uid:200503,status_id:4,
    is_declared_incident:true, resolved_time:1784656800000, resolved_time_dt:"2026-07-21T18:00:00Z" },
  { ...base(2006,"Data Security Finding","Data finding with site context"), file:{name:"example.txt"}, risk_level_id:1 },
  { ...base(2007,"Application Security Posture Finding","Application finding with site context"), application:{name:"Example app",uid:"app-example"},risk_level_id:4 },
  { ...base(2008,"IAM Analysis Finding","IAM finding with site context"), access_analysis_result:{access_type:"Unused Access"}, risk_score:40 },
];
