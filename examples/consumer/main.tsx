import "@cloudscape-design/global-styles/index.css";
import "ocsf-ui-renderer/style.css";
import { setThemeClass, Theme } from "@cloudscape-design/global-styles";
import { createRoot } from "react-dom/client";
import { OCSFFindingViewer, type OcsfFinding } from "ocsf-ui-renderer";
setThemeClass(Theme.OneTheme);

const finding: OcsfFinding = {
  category_uid: 2, class_uid: 2004, activity_id: 1, type_uid: 200401,
  severity_id: 3, status_id: 1, time: 1760000000000,
  metadata: { version: "1.10.0", product: { name: "Independent Example App", vendor_name: "Fictional" } },
  finding_info: { uid: "example-1", title: "Example integrated detection", desc: "Fictional test event." },
  count: 5, evidences: [{ src_endpoint: { ip: "192.0.2.1" } }],
};
createRoot(document.getElementById("root")!).render(
  <main style={{ margin: "24px auto", maxWidth: 1200, padding: 16 }}>
    <h1>Independent consumer example</h1>
    <OCSFFindingViewer finding={finding} />
  </main>,
);
