# OCSF UI Renderer

OCSF UI Renderer is a React/TypeScript reference implementation for presenting finding details from the [Open Cybersecurity Schema Framework (OCSF)](https://schema.ocsf.io/1.10.0/categories/findings). It maps security finding fields to a consistent interface while preserving the JSON path behind each displayed value. The UI is built with the Cloudscape Design System using the official One Theme (`Theme.OneTheme`), enabled via the global styles API.

This is an independent reference prototype. It is not an official OCSF product, a certified validator, a security scanner, or evidence of deployment by any vendor.

## Run locally

Use Node.js 22.13 or newer (Node.js 24 is recommended).

```sh
npm ci
npm run dev
```

Open the URL printed by Vite. For a production build:

```sh
npm run typecheck
npm test
npm run build
npm run preview
```

The build output is in `dist/`.

## Embed the finding viewer

The same renderer used by the demo is available as a standalone React 19
component with TypeScript declarations, CSS and JSON compatibility helpers.
It has no navigation shell, bundled sample data, network calls or event storage.

Build and install a local package:

    npm ci
    npm pack
    # In a separate React 19 project:
    npm install /absolute/path/to/ocsf-ui-renderer-0.4.0.tgz

Set the host application's Cloudscape One Theme once; if the host already uses
Cloudscape, retain its existing global theme setup. Import the stylesheet and
render a normalized OCSF finding:

    import "@cloudscape-design/global-styles/index.css";
    import "ocsf-ui-renderer/style.css";
    import { setThemeClass, Theme } from "@cloudscape-design/global-styles";
    import { OCSFFindingViewer, inspectFinding } from "ocsf-ui-renderer";

    setThemeClass(Theme.OneTheme);

    const finding = {
      category_uid: 2, class_uid: 2004, activity_id: 1, type_uid: 200401,
      finding_info: { uid: "example-1", title: "Fictional alert" },
      severity_id: 3,
      metadata: { version: "1.10.0" }
    };

    inspectFinding(finding); // basic compatibility, not full validation
    // In your React component:
    <OCSFFindingViewer finding={finding} showPaths={true} />;

Use showPaths={false} to hide annotations. The host controls placement;
the viewer adapts to its container. A standalone React/Vite integration is
included in examples/consumer and uses only the packed library:

    npm pack
    cd examples/consumer
    npm install
    npm run dev

## Synthetic-only demo

    npm run dev:demo
    # Or generate a deployable static build:
    npm run build:demo
    npm run preview:demo

`dist-demo/` includes only fictional inputs and can be hosted as a static site.
Uploaded JSON is processed in browser memory and does not leave the browser.
See [COMPATIBILITY.md](COMPATIBILITY.md) for tested producer shapes, supported
versions and how to contribute additional integration cases.

## Explore findings

The reference interface covers the seven active OCSF 1.10.0 Findings classes, with 17 fictional examples. The application and synthetic-only demo use the same fictional fixture registry.

| Class UID | Class |
| --- | --- |
| 2002 | Vulnerability Finding |
| 2003 | Compliance Finding |
| 2004 | Detection Finding |
| 2005 | Incident Finding |
| 2006 | Data Security Finding |
| 2007 | Application Security Posture Finding |
| 2008 | IAM Analysis Finding |

Select a sample or choose **Import OCSF JSON** in the sidebar. Import a single JSON object or an array of finding objects. Files may be up to 5 MiB, with up to 100 imported findings per session. Imports remain in browser memory and are cleared by reloading the page or selecting **Clear imported findings**. No backend upload or persistence is implemented.

Imports must have numeric `category_uid: 2` and an active numeric `class_uid` from 2002–2008. If both `activity_id` and `type_uid` exist, their values must be consistent. These are basic compatibility checks, not exhaustive validation against the OCSF schema. Rendering depends on the fields present and producer-specific extensions. The deprecated class 2001 and JSON Lines files are not supported.

The left navigation groups findings by class and supports vendor, product, class and source filters. The Schema Details panel shows the 1.10.0 top-level field inventory, with unknown or producer-specific fields distinguished from recognized attributes. The center column presents the finding and class-specific tabs. The right column aligns JSON paths with displayed data; hover or select a path to locate the field. When the detail area is narrow, the annotations appear inline instead of occupying a separate column. Derived values retain their source paths. The original JSON is accessible in the finding view. Code locations display reported file/line/column details; network reachability displays reported ports, protocol and resources without inventing a path or topology.

For example, the following minimal test document can be imported:

```json
{
  "category_uid": 2,
  "class_uid": 2003,
  "activity_id": 1,
  "type_uid": 200301,
  "finding_info": {
    "title": "Example compliance finding",
    "uid": "example-finding",
    "desc": "Synthetic example for testing the UI"
  },
  "severity_id": 3,
  "resources": [
    { "uid": "example-workload", "type": "Workload", "name": "Example workload" }
  ]
}
```

## Implementation

- `src/App.tsx`: navigation, session-local imports and panel selection.
- `src/samples/index.ts`: development sample registry; the standalone renderer registry is in src/library/renderers.ts.
- `src/samples/syntheticFindings.ts`: fictional vendor-neutral examples.
- `src/panels/`: seven class-specific UI panels.
- `src/components/FindingLayout.tsx`: shared finding presentation.
- `src/components/PathRail.tsx`: row-aligned JSON-path annotations.
- `src/ocsf/`: class metadata, path handling and import validation.
- `reference/ocsf/`: attribution and upstream schema license.
- `tests/`: import and schema inventory regression tests.
- `scripts/`: upstream inventory generation, version-drift checks and packaged renderer tests.
- [Visualization guidelines](VISUALIZATION_GUIDELINES.md): independent presentation and traceability recommendations.

## Contribution and release status

See [CONTRIBUTING.md](CONTRIBUTING.md) for reproducible contributions and reporting. Useful contributions include synthetic samples from additional producer formats, renderer and path mapping tests, and accessibility improvements. Keep sample data fictional or independently cleared for distribution, and annotate values with their actual source paths. Avoid adding real account identifiers, customer events, internal URLs, proprietary code or credentials.

This repository starts from a fresh snapshot and contains fictional sample data. Project licensing and release clearance remain to be determined.
