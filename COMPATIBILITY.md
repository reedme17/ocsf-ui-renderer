# Compatibility and verification

OCSF UI Renderer targets the seven active OCSF 1.10.0 Findings classes (2002–2008), using a generated top-level inventory from the official [v1.10.0 schema](https://github.com/ocsf/ocsf-schema/tree/v1.10.0). The renderer supports 1.9.0 as a previous tested version. Older, missing or unknown versions are best-effort and trigger a warning. This is a display layer, not a normalization pipeline or a full schema validator.

## Verification matrix

| Input | Version | Class | Source | Local result |
| --- | --- | --- | --- | --- |
| Seven new synthetic fixtures | 1.10.0 | 2002–2008 | Project-authored fictional records | Rendered, including newly added fields |
| Portable fictional fixtures | 1.1–1.9 | 2002–2008 | Project-authored shapes | Rendered |
| AWS Security Hub exposure finding | 1.4.0-dev | 2004 | [Official sample](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-findings-sample.html) | Imported and rendered |
| AlphaSOC raw and correlated findings (two records) | 1.5.0 | 2004 | [Official examples](https://docs.alphasoc.com/escalating_findings/ocsf/) | Imported and rendered |
| Cisco Secure Endpoint mapping | 1.1.0 | 2004 | [Community example](https://gist.github.com/mlmitch/436977e52edb9ae0a1d5125cea04ac6c), not an official Cisco sample | Imported and rendered |

The four external records were copied from their published sources for local testing on 2026-12-24. They are not bundled, redistributed or included in the demo. The automated render test accepts local files so anyone with authorized access can repeat the test. The browser exercise covered synthetic demo navigation, imported external records, filters, narrow key-value presentation, and absence of outgoing third-party network requests or uncaught exceptions in those flows.

These tests establish compatibility with selected record shapes, not certification, deployment, endorsement or independent adoption by these producers. External examples are all Detection Findings and predate 1.10.0. No external 1.10.0 sample has been verified.

## Reproduce

    npm ci
    npm run typecheck
    npm test
    npm run build:lib
    npm run test:render
    npm run build:demo
    npm run preview:demo

For external documentation examples, save each authorized complete JSON object into a local directory outside the repository, then run:

    npm run test:render -- /path/to/local-json-files

Import the same files in the demo; compare titles, severity, resources, evidence, source paths and raw JSON. Confirm extensions remain intact and missing information is not invented. Do not submit customer data, credentials or private identifiers.

## Schema tracking

The generated inventory includes class, inherited base/finding and selected profile attributes, enum captions and requirement hints at the top level. Nested constraints, producer extensions and profile activation are not exhaustively validated. Requirement hints are reference information, not pass/fail validity. Use the official schema tooling for independent validation.

`npm run schema:check` checks the newest stable upstream tag; a scheduled workflow flags version drift. When updating, review upstream changes and regenerate explicitly from a pinned checkout:

    npm run schema:generate -- /path/to/ocsf-schema

Do not change the advertised target until regressions and new fields have been reviewed. Class 2001, non-finding categories, native vendor formats and JSON Lines are unsupported.
