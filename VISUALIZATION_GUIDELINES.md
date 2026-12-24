# OCSF Findings visualization guidelines

Independent, implementation-oriented recommendations. These are not official OCSF requirements or claims of proven usability effectiveness.

| Principle | Presentation behavior |
| --- | --- |
| Preserve semantics | Distinguish producer severity, risk, likelihood, confidence and lifecycle status. Keep original values and IDs accessible; do not treat these concepts as interchangeable. |
| Maintain provenance | Show the actual JSON path for displayed or derived values. Provide original JSON and distinguish generated formatting from source data. |
| Represent absence honestly | Missing, empty, unknown and not applicable are distinct when the input provides that distinction. Never infer a safe result from missing evidence. |
| Prioritize triage | Show finding identity, status, severity, resources and reported evidence; retain class-specific details. |
| Preserve context | Display the reported timestamps and their meaning. Distinguish activity time from observation or resolution time. Preserve producer time representations. |
| Avoid unsupported inference | Show reported network reachability, code locations and resource relationships; do not invent topology, exploitability or remediation success. |
| Handle variability | Display the source schema version; warn when untested. Retain extensions and unexpected attributes in original JSON. |
| Support accessibility | Use textual status alongside color, keyboard-operable controls, visible focus and readable narrow layouts. |

## Review tasks

For each new producer or finding class, ask a tester to identify the affected resource, severity and supporting evidence; distinguish reported from inferred values; locate the corresponding source paths; and explain an unknown field without guessing. Include narrow-screen and keyboard checks. Report the evaluation setup, results and failures; avoid claiming effectiveness without measurements.

The reference implementation derives its field inventory from the [official OCSF schema](https://github.com/ocsf/ocsf-schema/tree/v1.10.0). The [compatibility matrix](COMPATIBILITY.md) distinguishes tested examples from untested input.
