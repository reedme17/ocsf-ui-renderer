# Contributing

The most useful contributions are reproducible improvements based on a real integration need: support for an additional documented finding shape, fixes to field semantics or paths, accessibility, localization, and integration examples.

1. Fork or branch after the owner has cleared release access. Choose a narrow issue and explain the user task it affects.
2. Use fictional or independently cleared sample data. Never include internal URLs, customer events, credentials or proprietary code.
3. Add a regression fixture covering the failure; preserve source paths, identifiers and unknown fields and do not fabricate values.
4. Run `npm ci`, `npm run typecheck`, `npm test`, `npm run build:lib`, `npm run test:render` and `npm run build:demo`.
5. In the PR, document before/after behavior, affected classes, input version, evidence source and limitations. Screenshots must contain fictional data.

## Report a compatibility issue

Use the compatibility issue template. Link the public specification or producer documentation if available and provide a small sanitized or synthetic reproduction. Report actual observed behavior, not presumed compatibility.

## Report an integration

If you independently evaluate or integrate the package, we welcome a report containing your use case, version/commit, how you embedded it, verified findings classes, observed gaps, and a public reproducible artifact if possible. A fork, star or evaluation alone is not evidence of production adoption. Disclose any relationship with the project owner and whether an integration is experimental or deployed.

See [visualization guidelines](VISUALIZATION_GUIDELINES.md) and [compatibility boundaries](COMPATIBILITY.md).
