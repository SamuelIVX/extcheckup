# Aggregate-only ExtCheckup export
Comparison already exists. Full JSON intentionally serializes the entire scan. Preserve existing JSON and Markdown behavior and the existing export command, cancellation and atomic writer. Add a distinctly labeled counts-only JSON option. Recompute severity counts from validated extensions. Include complete, partial, failed, not-started and unknown coverage counts so missing legacy coverage is explicit. Include counts of inventory failures and unindexed candidates when available, null if unknown. Never emit input strings, timestamps, paths, identifiers, evidence, diagnostics, URLs or extra properties. Use only fixed field names and aggregate counts. No upload, change to storage or new permissions. Avoid promising anonymity. Test adversarial strings, missing coverage, malformed severities, normal exports and command routing. Document the distinction and limitations. Run build, lint, typecheck and test.

Only extensions retained after severity filtering contribute to reportedExtensions,
reportedSeverity and reportedCoverage. Inventory counts apply to the entire scan.
Use a dedicated extcheckup-counts filename prefix and test a filtered report.
