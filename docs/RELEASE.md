# Release Checklist

ExtCheckup publishes exclusively through GitHub Actions (`publish.yml`) using
VS Code Marketplace Trusted Publishing (OIDC). No human publishes from a laptop
and no PAT is stored in repository secrets.

## One-time setup
- [ ] Enable 2FA on the VS Code Marketplace publisher account (`samuelivx`).
- [ ] Configure a Marketplace Trusted Publishing policy pinned to:
  - Repository: `SamuelIVX/extcheckup`
  - Workflow: `publish.yml`
  - Environment: `release`
- [ ] Protect `main` (required CI checks) and `v*` tags.
- [ ] Create GitHub Environment `release` with a required reviewer.

## Per-release steps
1. Bump `version` in `package.json` and `TOOL_VERSION` in `src/version.ts`.
2. Update `CHANGELOG.md`.
3. Run all checks locally:
   - `npm run typecheck`
   - `npm run lint`
   - `npm test`
   - `npm run build`
   - `npm run self-scan`
4. Review `npx vsce ls` — confirm only `dist/`, `package.json`, `README.md`, `CHANGELOG.md`, `LICENSE`, and `icon.png` are included.
5. Package and verify locally:
   - `npm run package`
   - `npm run verify-release -- --vsix extcheckup-<version>.vsix --ref HEAD`
6. Smoke test in a clean editor profile:
   - `code --extensions-dir "$(mktemp -d)" --install-extension extcheckup-<version>.vsix`
   - Run scan, open report, export Markdown & JSON, uninstall.
   - *(If `code` CLI is unavailable, perform manually and note in the PR.)*
7. Push tag `v<version>` and approve the `release` environment gate.
8. Verify the published artifact downloaded from the GitHub Release:
   - `npm run verify-release -- --vsix <downloaded.vsix> --ref v<version>`
9. Confirm the Marketplace listing installs cleanly in a fresh profile.
10. Include the self-scan summary in release notes (optionally link third-party scans such as Socket / isMalicious / VirusTotal).
