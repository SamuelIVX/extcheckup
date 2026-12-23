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
4. Run the required pre-release review gate and fix any valid findings before committing:
   - `coderabbit review --agent`
   - Security and maintainability reviews
   - Webview accessibility and interface reviews
5. Commit the version bump, `CHANGELOG.md`, and any review fixes.
6. Review `npx vsce ls` — confirm only `dist/`, `package.json`, `README.md`, `CHANGELOG.md`, `LICENSE`, and `icon.png` are included.
7. Package, self-scan the packaged VSIX, and verify locally against committed `HEAD`:
   - `npm run package`
   - `npm run self-scan -- --vsix extcheckup-<version>.vsix`
   - `npm run verify-release -- --vsix extcheckup-<version>.vsix --ref HEAD`
8. Smoke test in a clean editor profile:
   - `npm run smoke-vsix -- --vsix extcheckup-<version>.vsix`
   - `code --extensions-dir "$(mktemp -d)" --install-extension extcheckup-<version>.vsix`
   - Run scan, open report, check keyboard focus/ARIA live counts/filter buttons/high contrast/200% zoom, export Markdown & JSON, uninstall.
   - *(If `code` CLI is unavailable, perform manually and note in the PR.)*
9. Push tag `v<version>` and approve the `release` environment gate.
10. Verify the published artifact downloaded from the GitHub Release:
    - `npm run verify-release -- --vsix <downloaded.vsix> --ref v<version>`
11. Confirm the Marketplace listing installs cleanly in a fresh profile.
12. Include the self-scan summary in release notes (optionally link third-party scans such as Socket / isMalicious / VirusTotal).

## Verifying a published release
```bash
sha256sum -c extcheckup-<version>.vsix.sha256
gh attestation verify extcheckup-<version>.vsix --owner SamuelIVX
npm run verify-release -- --vsix extcheckup-<version>.vsix --ref v<version>
```
