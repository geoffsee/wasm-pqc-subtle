# Unstick status (2026-12-21)

Weekly unsticker PAT (`RELEASE_TOKEN`) can push **non-workflow** commits to
`main` (ruleset bypass), squash-merge a green PR, and **create** issues, but
**cannot**:

| Action | Result |
|---|---|
| Push `.github/workflows/*` | rejected — missing `workflow` scope (`GH013`) |
| `gh pr comment` / `gh pr update-branch` / `gh pr create` | 403 `Resource not accessible by personal access token` |
| `gh workflow run` / `gh run rerun` | 403 `Resource not accessible by personal access token` |
| Issue comment | 403 `Resource not accessible by personal access token` |
| Read Actions `GITHUB_TOKEN` in Supervisor agent step | not injected (only `GH_TOKEN=RELEASE_TOKEN`) |
| Code scanning alerts API | 403 (check-run annotations still readable) |

`@dependabot rebase` posted by the scheduled updater (`GITHUB_TOKEN`) is
rejected: "only users with push access". Updating a Dependabot branch has to
be a git merge of `main` plus `git push` with `RELEASE_TOKEN`.

## Landed this run

| Item | Result |
|---|---|
| 2026-12-21: Dependabot PRs | **#40** (`github/codeql-action` 4.39.6→4.39.7) auto-merged green. Workflow-only change, so no release needed; `main` push CI skipped (`GITHUB_TOKEN` merge). Cargo Dependabot run opened no PR. |
| 2026-12-21: Transitive `Cargo.lock` refresh | `block-buffer` 0.12.2→0.12.3, `keccak` 0.2.3→0.2.4, `libc` 0.2.191→0.2.192. fmt, native tests, and wasm32-unknown-unknown / wasm32-wasip2 release builds passed. Pushed to `main` to trigger Auto Tag. |
| 2026-12-15: Open Dependabot PRs | **#38** (`ml-dsa` 0.1.2→0.1.3, `ml-kem` 0.3.4→0.3.7, `cargo-minor-and-patch`). CI green but **BEHIND** `#39`; auto-merge blocked by strict status checks. Merged `main` into the Dependabot branch with `RELEASE_TOKEN` (rebase comment/API update-branch still 403). Auto-merge squash-landed after Test/CodeQL went green. |
| Auto Tag after Dependabot merge | Still **does not fire**: Dependabot auto-merge uses `GITHUB_TOKEN` on `pull_request`, so the resulting `main` push skips Auto Tag / Test / CodeQL. |
| 2026-12-15: Transitive `Cargo.lock` refresh | `cargo update` moved `ml-kem` 0.3.7→0.3.8, `wit-bindgen` 0.64.0→0.64.1 (+ core/rust/macro), `autocfg` 1.5.1→1.5.2, `cpufeatures` 0.3.1→0.3.2, `hybrid-array` 0.4.15→0.4.16, `indexmap` 2.14.2→2.15.0, `keccak` 0.2.2→0.2.3, `serde`/`serde_core`/`serde_derive` 1.0.229→1.0.230. Native lib tests passed. Pushed to `main`; Auto Tag cut **v0.2.18**; Release published npm **0.2.18** (OIDC + provenance). |
| Scheduled CodeQL on `main` | Run [49397814643](https://github.com/geoffsee/wasm-pqc-subtle/actions/runs/49397814643) failed on SARIF upload (`malformed request` from GitHub). Analysis itself succeeded; `gh run rerun` is still 403. Fresh push / release commit CodeQL on tip is green. |

PR #26 (`feat/npm-component`) is still open and **BEHIND**/`BLOCKED`: required checks need workflow approval after `github-actions[bot]` branch updates (unsticker cannot approve/rerun). Feature PR, not a Dependabot blocker. Failed Release runs for tags **v0.2.5** and **v0.2.6** are unchanged (rerun is still 403).

## Still blocked (owner apply)

`.github/unstick-dependabot-oidc.patch` still cannot be pushed (workflow
scope). Verified again this run: `gh pr comment` / `update-branch` / `run rerun`
remain 403; Dependabot auto-merge still uses `GITHUB_TOKEN`.

Dependabot auto-merge still uses `GITHUB_TOKEN` on `pull_request`, so merges
do not start Auto Tag / Test / CodeQL on the resulting `main` push. The
scheduled `Update outdated PR branches` job still tries `@dependabot rebase`,
which Dependabot rejects for this token model — behind Dependabot PRs stay
stuck until a human/unsticker merges `main` and pushes.

### Owner: grant token scopes, then apply (one shot)

The live rejection is classic PAT scope `workflow` (`GH013`). Ruleset bypass
is already allowed for this token.

1. Edit `RELEASE_TOKEN` (or replace it) with:
   - **Contents**: Read and write
   - **Workflows**: Read and write (`workflow` scope)
   - **Pull requests**: Read and write
   - **Actions**: Read and write
2. Ensure npm Trusted Publisher for `wasm-pqc-subtle` points at `release.yml`.
3. Run:

```bash
git checkout main && git pull
git apply .github/unstick-dependabot-oidc.patch
git add .github/workflows
git commit -m "ci: unstick Dependabot merge attribution and npm OIDC publish"
git push origin main
# Failed v0.2.5 / v0.2.6 tag workflows still have the old release.yml.
# After the patch is on main, rerun those failed runs or dispatch Release
# only if you intend to republish an already-tagged version.
```

After the patch lands, Supervisor receives Actions `GITHUB_TOKEN` with
`workflows: write` and can edit workflows on future runs even if
`RELEASE_TOKEN` still lacks the workflow scope.

## What the patch fixes

1. Dependabot auto-merge via `pull_request_target` + `RELEASE_TOKEN` (triggers Auto Tag/CI).
2. Auto-merge gate on `update-type != semver-major` only.
3. Behind Dependabot branches: merge `main` and push with `RELEASE_TOKEN` (rebase comments are rejected).
4. Release: drop `setup-node` `registry-url`; clear `NODE_AUTH_TOKEN` (npm OIDC).
5. Supervisor receives Actions `GITHUB_TOKEN` with `workflows: write`.
