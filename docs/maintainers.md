# Maintaining this caur repository

Authoritative settings: `repository.yaml`; format/provenance: `.caur.yaml`;
definitions: `packages/*/{PKGBUILD,.SRCINFO,package.yaml}`. There is no global
package registry. Edit README outside its marked generated section. Edit
`templates/` to customize generated content. Never edit `.SRCINFO` independently.
The version 1 template supports x86_64 only.

## Credentials and initialization recovery

Install `git gh gnupg docker python python-yaml pacman base-devel devtools`.
Authenticate with `gh auth login`. Docker must be available to your account.
The repository name defaults to `caur-repo`. A dedicated signing key is generated
unless `--signing-key` selects an existing key; explicit `--generate-key` is optional.
`caur init` requires a terminal and explicit confirmation; `--yes` / `-y` are
unsupported, including before `init`. It prompts for the signing passphrase and fine-grained PAT
with terminal echo disabled; new-key passphrases must be entered twice.
Cancellation, EOF, or unavailable secure terminal input stops initialization.
To supply secrets without hidden prompts during interactive setup, use `CAUR_SIGNING_PASSPHRASE` and
`CAUR_UPDATE_TOKEN` environment variables, or their `_FD` variants (numeric
inherited descriptors). Redirected stdin is not supported for initialization;
supplied credentials never bypass plan or fingerprint confirmation.
Never put secrets in shell command arguments or repository files. Disable shell
tracing. `--signing-key` and `--expected-fingerprint` accept public fingerprints,
not secrets. Key generation uses an explicitly confirmed identity, supplied with
`--email` or prompted interactively;
both the certification key and signing subkey expire in two years. GPG creates
the revocation certificate outside this repository. Back up the private key,
passphrase, and revocation certificate separately and securely.

GitHub does not provide an API to create fine-grained PATs or introspect their
complete configured permissions. After confirming the plan, `caur init` creates
the empty remote, then displays a supported prefilled creation link and numbered
steps. The PAT lets trusted automation push package-update branches and open
reviewable pull requests; it is not a signing or deployment credential.
The link prefills name, description, owner, suggested 45-day expiry, and Contents
and Pull requests read/write. Select only this repository manually; organization
approval may also be required. Expiry is recommended, not mandatory; the link
does not prove the token's actual expiry.
Confirm that scope when prompted, or set
`CAUR_TOKEN_SCOPE_CONFIRMED=owner/repository` after reviewing it.
Do not broaden the token to all repositories to work around this limitation.

Initialization displays `[N/10]` stages and announces operations before running
them. Colors respect `NO_COLOR` and are disabled for redirected output.
Actions remain disabled during setup and are enabled only after the scaffold
push and branch-protection verification. Enabling Actions does not replay the
initial push; review settings before an authorized manual workflow run.

Cancellation retains created resources and reports their state. From the
original parent directory, use `caur init REPOSITORY --resume`. The private
`.caur-init-REPOSITORY.json` sibling checkpoint contains only non-secret
metadata. Supply credentials again; resume verifies immutable identities,
retained keys, local files, and remote refs before proceeding. It never
overwrites unrelated edits, creates another valid retained key, or force-pushes.
An uncertain creation request requires explicit confirmation before adopting
the verified empty repository. A stale `.caur-init-REPOSITORY.lock` after an
uncatchable termination must be inspected; remove it only when no initializer
is running. Inspect partial keyrings/files rather than replacing them blindly.
If you generated a token but did not paste it, retain it securely or revoke it
in GitHub; caur cannot revoke a token it never received.

For older setups without a checkpoint, inspect `git status`, the public remote,
and GitHub settings and recover manually. Set `CAUR_UPDATE_TOKEN` with
`gh secret set CAUR_UPDATE_TOKEN --env update-automation`
(reads stdin). Set `CAUR_SIGNING_KEY` (armored secret export) and
`CAUR_SIGNING_PASSPHRASE` in the **publication** environment using
`gh secret set NAME --env publication`. Secret values must be supplied via stdin,
never `--body`. Enable Pages with GitHub Actions as its build source. Commit and
push only the reviewed scaffold, then configure default-branch protection:
require `validate`, no force pushes or deletion, and administrator enforcement.
PR approvals are not required. Review your own diffs and validation results
before merging, including bot-created updates.
Check the publication environment restricts deployments to protected branches.
Also restrict **update-automation** to protected branches and store the PAT only
there, never as a repository-wide secret: same-repository PRs could otherwise
alter a workflow to request it.
Publication reviewers are optional. For a
manual approval gate, add yourself under Settings → Environments → publication.
Leave **Prevent self-review** disabled so you can approve your own runs.
Organization policies and PAT approval may need an administrator.
Do not report setup complete until all settings and credential access are verified.

## Daily operations

- `caur package add owner/project [--pkgbuild path/PKGBUILD]`: inspect and import
  one strict single-package definition at a pinned onboarding commit.
- Review the complete source, local diff, and container logs; commit and open a
  pull request. Imported PKGBUILDs are now authoritative, not mirrored upstream.
- `caur package remove NAME`: disable updates and the catalog entry while keeping
  published binaries. `--purge --yes --confirm-purge NAME` explicitly requests all
  its versions be removed from the next active repository; CI history is unchanged.
- `caur refresh [NAME]`: dispatch update preparation. Stable GitHub Releases only,
  Arch `vercmp` ordering, literal pkgver/pkgrel updates, checksums and metadata
  regenerated in isolation, clean build before one PR per package.
- `caur validate --build`: check schemas, matching metadata, clean builds and docs.
- `caur upgrade`: version 1.0.0 is the first template; there are no historical
  migrations or downgrades. Future versions must ship tested ordered migrations.

Pull-request builds must never receive publication secrets or the update PAT.
They run disposable containers with only a temporary package directory mounted,
no host home or Docker socket. Source download and dependency installation are
separate from offline packaging. Docker itself is a trusted dependency, not a
complete defense against kernel/container escapes; use disposable GitHub runners.
Package definitions can execute arbitrary shell code. Never run them on your host.

## Publication and retention

Only reviewed default-branch commits publish; manual runs must use that branch
and obtain publication-environment authorization. The workflow serializes Pages
publication and rejects commits no longer at the default-branch head. Signing
runs separately from untrusted builds, verifies the committed full fingerprint,
and uses an ephemeral keyring. The entire artifact is assembled and consumer-tested
before atomic Pages deployment. Failed pre-deployment steps deploy nothing.

Previous published files are fetched over HTTPS, checked against the manifest,
and their package/database signatures verified before reuse. Only published
artifacts enter the website, never source checkouts or keyrings. Keep two newest
versions per package (or the configured count); exceeding the 1 GiB default budget
warns without removing current versions or blocking deployment. Disabled package
binaries remain indexed; purged package binaries are excluded from future artifacts.
Post-deployment verification failure attempts to deploy the verified predecessor
and still reports failure. Rollback depends on GitHub Pages availability; a first
deployment has no predecessor. CI rollback artifacts expire after 30 days.

## Key rotation (explicit manual operation)

1. Generate a new dedicated protected key outside the repository; confirm its
   full fingerprint and back up its private key and revocation certificate.
2. Announce the new fingerprint through the established independent channel.
   Publish the new public key alongside the old key for a documented transition.
3. Keep the old key available and trusted until consumers have imported,
   independently verified, and locally signed the new key.
4. In a reviewed PR update `repository.yaml`, the public-key file, and generated
   documentation. Coordinate protected-environment secrets with that merge.
5. Rebuild/re-sign the repository with the new key; reverify from a fresh Arch
   environment. Do not silently reuse artifacts signed only by the retired key.
6. Publish consumer migration instructions and an explicit retirement date.
   Existing version-1 restore verification rejects an old-key predecessor after
   rotation; stage a fully verified new-key artifact before resuming automation.


<!-- caur:archive-maintenance:start -->
## Template 2.9.0 native ARM64 support

This guidance supersedes older architecture statements elsewhere in this file.
Repository schema 3 enables `x86_64` plus `additional_architectures: [aarch64]`.
Packages build only for supported declared targets, using native Linux runners
and target-specific dependencies. `arch=any` builds once and is shared.
Existing x86_64 URLs remain unchanged; aarch64 consumers use the
`DATABASE-aarch64` pacman section with the same root HTTPS Server and required
signatures. Retention and missing-build detection distinguish architectures.
Every enabled native consumer check must pass before the atomic deployment.
ARM uses a pinned third-party Arch Linux ARM container, not an official Arch
Linux image. This supports compatible Linux user space, not macOS or board
kernels; recipe CPU flags must remain portable to intended devices.
Review the `arm64-builds-2.9.0` upgrade PR before merging. All workflows and setup
templates change; customized managed files require reconciliation or reviewed
force. An unsupported index architecture notice requires disclosed whole-index
replacement. Updating the CLI alone does not update stored repository automation
or publish ARM binaries.

## Template 2.1.0 maintenance requests

This guidance supersedes older local-only add/remove and migration instructions.
Start maintenance on a clean configured default branch. caur fetches and safely
fast-forwards it, then prepares confirmed changes in a separate worktree, commits
intended files, pushes without force and creates a PR. The primary checkout remains
on main; pending requests are not accepted state. Dirty/divergent work and
overlapping pending PRs are refused, never stashed or reset automatically.
Local operations use authenticated `gh`, not a downloaded Actions secret.

Interactive purge asks only Continue. Scripted purge still requires
`--purge --yes --confirm-purge NAME`. After merge and successful publication, purge
removes all live binaries/signatures, pacman entries and website listings.
Installed copies and old GitHub Actions artifacts are unchanged. Without purge,
updates/catalog visibility stop but live binaries remain indexed.

PR CI checks configuration, generated catalog and public-key consistency.
Add/update builds only affected packages; disable/purge uses selection tests with
no builds. Automation/build-workflow changes may affect every enabled package.
Production signing, deployment and consumer verification remain separate.
Review the PR and checks, then merge; no mandatory duplicate local build.

`request-ci-2.1.0` migrates known 2.0.0 automation and validation workflow baselines.
Known 1.0.0/1.1.0 paths include their archive/network migrations first.
Modified executable/workflow variants block migration. Failed request worktrees
are retained with recovery details; never reset unrelated work. A merged main
commit is accepted configuration, but a failed deployment leaves the live
repository behind it. `upgrade --pages-url HTTPS_URL` also creates a PR when the
template is already current; it does not change DNS or GitHub settings.

## Template 1.1.0 maintenance

This section supersedes older template-specific upgrade/archive instructions
elsewhere in this document. caur preserves all text outside these markers.
Documentation differences do not block upgrades. The executable automation
baseline, clean-working-tree and file-safety checks still apply.
Archive onboarding was introduced by `archive-assets-1.1.0`. Current upgrades
include subsequent network/CI migrations in the same isolated PR; review and
merge before archive onboarding.

## Template 2.0.0 build networking

This guidance supersedes older offline-packaging and upgrade instructions,
including text outside this managed section. Template 2.0.0 enables network
access by default during `prepare()`, `build()`, `check()` and `package()`.
Review recipes before building: scripts can contact external services and
addresses reachable from Docker's bridge, including local-network services.
Containers still receive no host home, Docker socket, signing or deployment secrets.

To restrict networking, change `schema_version` to `3` in the package's
`package.yaml` (keep all other metadata, including archive provenance), then add:

```yaml
build:
  network:
    prepare: true
    build: false
    package: false
```

Omitted stages default to `true`. `build.network: true` or `false` is shorthand
for all three stages. `check()` follows `build`. Boolean values must be unquoted;
unknown stages and invalid types are rejected. Schema 3 supports both checkout
and archive imports. Existing schema 1/2 entries need no edits unless configuring
networking, but their builds also default to enabled after upgrading. New
checkout and archive imports on template 2.0.0 use schema 3.

Setup, system dependency installation and declared source retrieval remain
network-enabled; metadata inspection and archive expansion remain offline.
Source verification callbacks follow the preparation policy during the clean
build. Top-level PKGBUILD code inherits the active policy when sourced.
Stages run in one makepkg invocation, preserving shell state and fakeroot.
Network transitions are controlled by caur, not by giving scripts Docker access.
These are stage policies, not a per-process security sandbox: background tasks
share the container's active network. Do not treat untrusted recipes as safe.
Build progress reports each policy. Offline failures suggest enabling the
affected stage only when downloads are intentional; caur never retries online.

`caur upgrade` includes migration `build-network-2.0.0` from supported,
fingerprinted 1.1.0 automation. From the supported 1.0.0 baseline it applies
`archive-assets-1.1.0` then `build-network-2.0.0`, followed by
`request-ci-2.1.0`, in one reviewed PR.
The confirmation and PR explicitly disclose the changed default.
Executable edits block migration; preserve and reconcile them first. Updating
the CLI alone does not update a managed repository's stored automation.

## Custom Pages domains

`github.pages_url` in `repository.yaml` may be a standard GitHub Pages URL or a
verified custom DNS hostname, with an optional path. It must use HTTPS and have
no trailing slash, credentials, port, query, fragment, encoded path or traversal.
For a 1.0.0 repository whose Pages site already uses a custom domain, include the
URL change in the same migration PR without first editing your working tree:

```sh
caur upgrade --pages-url https://www.merlos.org/caur-repo
```

The CLI verifies the proposed hostname/path against GitHub Pages `html_url`.
An informational HTTP URL returned by that API is compared by hostname/path;
configured endpoints and actual downloads must still use HTTPS. Mismatches
display both URLs and do not assume which configuration is wrong.
The URL override changes only the reviewed migration branch; it does not set
DNS, CNAME, HTTPS settings or GitHub secrets. Keep account-level inherited
domains intact; do not add a project CNAME merely to suppress a mismatch.

On an already-current template, URL changes need a reviewed configuration and
generated-documentation update. Existing consumers must update their pacman
`Server` entry. Keep signatures/fingerprint verification enabled. CI continues
using trusted configuration and signed HTTPS repository verification; custom
domains do not require broader update-PAT permissions.

## Import Arch release archives

Template 1.1.0 adds archive onboarding when the upstream checkout contains no
`PKGBUILD`. Explicit `--asset-pattern` or `--asset` opts into release archives
even if checkout definitions exist. Only stable GitHub Releases are considered.
caur tries package-specific conventions such as `NAME-*-arch.src.tar.gz`,
`NAME-*-arch-source.tar.gz`, `NAME-*-arch.tar.gz`, `NAME-*-arch-*.tar.gz`, and
`NAME-arch-*.tar.gz`, then the broader `*-arch*.tar.gz` fallback. All matches
are combined and deduplicated; priority orders inspection, not ambiguous selection.

```sh
caur package add merlos/agenthub
caur package add merlos/agenthub \
  --asset-pattern 'agenthub-*-arch.src.tar.gz' \
  --asset-pattern 'agenthub-*-arch-source.tar.gz' \
  --asset agenthub-0.2.0-1-arch.src.tar.gz \
  --pkgbuild agenthub/PKGBUILD
```

Repeated explicit patterns replace the defaults. Patterns are case-sensitive
basename globs supporting `*` and `?`, must contain `-arch` and end `.tar.gz`.
Quote them to avoid shell expansion. Sidecar checksums/signatures do not match.
The example selects an asset; it does not certify that Agenthub's upstream
recipe meets caur's architecture, sources, license-file or build requirements.

Archives are expanded only inside isolated containers. Every regular `PKGBUILD`
is discovered recursively: root, `src/`, named or arbitrary nested directories.
Sibling `.SRCINFO` is optional and is always regenerated in isolation. The
selected definition directory and supporting files are copied, not the whole
archive. Nested application-source archives are not expanded during discovery.
One supported definition is proposed; multiple require a terminal choice or
explicit `--asset NAME` / `--pkgbuild PATH`. `--yes` never chooses arbitrarily.

Archive imports use package schema 2 and record release tag, asset basename,
SHA256, concrete patterns, internal definition path, and tag commit SHA. Existing
checkout imports keep schema 1. Recorded archive values are onboarding provenance,
not current-release state. The managed recipe remains authoritative.
Updates require exactly one matching archive and the saved definition path.
Missing assets, ambiguity or layout changes fail for review. Updates do not
import new upstream recipes or guess changed source URLs.

Archive limits: 256 MiB download, 1 GiB expanded contents, 20,000 entries, depth
32, at most 16 matching assets and 64 inspected definitions. Traversal paths,
links, special files and duplicate normalized paths are rejected. GitHub asset
digests are checked when provided; a computed checksum is integrity provenance,
not independent upstream-signature authentication.
<!-- caur:archive-maintenance:end -->
