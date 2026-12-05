# Releasing

Carrack has one version: `[workspace.package] version` in `Cargo.toml`, which every crate inherits, repeated in
`dashboard/package.json` and the Helm chart's `version` and `appVersion` (`deploy/helm/carrack/Chart.yaml`). The
release workflow refuses to run when they disagree or when the tag is not `v<version>`.

## Cutting a release

```sh
# 1. Bump the version in Cargo.toml, dashboard/package.json, and Chart.yaml (version and appVersion).
cargo update --workspace                     # refresh Cargo.lock's own versions
# 2. Regenerate the changelog with the new version's section.
git cliff --tag v0.2.0 -o CHANGELOG.md
git commit -am "chore(release): v0.2.0"      # skipped by the changelog
# 3. Tag and push; the tag starts the release.
git tag -s v0.2.0 -m v0.2.0
git push origin main v0.2.0
```

`CHANGELOG.md` comes from [git-cliff](https://git-cliff.org) and `cliff.toml`: commits are grouped by their
Conventional Commits type (`feat`, `fix`, `perf`, `refactor`, `docs`, `build`/`ci`, `test`, `chore`/`style`), and a
squash-merged pull request's `(#12)` becomes a link. Commit messages are the source, so fix a bad entry in history,
not in the file. A version with a hyphen (`v0.2.0-rc.1`) publishes a prerelease.

## What the workflow does

[`.github/workflows/release.yml`](../.github/workflows/release.yml) runs on a `v*` tag:

| Job | Output |
| --- | --- |
| `prepare` | Checks the versions, writes the release notes (`git cliff --latest`) |
| `images` | `ghcr.io/willothy/{carrack,carrack-cloud,carrack-dashboard}` for linux/amd64 and linux/arm64, tagged `<version>`, `<major>.<minor>`, `<major>` (from 1.0), `latest` (not for prereleases), and `sha-<commit>`; BuildKit SBOM and provenance attestations; a cosign keyless signature and a GitHub build provenance attestation on each digest. The `carrack` job also exports the glibc binaries |
| `musl` | Static `x86_64` and `aarch64` musl binaries |
| `macos` | `aarch64-apple-darwin` binaries |
| `chart` | Lints and renders the chart for every metadata backend, then pushes it to `oci://ghcr.io/willothy/charts/carrack`, signs it with cosign (keyless), and attests its build provenance |
| `release` | `SHA256SUMS` over the archives, signed with cosign (`SHA256SUMS.sigstore.json`); an SPDX SBOM of the source (the Rust workspace and the dashboard); build provenance and an SBOM attestation for every archive; the GitHub release with the notes and every file |

Release archives are one per binary and target: `carrack-<version>-<target>.tar.gz` and
`carrack-cloud-<version>-<target>.tar.gz`, for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, and `aarch64-apple-darwin`. The glibc builds need glibc
2.36 or newer (Debian 12, Ubuntu 24.04, RHEL 10, or later); the musl builds are static and run on any Linux.

### How it builds

The root `Dockerfile` builds Rust on the build machine's own platform and cross-compiles for each target platform
with Debian's cross toolchains, so a multi-platform build never runs a compiler under emulation; only the final
`COPY` into each platform's distroless image is per platform. [cargo-chef](https://github.com/LukeMathWalker/cargo-chef)
cooks dependencies into their own layer, which the workflow caches in the GitHub Actions cache, so a release that
changes only Carrack's crates rebuilds only those. The `binaries` and `binaries-musl` targets export the same
builds as files; musl links with Zig (`cargo zigbuild`). The dashboard's image builds its JavaScript once and copies
it onto each platform's distroless Node.

```sh
docker buildx build --platform linux/amd64,linux/arm64 -t carrack .                              # the server
docker buildx build --platform linux/amd64,linux/arm64 --target carrack-cloud -t carrack-cloud .   # the cloud
docker buildx build --platform linux/amd64,linux/arm64 -t carrack-dashboard dashboard
docker buildx build --platform linux/amd64,linux/arm64 --target binaries --output dist .         # glibc binaries
docker buildx build --target binaries-musl --output dist .                                       # static binaries
```

(Multi-platform builds need a builder that supports them, such as `docker buildx create --use`, or Docker's
containerd image store.)

### Dry runs

Nothing is published unless the workflow runs for a `v*` tag push (or is dispatched on a tag with `dry_run`
unchecked). Every other run builds everything and publishes nothing:

- Pull requests that touch the Dockerfiles, the chart, `cliff.toml`, `rust-toolchain.toml`, or the workflow run it.
- **Actions → Release → Run workflow** on any branch, with `dry_run` (the default); or
  `gh workflow run release.yml --ref <branch>`.

A dry run keeps the would-be release (archives, checksums, SBOM, notes) as the `release-dry-run` artifact.
[act](https://github.com/nektos/act) runs the Linux jobs locally, from a plain clone (not a `git worktree`):
`act workflow_dispatch -W .github/workflows/release.yml -j images --matrix image:carrack`.

### What covers what

| Artifact | Signature | Provenance | SBOM |
| --- | --- | --- | --- |
| Images (`carrack`, `carrack-cloud`, `carrack-dashboard`) | cosign, keyless | BuildKit SLSA provenance (`mode=max`) and a GitHub attestation | BuildKit SBOM attestation per platform; the Rust binaries carry their dependency tree (cargo-auditable), so the SBOM and image scanners list the crates |
| Binary archives | cosign over `SHA256SUMS` | GitHub attestation per archive | The release's SPDX file, attested to each archive; the glibc binaries are built by cargo-auditable too |
| Helm chart (`oci://ghcr.io/willothy/charts/carrack`) | cosign, keyless | GitHub attestation | None (templates only) |

Builds are not yet bit-for-bit reproducible (archive and image timestamps, cargo's embedded paths); see gap G10 in
[security.md](security.md#known-gaps). Base images are pinned by digest and the Rust toolchain by
`rust-toolchain.toml`, so a rebuild of a tag uses the same inputs.

## Verifying a release

Every signature is keyless: its certificate names this repository's release workflow at the tag, issued to GitHub
Actions' OIDC identity. Pin both, or a signature from any other workflow would pass.

```sh
# Images: the signature and the GitHub attestation both name this repository's release workflow.
cosign verify ghcr.io/willothy/carrack:0.1.0 \
  --certificate-identity-regexp '^https://github.com/willothy/carrack/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/willothy/carrack:0.1.0 --repo willothy/carrack
docker buildx imagetools inspect ghcr.io/willothy/carrack:0.1.0 --format '{{ json .SBOM }}'

# Binaries: check the checksums file's signature, then the archives against it.
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/willothy/carrack/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify carrack-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo willothy/carrack
gh attestation verify carrack-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo willothy/carrack \
  --predicate-type https://spdx.dev/Document/v2.3                                  # the SBOM attestation

# The Helm chart.
cosign verify ghcr.io/willothy/charts/carrack:0.1.0 \
  --certificate-identity-regexp '^https://github.com/willothy/carrack/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/willothy/charts/carrack:0.1.0 --repo willothy/carrack

# The crates inside a binary, for an advisory check of exactly what shipped.
cargo audit bin carrack
```

`gh attestation verify --format json` prints the provenance itself (the workflow run, commit, and inputs), and
`--signer-workflow willothy/carrack/.github/workflows/release.yml` narrows it to the release workflow.
