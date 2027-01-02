# Releasing Grace

Grace releases are built **locally** and published directly to [GitHub Releases](https://github.com/egoist/grace/releases) using the GitHub CLI (`gh`).

Because the self-hosted Grace compiler emits x86-64 and ARM64 machine code and writes ELF, Mach-O (including ad-hoc `LC_CODE_SIGNATURE`), and PE executables directly without an external C compiler or linker, a single local machine can build and package all release binaries and bootstrap seeds in one pass.

## Prerequisites

- Clean `master` checkout with up-to-date commits
- POSIX shell utilities: `tar`, `gzip`, `zip`, `sha256sum` (or `shasum`), `file`
- Authenticated GitHub CLI (`gh auth status`) with write access to `egoist/grace`

## Release Checklist

Set the target release version once:

```sh
VERSION="0.5.3"
TAG="v${VERSION}"
```

### 1. Bump Version & Sync Documentation

Update the version string across the repository:

- `package.grace` (`version: "<VERSION>"`)
- `compiler/embedded.grace` (`pub const GRACE_VERSION: str = "<VERSION>"`)
- `std/sse.grace` (`User-Agent: Grace/<VERSION>`)
- `site/components.grace` (footer string `Grace <VERSION>`)
- `GRACE.md` (status version annotations)
- `DESIGN.md` (status version annotations and release highlights under §6)

### 2. Build & Refresh Bootstrap Seeds

Build the updated compiler on the host, then cross-compile all 6 host bootstrap seeds and regenerate `bootstrap/SHA256SUMS`:

```sh
sh bootstrap/build.sh
./build/grace --version   # verify it prints the new version

for pair in \
  "linux-x64:x86_64-unknown-linux-gnu" \
  "linux-arm64:aarch64-unknown-linux-gnu" \
  "macos-x64:x86_64-apple-darwin" \
  "macos-arm64:aarch64-apple-darwin" \
  "windows-x64:x86_64-pc-windows-gnu" \
  "windows-arm64:aarch64-pc-windows-gnu"
do
  host="${pair%%:*}"
  triple="${pair#*:}"
  out="build/seed-${host}"
  case "$host" in windows-*) out="${out}.exe" ;; esac
  GRACE_NO_CACHE=1 ./build/grace build compiler/main.grace --release --target "$triple" -o "$out"
  gzip -9 -n -c "$out" > "bootstrap/grace_stage0.${host}.gz"
  rm -f "$out"
done

(cd bootstrap && sha256sum grace_stage0.*.gz | sort -k2 > SHA256SUMS)
```

### 3. Verify Locally

Run the full self-compilation fixed-point verification, website doc check, quality gate, and cross-target format check against the refreshed seeds:

```sh
sh bootstrap/build.sh --verify
./build/grace check site/app.grace
sh tools/ci_check.sh
sh tools/verify_cross.sh
```

Ensure every check passes with zero failures.

### 4. Commit, Tag, and Push

Commit the version bump, docs sync, and refreshed bootstrap seeds, create an annotated tag, and push both `master` and the tag:

```sh
git add -A
git commit -m "Release ${TAG}: <short summary>"
git tag -a "${TAG}" -m "Grace ${TAG}"
git push origin master "${TAG}"
```

### 5. Build Release Archives & Checksums

Cross-compile all 8 release targets from the verified `./build/grace` compiler, inspect each binary with `file`, package `.tar.gz` / `.zip` archives, and generate `SHA256SUMS.txt`:

```sh
REL_DIR="$PWD/build/release/${TAG}"
STAGE_DIR="${REL_DIR}/stage"
DIST_DIR="${REL_DIR}/dist"
rm -rf "${REL_DIR}"
mkdir -p "${STAGE_DIR}" "${DIST_DIR}"

for target in \
  x86_64-unknown-linux-gnu \
  x86_64-unknown-linux-musl \
  aarch64-unknown-linux-gnu \
  aarch64-unknown-linux-musl \
  x86_64-apple-darwin \
  aarch64-apple-darwin \
  x86_64-pc-windows-gnu \
  aarch64-pc-windows-gnu
do
  case "$target" in
    *-windows-*) bin_name="grace.exe" ;;
    *)           bin_name="grace" ;;
  esac

  target_stage="${STAGE_DIR}/${target}"
  mkdir -p "${target_stage}"
  GRACE_NO_CACHE=1 ./build/grace build compiler/main.grace --release --target "$target" -o "${target_stage}/${bin_name}"
  chmod +x "${target_stage}/${bin_name}"
  file "${target_stage}/${bin_name}"

  if [ "$bin_name" = "grace.exe" ]; then
    (cd "${target_stage}" && zip -q "${DIST_DIR}/grace-${TAG}-${target}.zip" "${bin_name}")
  else
    tar -czf "${DIST_DIR}/grace-${TAG}-${target}.tar.gz" -C "${target_stage}" "${bin_name}"
  fi
done

# Generate SHA256SUMS.txt, SPDX 2.3 SBOM, and PROVENANCE.json attestation.
# Signing is explicit: pass --sign-cmd and --require-signature (which also requires --verify-cmd).
# --sign-targets all signs SHA256SUMS.txt (SHA256SUMS.txt.sig) and every archive (signatures/*.sig).
# Template variables: {file} = target, {sig} = signature path, {digest} = SHA-256 of {file}.
# --verify-cmd performs an immediate cryptographic self-check of every signature produced.
python3 tools/release_attest.py generate --dist "${DIST_DIR}" --version "${TAG}" \
  --require-signature --sign-targets all \
  --sign-cmd "gpg --detach-sign --armor --batch --yes --local-user ${SIGNING_KEY_ID} --output {sig} {file}" \
  --verify-cmd "gpg --verify {sig} {file}"
cat "${DIST_DIR}/SHA256SUMS.txt"
EXPECTED="$(awk '{ print $2 }' "${DIST_DIR}/SHA256SUMS.txt" | paste -sd, -)"
python3 tools/release_attest.py verify --dist "${DIST_DIR}" --require-signature \
  --verify-cmd "gpg --verify {sig} {file}" --expected-artifacts "${EXPECTED}"
```

If platform code signing or notarization is enabled, it **must complete before this step** so that the attested digests cover the final signed artifacts (see below).

Verify the native host binary prints the expected version:

```sh
# Example on Linux x86-64:
"${STAGE_DIR}/x86_64-unknown-linux-gnu/grace" --version
```

### 6. Publish Directly to GitHub Releases

Upload all archives, attestation files and detached signatures directly to GitHub Releases (`gh` flattens asset paths, so `signatures/*.sig` become root assets):

```sh
gh release create "${TAG}" \
  "${DIST_DIR}"/*.tar.gz "${DIST_DIR}"/*.zip \
  "${DIST_DIR}"/SHA256SUMS.txt "${DIST_DIR}"/SHA256SUMS.txt.sig \
  "${DIST_DIR}"/sbom.spdx.json "${DIST_DIR}"/PROVENANCE.json \
  "${DIST_DIR}"/signatures/*.sig \
  --title "Grace ${TAG}" \
  --generate-notes
```

For pre-releases (tags containing `-`, e.g. `v0.6.0-rc.1`), pass `--prerelease`. To replace assets on an existing release, use:

```sh
gh release upload "${TAG}" \
  "${DIST_DIR}"/*.tar.gz "${DIST_DIR}"/*.zip \
  "${DIST_DIR}"/SHA256SUMS.txt "${DIST_DIR}"/SHA256SUMS.txt.sig \
  "${DIST_DIR}"/sbom.spdx.json "${DIST_DIR}"/PROVENANCE.json \
  "${DIST_DIR}"/signatures/*.sig --clobber
```

Verify the published release and assets:

```sh
gh release view "${TAG}"
```

If no signing key is configured, deliberately omit `--sign-cmd`, `--sign-targets all`, and `--require-signature`; `PROVENANCE.json` then records `"signature": null` and the release is explicitly unsigned. This is a deliberate decision, never a silent fallback: `--require-signature` fails closed when `--sign-cmd`, `--verify-cmd`, the signature file, or full signature coverage is missing, or when the signature is tampered/stale. Never claim a signature that was not produced. `SHA256SUMS.txt.sig` cryptographically covers `SHA256SUMS.txt` (all release archive digests); `PROVENANCE.json` and `sbom.spdx.json` are cross-checked for consistency against `SHA256SUMS.txt` and the signature record by `release_attest.py verify` (they are not separately signed). Consumers can verify any signed release with `python3 tools/release_attest.py verify --dist <dir> --require-signature --verify-cmd "gpg --verify {sig} {file}" --expected-artifacts "<comma-separated archive names>"` (after moving flattened per-archive `.sig` files other than `SHA256SUMS.txt.sig` back into `signatures/` when `--sign-targets all` was used; see below).

## Explicit Code Signing & Notarization (Opt-In)

Platform code signing and notarization are **not enabled by default**: they require maintainer-controlled keys/certificates and external services (Apple notary, RFC 3161 timestamp, Sigstore), which would add hidden cost and failure modes in violation of "Zero Silent Cost, Zero Silent Danger". Enable them only with an explicit release decision, and run them **before** `release_attest.py generate` so that final signed bytes are what `SHA256SUMS.txt` hashes. If any post-attestation step modifies an artifact, rebuild the archive and re-run `generate` + `verify`.

### Key custody and CI injection

- **Maintainer keys only:** GPG private key (`SIGNING_KEY_ID`), Apple Developer ID certificate + App Store Connect credentials, Windows Authenticode PFX/HSM, and Sigstore OIDC identity live only on maintainer machines or in protected CI secrets. Never commit keys, certificates, `.p12`/`.pfx`, or passphrases, and never embed passphrases in `--sign-cmd` templates (command lines can appear in process lists and CI logs).
- **CI secret injection:** configure secrets only on a protected tag-release workflow (e.g. `refs/tags/v*`) with required reviewers and an environment scoped to the release repo; never expose them to pull requests or forks. Typical secret names: `GPG_PRIVATE_KEY` + `GPG_PASSPHRASE`, `MACOS_CERT_P12` + `MACOS_CERT_PASSWORD` + `MACOS_NOTARY_KEY_ID` + `MACOS_NOTARY_ISSUER_ID` + `MACOS_NOTARY_PRIVATE_KEY`, `WINDOWS_PFX` + `WINDOWS_PFX_PASSWORD`. Import them into a temporary keychain / cert store / GPG agent at job start and remove them afterwards. **Do not add `|| true` or fall back to an unsigned build** when a secret is missing: the job must fail closed.
- **Attestation gate:** keep `--require-signature` plus `--verify-cmd` on `generate` and `verify`, and `--expected-artifacts` on `verify` for full artifact-set digest binding. `verify --require-signature` refuses to pass without `--verify-cmd`, and `generate --require-signature` refuses to pass without `--verify-cmd`, so a recorded-but-unverified signature is never reported as verified.

### macOS: `codesign` + `notarytool`

Requires a Developer ID Application certificate in the maintainer's Keychain (or imported from `MACOS_CERT_P12` on a macOS runner). Sign each macOS binary **before** packaging:

```sh
IDENTITY="Developer ID Application: <Name> (<TEAM_ID>)"
for target in x86_64-apple-darwin aarch64-apple-darwin; do
  bin="${STAGE_DIR}/${target}/grace"
  codesign --force --options runtime --timestamp --sign "$IDENTITY" "$bin"
  codesign --verify --strict --verbose=2 "$bin"
  spctl --assess --type execute --verbose=2 "$bin"
done
```

Notarization requires network access to Apple and App Store Connect credentials (`xcrun notarytool store-credentials`, or `--apple-id`/`--team-id`/`--app-password` from CI secrets). `notarytool` accepts `.zip`/`.dmg`/`.pkg`, **not** `.tar.gz`; use a temporary ZIP of the signed binary and require `status: Accepted`:

```sh
xcrun notarytool store-credentials "grace-notary" \
  --apple-id "$APPLE_ID" --team-id "$TEAM_ID" --password "$APP_SPECIFIC_PASSWORD"
TMP_ZIP="$(mktemp -d)/grace-notarize.zip"
(cd "${STAGE_DIR}/x86_64-apple-darwin" && ditto -c -k --keepParent grace "$TMP_ZIP")
xcrun notarytool submit "$TMP_ZIP" --keychain-profile "grace-notary" --wait
xcrun notarytool history --keychain-profile "grace-notary"
# On Invalid: xcrun notarytool log <submission-id> --keychain-profile "grace-notary"
# Repeat the submit for aarch64-apple-darwin; require status: Accepted for both.
```

Standalone CLI binaries cannot be stapled; Gatekeeper checks the online notarization ticket. Package the notarized binary into the final `.tar.gz` (or ship the notarized `.zip`) and only then run `release_attest.py generate`. Verification on a downloaded copy: `codesign --verify --strict --verbose=2 ./grace` and `spctl --assess --type execute --verbose=2 ./grace`.

### Windows: `signtool` (Authenticode)

Requires a code-signing certificate + private key in the Windows certificate store or HSM (import `WINDOWS_PFX` into a temporary store in CI). Sign both `grace.exe` binaries before zipping, with RFC 3161 timestamping:

```powershell
$StageDir = $env:STAGE_DIR
signtool sign /a /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "$StageDir\x86_64-pc-windows-gnu\grace.exe"
signtool verify /pa /v "$StageDir\x86_64-pc-windows-gnu\grace.exe"
Get-AuthenticodeSignature "$StageDir\x86_64-pc-windows-gnu\grace.exe" | Format-List Status,StatusMessage,SignerCertificate
```

Repeat for `aarch64-pc-windows-gnu`. `signtool` returns `0` on success, `1` on failure, and `2` on completion with warnings: treat `2` as a release failure unless a maintainer explicitly reviews the warning. Then zip and attest.

### Linux: GPG detached signature and optional Sigstore

Linux has no OS code-signing mandate. The maintainer's GPG key signs `SHA256SUMS.txt` through `release_attest.py generate` (see step 5); the public key should be published out-of-band (keyserver / project site) so consumers can verify it. Alternatively (or additionally), use Sigstore keyless signing from OIDC in a protected release workflow:

```sh
cosign sign-blob --yes --bundle "${DIST_DIR}/SHA256SUMS.txt.cosign.bundle" "${DIST_DIR}/SHA256SUMS.txt"
cosign verify-blob --bundle "${DIST_DIR}/SHA256SUMS.txt.cosign.bundle" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/egoist/grace/\.github/workflows/release\.yml@refs/tags/v[0-9].*$' \
  "${DIST_DIR}/SHA256SUMS.txt"
```

Pin the exact OIDC identity; never loosen identity matching to make verification pass. Do not confuse Sigstore verification of `SHA256SUMS.txt` with Apple/Windows platform code signing.

### Optional per-archive detached signatures (batch coverage)

To sign every release archive individually in addition to `SHA256SUMS.txt`, use `--sign-targets all` (requires `{sig}` in `--sign-cmd`; signatures go to `signatures/` so they cannot pollute the artifact set):

```sh
python3 tools/release_attest.py generate --dist "${DIST_DIR}" --version "${TAG}" \
  --require-signature --sign-targets all \
  --sign-cmd "gpg --detach-sign --armor --batch --yes --local-user ${SIGNING_KEY_ID} --output {sig} {file}" \
  --verify-cmd "gpg --verify {sig} {file}"
python3 tools/release_attest.py verify --dist "${DIST_DIR}" --require-signature \
  --verify-cmd "gpg --verify {sig} {file}"
# gh release create/upload flattens asset paths (no subdirectories); publish the .sig files explicitly:
gh release create "${TAG}" "${DIST_DIR}"/*.tar.gz "${DIST_DIR}"/*.zip \
  "${DIST_DIR}"/SHA256SUMS.txt "${DIST_DIR}"/SHA256SUMS.txt.sig \
  "${DIST_DIR}"/sbom.spdx.json "${DIST_DIR}"/PROVENANCE.json \
  "${DIST_DIR}"/signatures/*.sig \
  --title "Grace ${TAG}" --generate-notes
```

Because GitHub Releases serves all assets in a flat namespace, consumers downloading a `--sign-targets all` release must move the per-archive `.sig` files (every `.sig` except `SHA256SUMS.txt.sig`) back into `signatures/` before running `verify`:

```sh
mkdir -p "${DL_DIR}/signatures"
for s in "${DL_DIR}"/*.sig; do
  [ "$(basename "$s")" = "SHA256SUMS.txt.sig" ] && continue
  mv "$s" "${DL_DIR}/signatures/"
done
EXPECTED="$(awk '{ print $2 }' "${DL_DIR}/SHA256SUMS.txt" | paste -sd, -)"
python3 tools/release_attest.py verify --dist "${DL_DIR}" --require-signature \
  --verify-cmd "gpg --verify {sig} {file}" --expected-artifacts "${EXPECTED}"
```

`verify` then checks that every artifact in `SHA256SUMS.txt` plus `SHA256SUMS.txt` itself has a canonical signature (`SHA256SUMS.txt.sig` and `signatures/<archive>.sig`), that each signature's recorded digest and top-level `signed_file`/`signed_sha256` match the current files, that no stray `.sig` files exist in the root or under `signatures/`, and that `--verify-cmd` succeeds for every target — rejecting missing, aliased, downgraded, tampered, stale, or partial-coverage signatures.

## Release Asset Naming

| Target | Archive | Binary Inside |
| --- | --- | --- |
| Linux x86-64 (glibc) | `grace-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | `grace` |
| Linux x86-64 (musl) | `grace-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz` | `grace` |
| Linux ARM64 (glibc) | `grace-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz` | `grace` |
| Linux ARM64 (musl) | `grace-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz` | `grace` |
| macOS x86-64 | `grace-vX.Y.Z-x86_64-apple-darwin.tar.gz` | `grace` |
| macOS ARM64 | `grace-vX.Y.Z-aarch64-apple-darwin.tar.gz` | `grace` |
| Windows x86-64 | `grace-vX.Y.Z-x86_64-pc-windows-gnu.zip` | `grace.exe` |
| Windows ARM64 | `grace-vX.Y.Z-aarch64-pc-windows-gnu.zip` | `grace.exe` |
| Checksums | `SHA256SUMS.txt` | SHA-256 digests for all 8 archives |
| SBOM | `sbom.spdx.json` | SPDX 2.3 JSON bill of materials |
| Provenance | `PROVENANCE.json` | Git commit, SBOM/checksum digests, signature record and reproducible build method |
| Detached signature | `SHA256SUMS.txt.sig` | Explicit detached signature over `SHA256SUMS.txt` (produced when `--sign-cmd` is configured; required by `--require-signature`) |
| Per-archive signatures | `signatures/<archive>.sig` | Detached signatures over all 8 archives when `--sign-targets all` is used (flattened to root on GitHub Releases) |
