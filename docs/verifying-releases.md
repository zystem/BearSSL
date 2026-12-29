# Verifying a release

*Kind: how-to.* **Run once, on 2026-11-20, by the maintainer's assistant on one Linux machine, on release `v0.6.1-tls13.0` (cosign 3.0.2): `sha256sum -c` passed; `cosign verify-blob` passed for the archive, the SBOM (20 packages) and the VEX document; `gh attestation verify` of the archive returned exit code 0; the file list of the archive equals `git archive` of the tag. Not run: the check by anyone else, and a check on another machine. The VEX document has a signature but no attestation.**

Every release (a tag `v*`) is built by [`.github/workflows/release.yml`](../.github/workflows/release.yml) on a GitHub-hosted runner, never by hand. The files, the SBOM, the VEX document and their signatures are produced in that one run. Verify before you use: a release that fails any of these checks must not be used; report it as in [SECURITY.md](../SECURITY.md).

The assets of release `vX.Y.Z` (https://github.com/zystem/BearSSL/releases): `bearssl-tls13-X.Y.Z.tar.gz` (the source tree at the tag, made by `git archive`), `bearssl-tls13-X.Y.Z.tar.gz.sha256`, `bearssl-tls13.spdx.json` (the software bill of materials, SPDX), `bearssl-tls13-X.Y.Z.openvex.json` (from the release after `v0.7.0`; before: `bearssl-tls13.openvex.json`; the VEX document, [security-policies.md](security-policies.md)), and a `.sigstore.json` bundle for each of the four files. There are no compiled assets: the library is built from source ([building.md](building.md)).

## Integrity (the content is what was built)

```bash
sha256sum -c bearssl-tls13-X.Y.Z.tar.gz.sha256
```

## Authenticity and identity (who built it: this repository's release workflow)

The signature is keyless (sigstore): the certificate names the workflow that signed, and a public log records it. The expected identity is the release workflow of `zystem/BearSSL` on a tag `v*`; the expected issuer is GitHub Actions.

```bash
cosign verify-blob \
  --bundle bearssl-tls13-X.Y.Z.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/zystem/BearSSL/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  bearssl-tls13-X.Y.Z.tar.gz
```

The same for the SBOM and the VEX document with their own bundles. The archive also has a build provenance attestation:

```bash
gh attestation verify bearssl-tls13-X.Y.Z.tar.gz -R zystem/BearSSL
```

If the identity is anything but the release workflow of this repository on a `v*` tag, the file was not made by this project.

## Releases made by the shared workflow (after 2026-12-22)

From the first release made after the move to `release-program.yml` of [zystem/ci](https://github.com/zystem/ci) (first run on a real tag: `v0.7.0`, 2026-12-28), the assets are: `bearssl-tls13-X.Y.Z.tar.gz`, `bearssl-tls13-X.Y.Z.openvex.json` (`bearssl-tls13.openvex.json` in `v0.7.0` and before), an SPDX SBOM `BearSSL-vX.Y.Z.spdx.json`, an attestation bundle `<file>.intoto.jsonl` for the archive and the VEX document, one sums file and its signature (`SHA256SUMS-vX.Y.Z` and `SHA256SUMS-vX.Y.Z.sigstore.json` after `v0.7.0`; `SHA256SUMS` and `SHA256SUMS.sigstore.json` in `v0.7.0`). The signer is the shared workflow, not this repository's `release.yml`:

```bash
gh attestation verify bearssl-tls13-X.Y.Z.tar.gz --repo zystem/BearSSL \
  --signer-workflow zystem/ci/.github/workflows/release-program.yml
cosign verify-blob --bundle SHA256SUMS-vX.Y.Z.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/zystem/ci/\.github/workflows/release-program\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository zystem/BearSSL SHA256SUMS-vX.Y.Z
sha256sum -c SHA256SUMS-vX.Y.Z
```

SLSA Build level 2 (the files are built by this repository's own job). The commands above are the ones of the zystem/ci README. Run on 2026-12-28 on `v0.7.0` (tag on `073c7fb`; the release workflow run 52346145738 passed, including its step "Verify every file"), with the files downloaded with `gh release download` on the maintainer's machine (cosign 3.0.2): `gh attestation verify` with `--signer-workflow zystem/ci/.github/workflows/release-program.yml` returned exit code 0 for the archive and for the VEX document; `cosign verify-blob` of `SHA256SUMS` printed `Verified OK`; the three SHA-256 of `SHA256SUMS` were recomputed in Python and match (archive `ea2dd72d21dc2459cac4b5403c9f0a94a4a2185557e565c35207dd63748e9af6`); the 613 files of the archive have the same names and bytes as `git archive` of the tag; the SBOM is SPDX 2.3 with 21 packages; `git tag -v` printed a good signature of the key below. The VEX document is the one of the repository (no statements). **Not run:** the SPDX validator on this SBOM (`test/spdx_check.py`), `gh attestation verify` of the SBOM attestation, the check by anyone else and on another machine. The releases before it keep the checks of the sections above.

## The tag

The first release, `v0.6.1-tls13.0`, has an annotated tag that is **not signed**. From `v0.6.1-tls13.1` on the tag `vX.Y.Z` (before `v0.7.0`: `vX.Y.Z-tls13.N`) is an annotated tag signed with an SSH key by the maintainer who made the release ([releasing.md](releasing.md)); a maintainer adds their public key here when they first make a release. The key of `zystem` is:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHPp5WWSw0xFjlzPEtln90NY8dc7MUvkun/14yTINPM/
```

(fingerprint `SHA256:lW4afK66UsIcTD4xXiwz2vutEsLvEYqYk+pTx+MuPHo`; it is also on https://github.com/zystem.keys). To check a signed tag:

```bash
git -c gpg.ssh.allowedSignersFile=docs/allowed_signers tag -v vX.Y.Z
```

The file [`allowed_signers`](allowed_signers) holds the key above and the key of the second maintainer, Juliesergienko (fingerprint `SHA256:CJ6sDaGpNVxXxgfEprcfe2dzmDGtEaJmmhc2vsnVSgU`, its principal is `*`), so that a release can be made when the owner cannot. **Not run:** no tag has been signed with her key yet and `git tag -v` was not run with it; check her first tag before relying on it. Run on 2026-12-28 with the file: `git tag -v v0.7.0` printed a good signature of the owner's key.

That prints `Good "git" signature for 10708003+zystem@users.noreply.github.com with ED25519 key SHA256:lW4a...`. Signing and checking were run on a throw-away tag on 2026-11-20 and on the tag `v0.6.1-tls13.1` on 2026-11-22 (good signature both times); `v0.6.1-tls13.0` is the only release tag that is not signed. The signatures of the release files do not depend on the tag. The source in the archive is the tree at the tag: compare it with `git archive vX.Y.Z-tls13.N` of a clone.

Run on 2026-11-22 on the release `v0.6.1-tls13.1` (cosign 3.0.2, `gh attestation verify`, the machine of the maintainer): the release workflow passed on the first run; `sha256sum -c` passed; `cosign verify-blob` passed for the archive, the SBOM (20 packages) and the VEX document; `gh attestation verify` of the archive returned exit code 0; the list of files of the archive equals `git archive` of the tag; `git tag -v` of the tag printed a good signature of the key above. Not run: the check by anyone else, and a check on another machine.

Run on 2026-12-10 on the releases `v0.6.1-tls13.2` (tag on `0283760`), `v0.6.1-tls13.3` (`4233d0d`) and `v0.6.1-tls13.4` (`0348a9e`), with the files downloaded with `gh release download` (cosign 3.0.2, `gh attestation verify`, the machine of the maintainer; the identity checked was the release workflow on the exact tag of each release). For each of the three: `sha256sum -c` passed (the hash was computed in Python); `cosign verify-blob` passed for the archive, the SBOM and the VEX document; `gh attestation verify` of the archive returned exit code 0; the files of the archive have the same names and the same bytes as `git archive` of the tag; `git tag -v` printed a good signature of the key above. The SBOMs hold 20 (`tls13.2`), 22 (`tls13.3`, with mlkem-native) and 23 (`tls13.4`) packages. The release workflow of `tls13.2` passed on its second run: the first had no macOS runner. Not run: the check by anyone else, and a check on another machine.

SBOM check, run on 2026-12-10: the SBOMs of `v0.6.1-tls13.2`, `.3` and `.4` pass the SPDX project's validator (`pyspdxtools` 0.8.5, SPDX 2.3, made by syft 1.57.2); see `test/spdx_check.py`, which also shows that the validator refuses two altered documents. The validator is not run by the release workflow. Not run: the SBOM check by anyone else.
