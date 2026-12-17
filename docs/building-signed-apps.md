# Building signed apps with a pack

An organization can build its own Vigie apps, signed with its own certificates
and with a pack of its own inside (its questionnaires, mappings, locales and
theme: data only), by calling the apps workflow of this repository from a
workflow of its own repository. It needs no fork: the workflow builds the
Vigie code of the commit it is called at, never the calling repository's code.

The result is the same as a release of this repository: `Vigie-windows.zip`
and `Vigie-macos.zip`, each with its SBOM (`Vigie-<system>.cdx.json`), and,
when the run is a release, the build provenance and the SBOM attestation of
each zip and a Sigstore signature of each zip and SBOM, attached to a GitHub
Release of the calling repository.

## What it does

- Checks out `Bouliw/vigie` at `core-ref`, or at the commit of the workflow
  file the caller names in `uses:` when `core-ref` is empty.
- Downloads the pack artifact, if any, and builds both apps with it: the spec
  loads it with Vigie itself, every check of `vigie pack check` included, then
  copies into the app, as `vigie_pack/`, the files Vigie read doing so and no
  other. Each one must be data: a regular file reached through no symbolic link
  or junction, of a type Vigie reads or hands out (JSON, CSV, text, Markdown,
  Excel, Word, PowerPoint, PDF, PNG, SVG, JPEG), not a program, at most 64 MB
  in all. The smoke test checks the app carries
  those files and no other, and nothing of the pack is signed: a program
  there would come out signed with the organization's certificate.
- macOS: signs every binary of the app and the app itself with the Developer
  ID identity, with the hardened runtime, a secure timestamp and
  `packaging/entitlements.plist` (no exception to the hardened runtime), checks
  each Mach-O file, runs the app, notarizes it with `notarytool`, staples the
  ticket and checks it with `spctl`. Without a certificate, the app is signed
  ad hoc.
- Windows: signs `Vigie.exe` and the libraries of the app that nobody signed
  (the extension modules built from wheels; Python's and Microsoft's libraries
  keep their publisher's signature), with an RFC 3161 timestamp, and checks
  each one with `signtool verify /pa`. Without a certificate, the app is not
  signed.
- Writes and checks the SBOM of each app. For a release, a job of its own,
  which runs no build code and is the only one that can mint an OIDC token,
  attests the build provenance and the SBOM of each zip and signs each zip
  and SBOM with Sigstore, then the release job publishes them together. Both
  jobs download the apps by the IDs of the build jobs' uploads, not by their
  names, and check each zip and SBOM against the SHA-256 its build job
  computed before attesting or publishing anything: an artifact of the same
  name that another job of the run uploads over them is neither attested nor
  released. The release job checks the attestations and signatures against
  the SHA-256 of the provenance job the same way.

## Reviewed code only

Called from another repository, the workflow signs what it builds with that
repository's certificates, and neither the CI of this repository nor its
release gate runs. So it builds only code that this repository has reviewed:
right after the checkout, before anything of it runs, each build job fetches
`main` and the tags of `Bouliw/vigie` and stops unless

- the commit it checked out is on `main` (`git merge-base --is-ancestor HEAD
  origin/main`) or carries a version tag (`v1.2.3`), and
- the commit of the workflow file itself, the one your `uses:` names, passes
  the same test.

`core-ref` may name such a commit, a version tag or `main`, never a pull
request's ref (`refs/pull/N/head` or `refs/pull/N/merge`, refused by the first
job, before anything is checked out). A commit that only another branch holds,
a pull request's head, or a commit of a fork, which GitHub serves under this
repository's name when asked for it by its SHA, stops the run. Runs of this
repository itself (a version tag, or a run by hand to try the signing steps on
a branch) skip the check: they sign with no certificate of yours, and a
release of this repository waits for CI and the release gate.

The check runs in the workflow file your `uses:` pins, so it holds only if
that file is this repository's: check the SHA you pin before you pin it, for
example with `git merge-base --is-ancestor <sha> origin/main` in a clone of
`Bouliw/vigie`, or take the SHA of a release tag.

## Example caller workflow

Pin the workflow to a full commit SHA of this repository, one that `main`
holds or a release tag names (see above), and keep `core-ref` empty, so that
the workflow and the code it builds are the same commit.

```yaml
name: Signed apps

on:
  push:
    tags: ["v*"]  # a tag of this repository names the release
  workflow_dispatch:

permissions:
  contents: read

jobs:
  pack:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      # The pack directory holds vigie-pack.json at its root.
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9  # v7.0.2
        with:
          name: vigie-pack
          path: pack/
          if-no-files-found: error

  apps:
    needs: pack
    permissions:
      contents: write      # the release, in this repository
      attestations: write  # build provenance and SBOM attestations
      id-token: write      # Sigstore signatures of those attestations and of the files
    uses: Bouliw/vigie/.github/workflows/apps.yml@<full commit SHA>  # vX.Y.Z
    with:
      pack-artifact: vigie-pack
      release: ${{ github.ref_type == 'tag' }}
      environment: signing  # holds the secrets below, with required reviewers
    secrets:
      MACOS_CERTIFICATE_P12: ${{ secrets.MACOS_CERTIFICATE_P12 }}
      MACOS_CERTIFICATE_PASSWORD: ${{ secrets.MACOS_CERTIFICATE_PASSWORD }}
      MACOS_SIGNING_IDENTITY: ${{ secrets.MACOS_SIGNING_IDENTITY }}
      APPLE_API_KEY_P8: ${{ secrets.APPLE_API_KEY_P8 }}
      APPLE_API_KEY_ID: ${{ secrets.APPLE_API_KEY_ID }}
      APPLE_API_ISSUER_ID: ${{ secrets.APPLE_API_ISSUER_ID }}
      # Either a PFX...
      WINDOWS_CERTIFICATE_PFX: ${{ secrets.WINDOWS_CERTIFICATE_PFX }}
      WINDOWS_CERTIFICATE_PASSWORD: ${{ secrets.WINDOWS_CERTIFICATE_PASSWORD }}
      # ...or Artifact Signing (formerly Trusted Signing), not both.
      # AZURE_TENANT_ID: ${{ secrets.AZURE_TENANT_ID }}
      # AZURE_CLIENT_ID: ${{ secrets.AZURE_CLIENT_ID }}
      # AZURE_CLIENT_SECRET: ${{ secrets.AZURE_CLIENT_SECRET }}
      # AZURE_TRUSTED_SIGNING_ENDPOINT: ${{ secrets.AZURE_TRUSTED_SIGNING_ENDPOINT }}
      # AZURE_TRUSTED_SIGNING_ACCOUNT: ${{ secrets.AZURE_TRUSTED_SIGNING_ACCOUNT }}
      # AZURE_TRUSTED_SIGNING_PROFILE: ${{ secrets.AZURE_TRUSTED_SIGNING_PROFILE }}
```

Name each secret rather than passing `secrets: inherit`, so that the workflow
gets only the ones it uses. A job that calls a workflow cannot give it more
permissions than it has: without `release`, `contents: read` is enough.

## Inputs

| Input | Default | Use |
|---|---|---|
| `core-ref` | the commit in `uses:` | The commit, tag or branch of `Bouliw/vigie` to build: a commit that `main` holds, a version tag, or `main` (see "Reviewed code only"). |
| `pack-artifact` | none | Name of an artifact of the same run holding the pack (or the folder that holds it). |
| `release` | `false` | Publish a release of the calling repository, named after the tag that started the run. |
| `test-signing` | `false` | Sign with throwaway certificates made in the run (see below). |
| `windows-timestamp-url` | `http://timestamp.digicert.com` | RFC 3161 server of the PFX signatures; use your certificate authority's. |
| `environment` | none | A deployment environment of the calling repository for the two jobs that sign (see below). |

The workflow has no outputs: the apps are the artifacts `Vigie-windows` and
`Vigie-macos` of the run (zip, SBOM and, for a release, the attestation
bundles), and the release when `release` is true. Call it once per run: the
artifact names would collide.

## Secrets

All are optional; leave a group out to build without it.

Keep them in a deployment environment rather than in the repository. A
repository secret reaches any workflow that someone with write access pushes on
a branch; an environment's secrets reach only the jobs that name it, after its
protection rules: required reviewers, and the tags allowed to deploy (`v*`).
Create the environment (Settings, Environments), put the secrets there, and
pass its name as `environment`: the two jobs that sign then run in it, wait
for its reviewers, and read its secrets in place of the ones in `secrets:`
(which can stay, empty). A job that calls a reusable workflow cannot name an
environment itself, so this input is the only way to give the signing jobs
one.

### macOS: Developer ID and notarization

| Secret | What it is |
|---|---|
| `MACOS_CERTIFICATE_P12` | The **Developer ID Application** certificate and its private key, exported from Keychain Access as a .p12, in base64 (`base64 -i cert.p12`). It needs a paid Apple Developer Program membership; the Account Holder creates it in Certificates, Identifiers & Profiles. Not "Apple Development" nor "Developer ID Installer". |
| `MACOS_CERTIFICATE_PASSWORD` | The password of the .p12. |
| `MACOS_SIGNING_IDENTITY` | Optional: `Developer ID Application: Name (TEAMID)`. Empty: the only identity of the .p12. |
| `APPLE_API_KEY_P8` | An **App Store Connect API key** (Users and Access, Integrations, Team Keys, with the Developer role), the downloaded `AuthKey_<ID>.p8` in base64. Notarization uses it. |
| `APPLE_API_KEY_ID` | The key ID of that key. |
| `APPLE_API_ISSUER_ID` | The issuer ID shown above the list of keys. |

Without the API key, the app is signed but not notarized, and macOS blocks it
once downloaded: the run warns about it.

### Windows: a code signing certificate, or Artifact Signing

| Secret | What it is |
|---|---|
| `WINDOWS_CERTIFICATE_PFX` | A code signing certificate and its private key as a .pfx, in base64 (`[Convert]::ToBase64String([IO.File]::ReadAllBytes('cert.pfx'))`). |
| `WINDOWS_CERTIFICATE_PASSWORD` | The password of the .pfx. |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | An Entra ID app registration with the "Artifact Signing Certificate Profile Signer" role on the certificate profile. |
| `AZURE_TRUSTED_SIGNING_ENDPOINT` | The endpoint of the signing account's region, such as `https://weu.codesigning.azure.net/`. |
| `AZURE_TRUSTED_SIGNING_ACCOUNT`, `AZURE_TRUSTED_SIGNING_PROFILE` | The signing account and its certificate profile. |

Since June 2023, the private key of a publicly trusted code signing certificate
must stay in hardware (a token or a cloud HSM), so a certificate authority no
longer delivers one as a .pfx file. A .pfx fits a certificate from the
organization's own certificate authority, trusted on its own computers (by
group policy, for example), or an older certificate. For a publicly trusted
signature, use Artifact Signing (Azure), which keeps the key in its HSM and
signs through the
[official action](https://github.com/Azure/artifact-signing-action).

## Trying the signing steps first

Run the workflow with `test-signing` (an input of the call, and of a manual run
of this repository's workflow: `gh workflow run apps.yml --ref <branch> -f
test-signing=true -f test-pack=true`). It makes a self-signed certificate on
each runner and runs the real signing and checking commands with it:

- macOS: a self-signed identity in a temporary keychain; the build signs every
  binary with the hardened runtime and a timestamp, each Mach-O file is
  checked, and the app runs its smoke test. A self-signed identity has no
  Team ID, so its test entitlements also turn off library validation, which a
  Developer ID does not need; notarization is skipped (Apple notarizes only
  Developer ID signatures).
- Windows: `New-SelfSignedCertificate`, exported to a .pfx and imported like a
  real one, trusted on that runner only, then `signtool sign` with a timestamp
  and `signtool verify /pa` on every signed file.

The signing key is deleted as soon as the signatures are checked, before the
app runs and anything else is installed or run: on Windows the certificate and
its private key leave the store, on macOS the keychain is deleted
(notarization uses the API key, which exists only during that step). The last
step of each job deletes them again, whatever happened.

## Checking the result

In the run:

- the notice "macOS signing" says `developer-id, notarized: true`, and
  "Windows signing" `pfx` or `azure`;
- "Vigie.app binaries" counts the Mach-O files signed by the Developer ID,
  "Notarization" says `accepted, ticket stapled, source=Notarized Developer ID`;
- "Vigie.exe signature" names the certificate and the timestamp authority;
- "Pack" says `vigie_pack/` holds the files of the pack;
- the SBOM notices list the components, the pack among them.

On a downloaded release:

```bash
# macOS
codesign --verify --deep --strict --verbose=2 Vigie.app
spctl --assess --type execute -vv Vigie.app   # accepted, source=Notarized Developer ID
xcrun stapler validate Vigie.app

# Windows (PowerShell, from the Windows SDK)
signtool verify /pa /v Vigie\Vigie.exe
Get-AuthenticodeSignature Vigie\Vigie.exe | Format-List Status, SignerCertificate, TimeStamperCertificate

# Provenance and SBOM: built in your repository, by this workflow
gh attestation verify Vigie-macos.zip --repo <org>/<repo> \
  --signer-workflow Bouliw/vigie/.github/workflows/apps.yml
gh attestation verify Vigie-macos.zip --repo <org>/<repo> \
  --signer-workflow Bouliw/vigie/.github/workflows/apps.yml \
  --predicate-type https://cyclonedx.org/bom

# Sigstore signature of a zip or an SBOM, signed in your repository's run
cosign verify-blob Vigie-macos.cdx.json --bundle Vigie-macos.cdx.json.sigstore.json \
  --certificate-identity https://github.com/Bouliw/vigie/.github/workflows/apps.yml@<commit-sha> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository <org>/<repo>
```

The attestations and signatures are made by this repository's workflow
running in the calling repository: the identity names `Bouliw/vigie`'s
workflow at the commit your `uses:` pins (write it in place of `<commit-sha>`),
the repository is yours. The
signing job checks each signature with these same options before anything
is published.
