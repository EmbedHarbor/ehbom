# ehbom

[![CLI tests](https://github.com/EmbedHarbor/ehbom/actions/workflows/ci.yml/badge.svg)](https://github.com/EmbedHarbor/ehbom/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[Walkthrough](docs/walkthrough.md) · [Contribute](CONTRIBUTING.md) · [Discuss](https://github.com/EmbedHarbor/ehbom/discussions)

**Inspect and repair a software bill of materials offline.** ehbom is a Go CLI for CycloneDX JSON and SPDX JSON / JSON-LD. It shows which declarations are missing, asks for facts you can verify and previews the proposed changes. Each approved batch produces one revision with a receipt. Reassess it under the original settings or undo the batch to recover the original bytes.

No account or network connection is required at runtime.

**Would you approve the next firmware release?** Both sample SBOMs pass format checks and list the same number of top-level components. Only the older one lists the bootloader. [See the comparison in EmbedHarbor](https://embedharbor.com/examples/firmware-sbom-diff/?utm_source=github&utm_medium=referral&utm_campaign=release_review&utm_content=cli) without signing up or uploading a file, or [try it offline](examples/firmware).

[Join the five-team release review pilot](https://github.com/EmbedHarbor/ehbom/discussions/17) using the public samples. Please keep private SBOMs and build records out of the discussion.

**[Play the 45-second demo with sound](https://cdn.jsdelivr.net/gh/EmbedHarbor/ehbom@main/docs/media/ehbom-demo-45s.mp4)** · [Follow the steps in text](docs/walkthrough.md)

The preview below is silent. Select it to watch the full demo with English narration and on-screen captions.

[![Play the narrated demo of nine repairs, one approval and an undo](docs/media/ehbom-demo-preview.gif)](https://cdn.jsdelivr.net/gh/EmbedHarbor/ehbom@main/docs/media/ehbom-demo-45s.mp4)

The demo condenses a real run on the synthetic `testdata/author.json` sample. It shows nine repairs, one approval and a byte-for-byte check after undo.

[Download the MP4](https://raw.githubusercontent.com/EmbedHarbor/ehbom/main/docs/media/ehbom-demo-45s.mp4) · English subtitles in [WebVTT](https://raw.githubusercontent.com/EmbedHarbor/ehbom/main/docs/media/ehbom-demo-45s.en.vtt) or [SRT](https://raw.githubusercontent.com/EmbedHarbor/ehbom/main/docs/media/ehbom-demo-45s.en.srt)

Prefer to try a sample first? [Open the hosted validator](https://embedharbor.com/tools/sbom-validator-and-repair/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=readme_sample) and select **Try a sample SBOM**. The service processes uploaded files on its servers. For private SBOMs, run ehbom offline.

## Install

**Homebrew on macOS and Linux** (Apple Silicon, Arm64 or x86-64)

```sh
brew install embedharbor/tap/ehbom
ehbom version
brew test embedharbor/tap/ehbom
```

The test runs a complete repair and undo with the bundled synthetic SBOM. Find it at `$(brew --prefix ehbom)/share/ehbom/testdata/author.json`.

**Windows** (x64 or Arm64)

From [Releases](https://github.com/EmbedHarbor/ehbom/releases), download the ZIP ending in `-windows-amd64.zip` for x64 or `-windows-arm64.zip` for Arm64. [Verify the download](docs/releasing.md), extract it and open PowerShell in the extracted `ehbom` directory.

```powershell
.\ehbom.exe version
.\ehbom.exe inspect .\testdata\author.json
.\ehbom.exe fix .\testdata\author.json --interactive
```

Use a local drive with Windows access controls and an existing `%APPDATA%` directory for repair history. Choose ordinary directories without junctions or symlinks. The optional automated demo uses PowerShell 7 and runs with `./conformance/allow.ps1`.

**Direct downloads** for macOS and Linux are available as tarballs. Each stable release includes [Sigstore signatures and verification steps](docs/releasing.md). Apple notarization and Windows Authenticode are unavailable. Your OS may display a trust prompt.

## Try it in a minute

Run the commands below in the extracted archive, or build from source with Go 1.27.4 or later. The first build may download the pinned Go modules.

```sh
git clone https://github.com/EmbedHarbor/ehbom.git
cd ehbom
CGO_ENABLED=0 go build -trimpath -o ehbom ./cmd/ehbom

./ehbom inspect testdata/author.json
./ehbom validate testdata/author.json --profile all
```

The sample deliberately returns `BLOCK` and exit code 1. It contains a library named `sample`. The file does not tell you which product uses that library.

```sh
./ehbom fix testdata/author.json --interactive
```

Choose one repair or enter a list such as `1,3-8,10,13`. Follow the [example answers](docs/walkthrough.md) to declare a synthetic application and its dependency. Check the whole preview before approving. For a real document, leave a required answer blank to cancel if the facts are unknown.

```sh
./ehbom validate author.fixed.json --profile all
./ehbom history
./ehbom undo --last
```

If the output already exists, use the path printed next to `Saved`. Undo creates a separate restored file. Keep the original and revision until you finish verification.

For an automated demo that uses a temporary directory, run `sh conformance/allow.sh ./ehbom`. It checks the exact sample digest before approving any change.

```text
original     BLOCK     CRA-003 and CRA-005 need review
revision     ALLOW     both checks pass
restored     BLOCK     byte-for-byte match with the original
```

## SPDX support

ehbom is [listed in the SPDX Tool Directory](https://spdx.dev/use/spdx-tools/?application=ehbom).

EmbedHarbor supports [SPDX](https://spdx.dev/) as an open standard for exchanging software bills of materials. ehbom reads SPDX 2.3 JSON and SPDX 3.0.1 JSON-LD. Available repairs depend on the document and the evidence you provide.

**Try two synthetic SPDX 2.3 files.** A source checkout already includes both in `testdata/`. For v0.1.1, download [spdx-valid.json](https://raw.githubusercontent.com/EmbedHarbor/ehbom/v0.1.1/testdata/spdx-valid.json) and [spdx-invalid.json](https://raw.githubusercontent.com/EmbedHarbor/ehbom/v0.1.1/testdata/spdx-invalid.json). Keep the exact filenames, including the `.json` extension. Once saved, the checks run offline.

**Homebrew or another CLI on your PATH** — Save the downloads together in a working directory. Open a terminal there.

```sh
ehbom validate spdx-valid.json
ehbom validate spdx-invalid.json
```

**Extracted archive or source build** — For a v0.1.1 ZIP or tarball, put the downloads in the extracted `ehbom/testdata/` directory. Run from the directory containing the executable and `testdata/`.

```sh
./ehbom validate testdata/spdx-valid.json
./ehbom validate testdata/spdx-invalid.json
```

In Windows PowerShell, use these commands instead.

```powershell
.\ehbom.exe validate .\testdata\spdx-valid.json
.\ehbom.exe validate .\testdata\spdx-invalid.json
```

The first file returns `ALLOW` (exit 0). The second omits the creation timestamp at `/creationInfo/created` and returns `BLOCK` (exit 1). If you see `FILE_IO` (exit 2), check the filename and directory. [Explore the results](docs/walkthrough.md#validate-an-spdx-23-file).

## What gets checked?

| Scope | What it examines |
| --- | --- |
| Format | CycloneDX 1.4 through 1.7 JSON, SPDX 2.3 JSON and SPDX 3.0.1 JSON-LD |
| CISA | Minimum elements, declarations and file evidence, with an optional strict signature requirement |
| BSI | TR-03183-2 v2.1.0 format eligibility and content checks |
| CRA | File readiness, product identification, component identification and direct dependency evidence |

`validate` checks format by default. Use `--profile all` for all profiles. Interactive `fix` defaults to all profiles. Check `./ehbom capabilities --json` for the exact formats, repair methods and limits in your build.

**Read the remaining warnings and unassessed items even after ALLOW.** This decision applies to the selected checks. The CLI cannot establish the truth of supplied facts, signature trust, completeness of external evidence or legal compliance. See [scope and limitations](docs/scope.md).

## Use it in a build

[Check an SPDX SBOM exported from GitHub](docs/github-export.md). Find the package behind a missing license reference, or reproduce the finding with a synthetic file.

[Generate a CycloneDX SBOM with Syft or Trivy](https://github.com/EmbedHarbor/ehbom/blob/main/docs/syft-trivy.md) and check it with ehbom. The guide uses one synthetic dependency to show why the two generators can report different dependency links.

```sh
./ehbom validate bom.json --profile all --json
```

Treat a nonzero exit as a reason to stop and inspect the result. Use [plan, preview and explicit approval](docs/walkthrough.md#review-a-plan-in-automation) when a change requires review. Keep full reports, receipts and local history private.

| Task | Commands |
| --- | --- |
| Examine | `inspect`, `validate`, `capabilities` |
| Make a reviewed change | `fix`, `plan`, `preview`, `apply` |
| Check the result | `reassess`, `compare`, `report` |
| Recover | `history`, `undo` |

Every command has its own help, for example `./ehbom fix --help`.

### GitHub Actions

Find [ehbom SBOM Validator on GitHub Marketplace](https://github.com/marketplace/actions/ehbom-sbom-validator) or [review the action source](https://github.com/EmbedHarbor/ehbom-action). Add this step after checkout in a read-only job and replace the sample path with your SBOM.

```yaml
- uses: EmbedHarbor/ehbom-action@7fb59ba29ba6e897615f1da7be39ea8674196313
  with:
    sbom: testdata/author.json
    profile: format
```

This example passes the Format checks. Set `profile: all` to see why the incomplete sample returns BLOCK. Add `fail-on-block: 'false'` to review the findings without failing the step on BLOCK. The [working example](.github/workflows/action-example.yml) demonstrates both outcomes, advisory mode and local JSON and SARIF reports. The action downloads a pinned CLI archive and validates the file on the runner. It does not upload the SBOM or the reports.

## Review a supplier delivery (source build)

Run the standalone quality checks on CycloneDX 1.4–1.7 JSON or SPDX 2.3 JSON. SPDX 3.0.1 JSON-LD has partial coverage. Format, CISA, BSI and CRA outcomes remain independent.

```sh
ehbom validate bom.json --profile quality --inventory-scope delivery --json
ehbom review bom.json --policy supplier --output review.json
ehbom revalidate revised.json --baseline review.json --original bom.json --output verification.json
ehbom diff bom.json next-release.json --quality --output changes.json
```

The default scope is `full`. Delivery scope folds documented exclusions, asks for evidence on unknown components and keeps broken references visible. The default `supplier` policy blocks corrections and evidence requests. The `strict` policy also blocks recommendations.

Pass `--scope-evidence scope.json` to apply the web tool’s exported decisions or supply a file like this one. Replace the placeholder with the source SHA-256. Give each component path at most one decision, either `included` or `excluded`. The primary product always stays in scope.

```json
{
  "source": "<64 lowercase hex digits from the review's source field>",
  "decisions": [
    {"path": "/components/0", "scope": "excluded", "evidence": "Image manifest, build 42"}
  ]
}
```

A blocked review still writes the requested report. Keep the original file and the private review together. Revalidation reruns the original check and verifies the saved baseline. Supply fresh scope evidence for a revised input. For a different release use `diff --quality`, which leaves earlier requests open for review.

Use `--json` for a redacted CI summary. Explicit report files contain component identities and evidence. Exit codes are 0 for pass or suggestions only, 1 for blocked, 2 for usage or file errors, 3 for unsupported or incomparable inputs, and 4 for incomplete coverage.

## Compare two firmware inventories

**Both SBOMs passed Format. Where did the bootloader go?** Follow the [HG-100 lab](https://github.com/EmbedHarbor/ehbom/tree/main/examples/firmware) to validate two synthetic inventories, then check the changed declarations with jq. Each file lists 14 top-level components. Only the first includes `vendor-bootloader`. [Open the comparison report](https://embedharbor.com/examples/firmware-sbom-diff/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=readme_firmware) to see the version changes too.

## For teams

A supplier sent a corrected SBOM. Which revision did your last product release capture? [See how EmbedHarbor tracks SBOM revisions by product version](https://embedharbor.com/solutions/sbom-lifecycle-management/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=readme_teams). The CLI and GitHub Action work independently and never send files to this service.

### When the same repair comes back

Keep the original file and compare your local repair before using it in a release. Three examples show what an EmbedHarbor workspace can add after that check.

- [Save a correction as its own revision](https://embedharbor.com/resources/use-cases/repair-an-sbom-without-losing-the-original/?utm_source=github&utm_medium=referral&utm_campaign=release_review&utm_content=cli_repair) so a reviewer can compare it with the original.
- [Reuse a verified rule on future uploads](https://embedharbor.com/resources/use-cases/reuse-sbom-repair-rules/?utm_source=github&utm_medium=referral&utm_campaign=release_review&utm_content=cli_rules) and test how it treats an existing value.
- [Reconstruct the evidence available at shipment](https://embedharbor.com/resources/use-cases/reconstruct-release-evidence/?utm_source=github&utm_medium=referral&utm_campaign=release_review&utm_content=cli_evidence) without counting a later assessment.

[Run the rule example offline](https://github.com/EmbedHarbor/.github/tree/main/examples/sbom-rules/) with Python. It uses synthetic files and runs separately from the CLI.

## Join the project

[Pick a good first issue](https://github.com/EmbedHarbor/ehbom/labels/good%20first%20issue). A useful first contribution is a small synthetic example that exposes an ambiguous diagnostic. Include the command you ran, the actual result and the relevant specification section. [Ask a question](https://github.com/EmbedHarbor/ehbom/discussions), [report a bug](https://github.com/EmbedHarbor/ehbom/issues/new/choose) or read the [roadmap](docs/roadmap.md).

- [Changelog](CHANGELOG.md) · [Contributing and tests](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Governance](GOVERNANCE.md)
- [Report a vulnerability privately](SECURITY.md) · [Build release archives](docs/releasing.md)

## License

The project's own code is licensed under [Apache-2.0](LICENSE). The embedded specifications and third-party software retain their own terms. See [NOTICE](NOTICE), [resource provenance](internal/format/NOTICE.md) and [third-party licenses](licenses/).
