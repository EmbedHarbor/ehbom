# Check an SPDX SBOM exported from GitHub

Which package triggered `Missing SPDX license reference`? Here is how to find it locally with [ehbom v0.1.1](https://github.com/EmbedHarbor/ehbom/releases/tag/v0.1.1) and jq.

## Start with a GitHub export

In a repository you can read, open **Insights → Dependency graph → Dependencies → Export SBOM**. See [GitHub's export guide](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/exporting-a-software-bill-of-materials-for-your-repository) for the browser and API options.

In an empty working directory, save a copy of the SPDX 2.3 JSON document as `repo.spdx.json`. Check that `spdxVersion` is a top-level field. With ehbom on your PATH, run both commands locally.

```sh
ehbom inspect repo.spdx.json
ehbom validate repo.spdx.json --profile format
```

On 2026-12-29 at 02:31 UTC, we exported the dependency graph of [this public repository](https://github.com/EmbedHarbor/ehbom) using GitHub's asynchronous API. The overview counted 22 components. The Format check returned `BLOCK` (exit 1) and reported a missing SPDX license reference. A fresh export may give a different result as the graph changes.

## Reproduce the finding offline

If you don't have a file with this finding, use the [synthetic SPDX fixture](../testdata/spdx-valid.json). From the root of a local ehbom checkout, run the following commands. The first check should return `ALLOW` (exit 0). The second should return `BLOCK` (exit 1) because the new expression references an undefined identifier.

```sh
ehbom validate testdata/spdx-valid.json --profile format
sample=$(mktemp -d "${TMPDIR:-/tmp}/ehbom-license.XXXXXXXX")
jq '.packages[0].licenseConcluded = "MIT AND LicenseRef-Training"' \
  testdata/spdx-valid.json > "$sample/repo.spdx.json"
cd "$sample"
ehbom validate repo.spdx.json --profile format
```

## Find the package

Run this command in the directory containing the file you want to examine. It checks local identifiers in package `licenseConcluded` expressions against the document's extracted license entries. It skips external document references.

```sh
jq -r '
  [.hasExtractedLicensingInfos[]?.licenseId] as $known
  | .packages[]?
  | .name as $package
  | (.licenseConcluded // "")
  | scan("(?:DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+")
  | select(startswith("LicenseRef-"))
  | . as $ref
  | select(($known | index($ref)) == null)
  | [$package, $ref] | @tsv
' repo.spdx.json
```

The synthetic example prints `training-codec` and `LicenseRef-Training`. Our GitHub snapshot produced one row.

```text
golang.org/x/sys    LicenseRef-scancode-google-patent-license-golang
```

The package declared `BSD-3-Clause AND LicenseRef-scancode-google-patent-license-golang`. The document had no matching entry in `hasExtractedLicensingInfos`. An empty result only means this narrow check found no missing local reference in the fields it examined.

## Review the next revision

Ask the producer where the identifier came from and request a regenerated SBOM with the matching extracted license information. Keep both revisions and repeat the check. Deleting a term to make the file pass would change the declaration. This finding alone cannot establish the package's licensing status or what shipped.

For a different release review, [compare two synthetic firmware inventories in EmbedHarbor](https://embedharbor.com/examples/firmware-sbom-diff/?utm_source=github&utm_medium=referral&utm_campaign=release_review&utm_content=github_export_guide) without an account or upload, or [run the exercise offline](../examples/firmware). Keep private SBOMs and build records out of public discussions.
