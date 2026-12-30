# From BLOCK to ALLOW and back

Run from a fresh clone after [building the CLI](../README.md#try-it-in-a-minute). All answers on this page are synthetic. They describe one invented application that directly uses `sample@1.0.0`.

To preview just the author change before trying the interactive repair, [read the author facts](author-facts.md).

```sh
./ehbom inspect testdata/author.json
./ehbom validate testdata/author.json --profile all
./ehbom fix testdata/author.json --interactive
```

The validation intentionally exits 1. In the interactive menu, choose `1,3-8,10,13`. Numbers depend on the document and build. Match the labels before entering the answers.

| Prompt | Answer for this example |
| --- | --- |
| SBOM author | `HP` |
| Tool version | `2.4.0` |
| Creation time | `2026-01-01T00:00:00Z` |
| Lifecycle phase | `build` |
| Component manufacturer | `Sample Labs` |
| Component declared license | `MIT` |
| SBOM creator contact | `sbom@example.invalid` |
| Component manufacturer contact | `component@example.invalid` |
| Product type | `application` |
| Product name | `demo-app` |
| Product version | `1.0.0` |
| New product reference | `app` |
| Product PURL | `pkg:generic/demo-app@1.0.0` |
| Product manufacturer | `Sample Labs` |
| Manufacturer contact | `product@example.invalid` |
| Producer's declared license | `MIT` |
| Concluded distribution license | `MIT` |
| Direct dependency references | `sample` |
| Overall dependency coverage | `complete` |
| Confirm the direct list | `y` |

The new subject links `app` to `sample`. The two license roles are independent. Overall coverage and confirmation of the direct list are separate questions. Only enter `[]` when you know the product has no direct dependencies. Leave an answer blank to cancel the batch.

Review the additions to `metadata.component`, `dependencies` and `compositions`, the changes to the original component and the increment from revision 1 to 2. Answer `y` to apply once. Check the saved paths before continuing.

```sh
./ehbom validate author.fixed.json --profile all --details independent.json
./ehbom history
```

You should see ALLOW. CRA passes all five checks. CISA still has nine unassessed items. BSI still has ten unassessed items and three warnings. Adding `--strict` will block this unsigned example.

Set the shell variable `bundle` to the exact path printed beside Bundle. Use a new directory for each run or choose unused report names.

```sh
read -r bundle
./ehbom reassess testdata/author.json --bundle "$bundle" --details rechecked.json
./ehbom compare "$bundle/after.json" independent.json
./ehbom compare "$bundle/after.json" rechecked.json
./ehbom undo --last
cmp testdata/author.json "$bundle/../restored/working.json"
./ehbom validate "$bundle/../restored/working.json" --profile all
```

Both comparisons should return MATCH. The byte comparison should exit 0. The last command returns BLOCK and exits 1, just like the first check.

## Review a plan in automation

This second example uses a separate file missing a component name. It runs the format checks only.

```sh
work=$(mktemp -d)
./ehbom plan testdata/bom.json --facts testdata/facts.json --out "$work/plan.json"
./ehbom preview "$work/plan.json"
```

Review the source, facts, expected old values, intended edits and output digest. After review, run the next block and enter the approved `approvalSha256` when prompted. Never let untrusted input approve its own plan.

```sh
read -r approval
./ehbom apply testdata/bom.json --facts testdata/facts.json \
  --plan "$work/plan.json" --accept-plan "$approval" --out-dir "$work/result"
./ehbom reassess testdata/bom.json --bundle "$work/result"
./ehbom validate "$work/result/revised.json" --lock "$work/result/after.lock.json" --details "$work/check.json"
./ehbom compare "$work/result/after.json" "$work/check.json"
./ehbom report "$work/check.json" --out "$work/report.html"
./ehbom undo testdata/bom.json --bundle "$work/result" --out-dir "$work/restored"
cmp testdata/bom.json "$work/restored/working.json"
```

The original is preserved. Low-level `apply` bundles stay separate from interactive history. See the [repair facts reference](../internal/repair/README.md) for method-specific inputs.

## Validate an SPDX 2.3 file

A source checkout includes both synthetic SPDX 2.3 files. If you extracted a v0.1.1 archive, save [spdx-valid.json](https://raw.githubusercontent.com/EmbedHarbor/ehbom/v0.1.1/testdata/spdx-valid.json) and [spdx-invalid.json](https://raw.githubusercontent.com/EmbedHarbor/ehbom/v0.1.1/testdata/spdx-invalid.json) in its `testdata/` directory first. Run these shell commands from the directory containing `./ehbom` and `testdata/`. For [Homebrew and PowerShell examples](../README.md#spdx-support), see the README.

```sh
./ehbom inspect testdata/spdx-valid.json
```

The overview shows `SPDX 2.3 JSON`, the author `Synthetic Lab` and one package, `training-codec@2.4.1`. For this file, `inspect` reports `FORMAT VALID` and exits with code `0`. The gate reads `NOT_APPLICABLE` because `inspect` reports findings without making a pass or fail decision. Use `validate` to get a decision.

Compare the valid fixture against one missing a required field:

```sh
./ehbom validate testdata/spdx-valid.json
echo "exit: $?"
./ehbom validate testdata/spdx-invalid.json
echo "exit: $?"
```

- `testdata/spdx-valid.json` returns `ALLOW` (`FORMAT VALID`) with exit code `0`.
- `testdata/spdx-invalid.json` returns `BLOCK` (`FORMAT INVALID`) with exit code `1` because `/creationInfo/created` (line 7, column 19) is missing (`Required property "created" was not found.`).

For SPDX 2.3 JSON, the default Format profile checks JSON syntax, validates the file against the bundled schema and checks selected model rules, such as whether element identifiers are unique. It leaves the contents of external documents unchecked. Add `--profile all` to include the CISA, BSI and CRA checks.

### Resolve a local license reference

A package can name a license that is not on the SPDX License List. Try setting the
first package's concluded license to a local identifier without defining it.
These examples require `jq`; they send a modified copy to the CLI on standard
input and leave the fixture unchanged.

```sh
jq '.packages[0].licenseConcluded = "LicenseRef-Lab"' testdata/spdx-valid.json |
  ./ehbom validate -
echo "exit: $?"
```

The Format profile reports `BLOCK` with `Missing SPDX license reference.` and
exits 1. The identifier is well formed, but nothing in the document defines it.

```sh
jq '.packages[0].licenseConcluded = "LicenseRef-Lab"
    | .hasExtractedLicensingInfos += [{
        "licenseId": "LicenseRef-Lab",
        "extractedText": "Invented license text for this lab fixture only."
      }]' testdata/spdx-valid.json |
  ./ehbom validate -
echo "exit: $?"
```

This time the Format profile reports `ALLOW` and exits 0. In a real release,
follow the package's local identifier to the matching `licenseId` in the
document's `hasExtractedLicensingInfos` and read its `extractedText`. Check
that text against the license shipped with the component; a passing format
check does not establish which rights the release grants.

## Compare package versions in SPDX 3.0.1

Use `jq` to find the `software_Package` in each file's `@graph`. Both describe
`demo`. Only the first declares `software_packageVersion` (`1.0`).

```sh
jq -r '."@graph"[] | select(.type == "software_Package") |
  [input_filename, .name, (.software_packageVersion // "missing")] | @tsv' \
  testdata/spdx3.json testdata/spdx3-missing.json
```

Compare the default Format check with the full assessment from the repository root.

```sh
for file in testdata/spdx3.json testdata/spdx3-missing.json; do
  ./ehbom validate "$file"
  echo "$file (Format) exit $?"
  ./ehbom validate "$file" --profile all
  echo "$file (all) exit $?"
done
```

Both files pass Format (`ALLOW`, exit 0). Both block with `--profile all`
(`BLOCK`, exit 1) because they share other findings, including CISA 2.3
`Component identifiers`. Compare the CISA sections to see the difference.
Only `spdx3-missing.json` reports `FAILED  2.2  Component version` at
`/@graph/3`. BSI also flags `/@graph/3/software_packageVersion` in that file.

## Troubleshooting

If the format check passes but the full assessment blocks delivery, compare the profiles you selected. A document can be well formed and still lack the product identity or dependency evidence a profile requires. See [common SBOM validation errors](https://embedharbor.com/guides/common-sbom-validation-errors/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=walkthrough_errors) for examples.
