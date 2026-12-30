# Both SBOMs passed. Where did the bootloader go?

Harbor Gateway HG-100 firmware 1.4.2 lists a vendor bootloader. The next release lists a new library. The number of top-level components stays at 14. Would you sign off on the new inventory?

[See the full comparison](https://embedharbor.com/examples/firmware-sbom-diff/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=firmware_report) · [Get ehbom](https://github.com/EmbedHarbor/ehbom#install)

## Check the two files locally

Use [ehbom v0.1.1](https://github.com/EmbedHarbor/ehbom/releases/tag/v0.1.1) and jq from this directory. Both files are synthetic CycloneDX 1.5 examples from [EmbedHarbor](https://embedharbor.com/examples/). No account or upload is required for this exercise.

```sh
ehbom validate 1.4.2.cdx.json
ehbom validate 1.4.3.cdx.json
```

Each command returns `ALLOW` and exits with code 0 for the default Format profile. These checks examine one file at a time. Adding `--profile all` produces `BLOCK` for both files in v0.1.1. Those additional checks also examine each file independently.

### Why does `ehbom inspect` count 16 components?

In each file, jq counts 14 entries in the top-level `components` array. The CLI overview also counts the product in `metadata.component` and `openssl-libcrypto` nested under `openssl`. The last command prints those two names.

```sh
for file in 1.4.2.cdx.json 1.4.3.cdx.json; do
  printf '%s\n' "$file"
  jq '.components | length' "$file"
  ehbom inspect "$file"
  jq -r '.metadata.component.name,
    (.components[] | select(.name == "openssl") | .components[].name)' "$file"
done
```

Matching counts alone cannot tell you which components changed.

## Check what the supplier declared

Use jq to spot changes in these two small lists. Each top-level name is unique in these fixtures.

```sh
jq -s '
  (.[0].components | map(.name)) as $old |
  (.[1].components | map(.name)) as $new |
  {missing: ($old - $new), added: ($new - $old)}
' 1.4.2.cdx.json 1.4.3.cdx.json
```

| Change in the 1.4.3 SBOM | What to check |
| --- | --- |
| `vendor-bootloader` is missing | Ask for the image manifest and the supplier’s SBOM generation settings. Did the build change, or did the scan cover different files? |
| `libmodbus` appears | Confirm which build change introduced it. |

A missing declaration alone cannot establish what shipped. This name check also misses version changes and nested components. For example, libcurl moved from 8.4.0 to 8.5.0. Open [SBOM Diff](https://embedharbor.com/tools/sbom-diff/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=firmware_diff) and choose **Load the example pair**, then **Compare locally**, to review the changes in your browser.

### Example supplier question

> Could you help us understand why the HG-100 firmware 1.4.3 SBOM no longer lists `vendor-bootloader`, which was declared in 1.4.2? Could you share the relevant image manifests or build records for both releases so we can compare what was included, and describe any changes in SBOM scan scope so we can check whether a component may still be present but not declared?

If the change cannot yet be verified, record the missing declaration, the evidence requested and the unresolved review status; do not record the component as removed.

## Repeat the check on a pull request

The [example workflow](../../.github/workflows/firmware-example.yml) runs on demand or when a pull request touches the example. It uses [ehbom SBOM Validator](https://github.com/marketplace/actions/ehbom-sbom-validator) to check the format of both files, then uses jq to check which names changed.

Why does the job pass when both inventories show `BLOCK`? The last two validation steps use `profile: all` and `fail-on-block: 'false'`. The job checks that both steps report `gate=BLOCK` and `exit-code=1` in their outputs. Those are the expected results for these fixtures. To enforce the gate in your own workflow, omit `fail-on-block` or set it to `'true'`.

## Keep the release record

When a supplier sends a corrected SBOM, which revision did the last release capture? See [how EmbedHarbor tracks SBOM revisions by product version](https://embedharbor.com/solutions/sbom-lifecycle-management/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=firmware_teams).
