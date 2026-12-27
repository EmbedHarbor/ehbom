# Check a CycloneDX SBOM from Syft or Trivy

Use either generator to inventory one synthetic Python dependency. Then check the file locally with ehbom. This exercise reads a manifest without installing the package or querying a vulnerability database.

Tested on macOS arm64 with [Syft v1.58.0](https://github.com/anchore/syft/releases/tag/v1.58.0), [Trivy v0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) and [ehbom v0.1.1](https://github.com/EmbedHarbor/ehbom/releases/tag/v0.1.1). Install ehbom and your chosen generator on your PATH. Run the setup and your chosen generator in the same terminal, starting in a disposable working directory outside your project. Stop if a command fails.

## Make a one-line input

```sh
work=$(mktemp -d ./ehbom-example.XXXXXXXX) || exit 1
cd -P "$work" || exit 1
mkdir source
printf '%s\n' 'training-codec==2.4.1' > source/requirements.txt
```

The package name and version are invented for this exercise. Use a new directory and enter its physical path with `cd -P` to keep symlink aliases out of the scan. Keep the generated SBOMs outside `source/` so each generator sees exactly the same input.

## Generate and check

### Syft

[Directory scans](https://oss.anchore.com/docs/guides/sbom/catalogers/) include declared dependencies. Disable the [update check](https://oss.anchore.com/docs/reference/syft/configuration/) and choose [CycloneDX JSON](https://oss.anchore.com/docs/guides/sbom/formats/).

```sh
SYFT_CHECK_FOR_APP_UPDATE=false syft scan dir:source --override-default-catalogers python-package-cataloger \
  --source-name example-gateway --source-version 1.0.0 \
  -o cyclonedx-json=syft.cdx.json
ehbom inspect syft.cdx.json
ehbom validate syft.cdx.json --json
```

Syft may report that it also selected the file catalogers. In this example, the manifest itself appears alongside the Python package.

### Trivy

The [filesystem flags](https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_filesystem/) below disable telemetry, update checks and dependency lookups for this example. Use [CycloneDX inventory output](https://trivy.dev/docs/latest/supply-chain/sbom/) without enabling vulnerability scanning.

```sh
trivy fs --format cyclonedx --output trivy.cdx.json \
  --offline-scan --disable-telemetry --skip-version-check \
  --skip-db-update --skip-java-db-update --skip-check-update source
ehbom inspect trivy.cdx.json
ehbom validate trivy.cdx.json --json
```

## Read the results

Both outputs identified `training-codec@2.4.1` and used CycloneDX 1.7 JSON. The dependency summaries differed even though the input was identical.

| Generator | Dependencies in `ehbom inspect` | Default Format | With `--profile all` |
| --- | --- | --- | --- |
| Syft v1.58.0 | Not declared | ALLOW (0) | BLOCK (1) |
| Trivy v0.77.0 | 2 declared links | ALLOW (0) | BLOCK (1) |

These results describe this fixture and these versions. A missing declaration leaves the dependency list unknown. Two links describe what the generator recorded. Neither result proves complete dependency coverage.

To reproduce the last column, append `--profile all` to the corresponding `ehbom validate` command. Expect exit code 1 here. The additional checks examine evidence beyond the format, including author information.

`inspect` gives you the overview. Its completed gate is `NOT_APPLICABLE`. Use the exit code from `validate` in automation. If the generator fails, stop before validation to avoid checking a stale file.

A Format pass alone cannot tell you which packages shipped. The [requirements file](https://trivy.dev/docs/latest/guide/coverage/language/python/) lists only one direct dependency and tells us nothing about its transitive dependencies. For a release, check the installed inventory and collect build evidence. Review [the scope of each profile](scope.md) before enforcing additional checks.

## Use the generated file in GitHub Actions

After checkout and a successful generation step, keep the SBOM in the workspace root and pass its relative path to the [ehbom action](https://github.com/EmbedHarbor/ehbom-action). For Trivy, change the path to `trivy.cdx.json`.

```yaml
- name: Check the generated SBOM
  uses: EmbedHarbor/ehbom-action@7fb59ba29ba6e897615f1da7be39ea8674196313
  with:
    sbom: syft.cdx.json
    profile: format
```

The explicit profile matches the CLI default. The action downloads a pinned CLI archive, then validates on the runner. Keep generated files private. They can contain package names and local paths.

For the next step, [run a two-release check](../examples/firmware/) or [review the sample report](https://embedharbor.com/examples/firmware-sbom-diff/?utm_source=github&utm_medium=referral&utm_campaign=ehbom&utm_content=generator_guide).
