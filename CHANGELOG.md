# Changelog

## Unreleased

- Include both [SPDX 2.3 examples](README.md#spdx-support) in release archives and check their expected results in the packaged CLI tests. The README links to both files for v0.1.1 users.
- Find [ehbom SBOM Validator on GitHub Marketplace](https://github.com/marketplace/actions/ehbom-sbom-validator) and [see how to interpret advisory results](examples/firmware/#repeat-the-check-on-a-pull-request).
- Thanks to [@namanraii](https://github.com/namanraii) for [testing advisory mode on both firmware releases](https://github.com/EmbedHarbor/ehbom/pull/19) and [@THEclaudi1](https://github.com/THEclaudi1) for [a supplier follow-up that keeps the missing declaration open for review](https://github.com/EmbedHarbor/ehbom/pull/20).
- Thanks to [@GodBoii](https://github.com/GodBoii) for [showing how to resolve a local SPDX license reference](https://github.com/EmbedHarbor/ehbom/pull/21), [@pr8hvi](https://github.com/pr8hvi) for [testing the product prompt's display limit](https://github.com/EmbedHarbor/ehbom/pull/22) and [@Pybsama](https://github.com/Pybsama) for [tracing the author facts to a repair preview](https://github.com/EmbedHarbor/ehbom/pull/23).
- [Generate and check CycloneDX JSON with Syft or Trivy](docs/syft-trivy.md) from the same synthetic manifest.
- Validate two [synthetic firmware inventories](examples/firmware/) and check the changed declarations in a pull request.
- Thanks to [@Anshieee](https://github.com/Anshieee) for the [SPDX 2.3 walkthrough](https://github.com/EmbedHarbor/ehbom/pull/11) and the [SPDX 3.0.1 help example and test](https://github.com/EmbedHarbor/ehbom/pull/12).
- Thanks to [@Pybsama](https://github.com/Pybsama) for [the regression test in #9](https://github.com/EmbedHarbor/ehbom/pull/9). It checks that the overview distinguishes a missing dependency list from an explicitly empty one.
- Added a [45-second repair demo with English narration and captions](https://cdn.jsdelivr.net/gh/EmbedHarbor/ehbom@main/docs/media/ehbom-demo-45s.mp4) and a [short SPDX example](README.md#spdx-support).

## Published versions

See [GitHub Releases](https://github.com/EmbedHarbor/ehbom/releases) for version history, downloads and verification instructions.
