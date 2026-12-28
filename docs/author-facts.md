# Read the author facts

Open [author.json](../testdata/author.json) alongside [author-facts.json](../testdata/author-facts.json). The SBOM lists the tool that wrote it, but its metadata has no authors. The facts file proposes a name for the first author.

## Match the files

`kind` is `facts` and `contractVersion` is `1`. The `sourceSha256` field identifies the exact bytes of `author.json`. Even adding a trailing newline changes the digest, so the facts will no longer match that copy of the SBOM.

## Read the proposal

- `target.pointer` is `/metadata/authors/0/name`. Index `0` selects the first author and `name` is the field to fill.
- `target.componentRef` is `null` because the author belongs to the SBOM as a whole. The `sample` library has its own component entry.
- `value` proposes `HP` as the author's name.
- `record.buildId` identifies the fictional build `build-142`. Its `record.reference` names the evidence for the proposal, `synthetic-build-manifest`.
- `synthetic` is `true` because the example uses invented evidence. The `origin` of `USER_SUPPLIED_UNVERIFIED` means the operator supplied the name and ehbom has not independently verified it.

## Preview the change

Run these commands from the repository root with a locally built CLI.

```sh
work=$(mktemp -d)
./ehbom plan testdata/author.json --profile all --facts testdata/author-facts.json --out "$work/plan.json"
./ehbom preview "$work/plan.json"
```

Look for the `add` operation at `/metadata/authors`. Since the array is missing, the preview proposes adding the whole array with one entry, `{"name":"HP"}`. It also proposes changing `/version` from `1` to `2`. The original SBOM stays unchanged.
