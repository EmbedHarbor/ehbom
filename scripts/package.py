"""Build reproducible release archives with a small, explicit file list."""

import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "dist"
ASSETS = (
    "LICENSE", "NOTICE", "README.md",
    "SECURITY.md", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "GOVERNANCE.md",
    "internal/format/NOTICE.md", "internal/format/Apache-2.0.txt",
    "internal/repair/README.md", "docs/walkthrough.md", "docs/scope.md",
    "docs/roadmap.md", "docs/releasing.md",
    "conformance/allow.sh", "conformance/allow.ps1",
    "testdata/spdx-valid.json", "testdata/spdx-invalid.json",
    "testdata/author.json", "testdata/bom.json",
    "testdata/facts.json", "testdata/author-facts.json",
)
TARGETS = ("darwin-arm64", "darwin-amd64", "linux-arm64", "linux-amd64",
           "windows-arm64", "windows-amd64")


def package(target, version, binary, assets, work):
    system, arch = target.split("-")
    env = dict(os.environ, CGO_ENABLED="0", GOOS=system, GOARCH=arch,
               GOWORK="off", GOFLAGS="", GOEXPERIMENT="")
    subprocess.run(
        ["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
         "-ldflags=-s -w -buildid=", "-o", binary, "./cmd/ehbom"],
        cwd=ROOT, env=env, check=True,
    )
    if system == "windows":
        artifact = work / f"ehbom-{version}-{target}.zip"
        with zipfile.ZipFile(artifact, "x") as archive:
            for name, source in [("ehbom.exe", binary), *assets]:
                info = zipfile.ZipInfo(f"ehbom/{name}")
                info.create_system = 3
                info.external_attr = (0o100755 if name == "ehbom.exe" else 0o100644) << 16
                archive.writestr(info, source.read_bytes(), zipfile.ZIP_DEFLATED, 9)
        return artifact
    artifact = work / f"ehbom-{version}-{target}.tar.gz"
    with artifact.open("xb") as out, gzip.GzipFile(
        filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9
    ) as stream, tarfile.open(mode="w", fileobj=stream) as archive:
        for name, source in [("ehbom", binary), *assets]:
            info = tarfile.TarInfo(f"ehbom/{name}")
            info.mode = 0o755 if name == "ehbom" else 0o644
            info.size = source.stat().st_size
            with source.open("rb") as data:
                archive.addfile(info, data)
    return artifact


def main():
    if OUTPUT.exists():
        raise SystemExit("dist already exists. Move it aside before building.")
    engine = (ROOT / "pkg/engine/engine.go").read_text(encoding="utf-8")
    version = re.search(r'^const Version = "([0-9][0-9a-z.-]*)"$', engine, re.M)[1]
    tracked = set(subprocess.check_output(
        ["git", "ls-files", "-z"], cwd=ROOT, text=True
    ).split("\0"))
    licenses = sorted(p for p in tracked if re.fullmatch(r"licenses/[^/]+\.txt", p))
    if "licenses/SPDX-Specification-3.0.1.txt" not in licenses:
        raise SystemExit("Missing tracked license files")
    assets = []
    for name in (*ASSETS, *licenses):
        source = ROOT / name
        if name not in tracked or source.resolve() != source or not source.is_file():
            raise SystemExit(f"Invalid release input {name}")
        if name.endswith(".md") and re.search(
            r"[\u3400-\u9fff\uf900-\ufaff]|zh[-_]CN", source.read_text(encoding="utf-8"), re.I
        ):
            raise SystemExit(f"Review release documentation for English-only publication: {name}")
        assets.append((name, source))
    with tempfile.TemporaryDirectory(prefix=".package-", dir=ROOT) as tmp:
        work = Path(tmp)
        lines = []
        for target in TARGETS:
            path = package(target, version, work / "ehbom", assets, work)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {path.name}\n")
            print(path.name, flush=True)
        (work / "ehbom").unlink()
        (work / "SHA256SUMS").write_text("".join(lines), encoding="ascii", newline="\n")
        work.rename(OUTPUT)


if __name__ == "__main__":
    main()
