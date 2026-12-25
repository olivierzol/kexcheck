"""Writes the licenses of the libraries inside the kexcheck program for one target.

Usage, from the folder of Cargo.toml: third-party-licenses.py TARGET OUTPUT [NAME=LICENSE_FILE ...]
The extra files are for code that does not come from a crate. Fails if a license text is missing.
"""

import json
import pathlib
import re
import subprocess
import sys

target, output, *extra = sys.argv[1:]


def cargo(*args):
    return subprocess.check_output(["cargo", *args], text=True)


# cargo tree knows what is linked, cargo metadata where the files are. The metadata alone would also
# list crates that are only optional.
tree = cargo("tree", "--locked", "--edges", "normal,no-proc-macro", "--target", target, "--prefix", "none", "--format", "{p}")
linked = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
meta = json.loads(cargo("metadata", "--locked", "--format-version", "1", "--filter-platform", target))
packages = [p for p in meta["packages"] if p["source"] and (p["name"], "v" + p["version"]) in linked]
if len(packages) != len(linked) - 1:  # all but kexcheck itself
    sys.exit("cargo tree and cargo metadata do not agree")

texts = {}  # license text -> names, so that a text shared by several libraries appears once
index = []
for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
    name = f"{p['name']} {p['version']}"
    index.append(f"{name}: {p['license']}, {p['repository']}")
    folder = pathlib.Path(p["manifest_path"]).parent
    names = re.compile(r"(un)?licen[cs]e|copying|notice|copyright", re.I)
    files = [f for f in folder.rglob("*") if names.match(f.name) and f.is_file()]
    if not files:
        sys.exit(f"no license text for {name}")
    for f in sorted(files):
        texts.setdefault(f.read_text(encoding="utf-8").strip(), []).append(f"{name}, {f.relative_to(folder)}")
for item in extra:
    name, file = item.split("=", 1)
    index.append(name)
    texts.setdefault(pathlib.Path(file).read_text(encoding="utf-8").strip(), []).append(name)

rule = "=" * 80
with open(output, "w", encoding="utf-8") as out:
    print("The kexcheck program contains these libraries:\n", *index, sep="\n", file=out)
    print("\nThe Rust standard library is in RUST-LICENSES.html.", file=out)
    for text, names in texts.items():
        print("", rule, *names, rule, "", text, sep="\n", file=out)
print(f"{len(index)} libraries, {len(texts)} license texts")
