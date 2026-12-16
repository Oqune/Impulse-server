"""Collect root license files for the locked Cargo graph, including build tools."""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PREFIXES = ("license", "licence", "copying", "unlicense", "notice", "copyright")


def main():
    data = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT
    )
    packages = json.loads(data)["packages"]
    records = json.loads((ROOT / "scripts" / "upstream-notices.json").read_text(encoding="utf-8"))
    upstream = {name: record for record in records for name in record["packages"]}
    texts = {}
    rows = ["Impulse Server | Cargo.lock inventory (all targets, including build dependencies)",
            "See each component's own terms. REVIEW means no collected notice was found.", ""]
    missing = []
    for package in sorted(packages, key=lambda p: p["id"]):
        if package["source"] is None:
            continue
        name = f"{package['name']} {package['version']}"
        folder = Path(package["manifest_path"]).parent
        refs = []
        for path in sorted(folder.iterdir()):
            is_notice = path.name.lower().startswith(PREFIXES)
            if package["name"] == "r-efi" and path.name == "AUTHORS":
                is_notice = True  # contains the actual grant
            if is_notice and path.is_file() and not path.is_symlink():
                body = path.read_text(encoding="utf-8").strip()
                if body:
                    number = texts.setdefault(body, len(texts) + 1)
                    refs.append(f"{path.name} [{number}]")
        if not refs and name in upstream:
            record = upstream[name]
            number = texts.setdefault(record["text"], len(texts) + 1)
            refs.append(f"{record['url']} [{number}]")
        if not refs:
            missing.append(name)
        rows.append(f"{name} | {package['license'] or 'REVIEW'} | {', '.join(refs) or 'REVIEW'}")
    for body, number in texts.items():
        rows.append(f"\n--- [{number}] ---\n{body}")
    out = ROOT / "target" / "THIRD-PARTY-NOTICES.txt"
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(("\n".join(rows) + "\n").encode("utf-8"))
    print(f"{len(texts)} distinct texts. Review missing notices for {len(missing)} packages.")
    for name in missing:
        print(name)


if __name__ == "__main__":
    main()
