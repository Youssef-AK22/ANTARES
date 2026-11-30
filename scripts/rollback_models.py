#!/usr/bin/env python3
"""Repoint models/current to an older snapshot. Usage: rollback_models.py [version_id|prev|list]"""
import json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODELS = ROOT / "models"
VERSIONS = MODELS / "versions"
CURRENT = MODELS / "current"
MANIFEST = VERSIONS / "manifest.json"

def main():
    if not MANIFEST.exists():
        sys.exit("No manifest - nothing to roll back to")
    m = json.loads(MANIFEST.read_text())
    vers = m["versions"]
    arg = sys.argv[1] if len(sys.argv) > 1 else "list"

    if arg == "list":
        for v in vers:
            mark = "  <= current" if v["id"] == m.get("current") else ""
            print(f"{v['id']}  models={v['count']}  acc={v['cv_accuracy']}  {v['git_sha']}{mark}")
        return

    if arg == "prev":
        idx = next((i for i, v in enumerate(vers) if v["id"] == m.get("current")), len(vers) - 1)
        if idx == 0:
            sys.exit("Already on oldest version")
        target = vers[idx - 1]["id"]
    else:
        target = arg

    if not (VERSIONS / target).is_dir():
        sys.exit(f"Version {target} not found")

    if CURRENT.is_symlink() or CURRENT.exists():
        CURRENT.unlink()
    CURRENT.symlink_to(Path("versions") / target, target_is_directory=True)

    m["current"] = target
    MANIFEST.write_text(json.dumps(m, indent=2))
    print(f"Rolled back to {target}")
    print("   Restart the server: ctl")

if __name__ == "__main__":
    main()
