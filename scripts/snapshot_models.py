#!/usr/bin/env python3
"""Snapshot current models into a versioned dir + repoint models/current."""
import json, shutil, subprocess, sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODELS = ROOT / "models"
VERSIONS = MODELS / "versions"
CURRENT = MODELS / "current"
MANIFEST = VERSIONS / "manifest.json"

def git_sha():
    try:
        return subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"

def load_manifest():
    if MANIFEST.exists():
        return json.loads(MANIFEST.read_text())
    return {"versions": [], "current": None}

def main():
    accuracy = None
    if "--accuracy" in sys.argv:
        accuracy = float(sys.argv[sys.argv.index("--accuracy") + 1])

    files = sorted(p for p in MODELS.glob("*.joblib"))
    if not files:
        sys.exit("No .joblib files in models/ - nothing to snapshot")

    VERSIONS.mkdir(parents=True, exist_ok=True)
    vid = "v" + datetime.now().strftime("%Y%m%d_%H%M%S")
    vdir = VERSIONS / vid
    vdir.mkdir()

    for f in files:
        shutil.copy2(f, vdir / f.name)

    if CURRENT.is_symlink() or CURRENT.exists():
        CURRENT.unlink()
    CURRENT.symlink_to(Path("versions") / vid, target_is_directory=True)

    m = load_manifest()
    m["versions"].append({
        "id": vid,
        "created": datetime.now().isoformat(timespec="seconds"),
        "git_sha": git_sha(),
        "models": [f.name for f in files],
        "count": len(files),
        "cv_accuracy": accuracy,
    })
    m["current"] = vid
    MANIFEST.write_text(json.dumps(m, indent=2))

    print(f"Snapshot {vid} - {len(files)} models")
    print(f"   current -> versions/{vid}")
    print(f"   manifest: {MANIFEST}")

if __name__ == "__main__":
    main()
