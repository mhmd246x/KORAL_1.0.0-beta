"""File hashing and defensive integrity-baseline utilities."""
from pathlib import Path
import hashlib
import json
from datetime import datetime, timezone

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""): digest.update(chunk)
    return digest.hexdigest()

def hash_path(path):
    target = Path(path).expanduser()
    if not target.is_file(): raise ValueError(f"Not a regular file: {target}")
    stat = target.stat()
    return {"path": str(target.resolve()), "size": stat.st_size, "modified_ns": stat.st_mtime_ns, "sha256": sha256_file(target)}

def iter_files(folder):
    base = Path(folder).expanduser()
    if not base.is_dir(): raise ValueError(f"Not a directory: {base}")
    for item in sorted(base.rglob("*")):
        if item.is_file() and not item.is_symlink(): yield item

def create_baseline(folder, output):
    base = Path(folder).expanduser().resolve(); output_path = Path(output).expanduser().resolve(); records = []
    for item in iter_files(base):
        try:
            resolved = item.resolve()
            if resolved == output_path: continue
            record = hash_path(item); record["relative_path"] = str(resolved.relative_to(base)); records.append(record)
        except (OSError, ValueError): continue
    manifest = {"created_at": datetime.now(timezone.utc).isoformat(), "root": str(base), "algorithm": "sha256", "files": records}
    output_path.parent.mkdir(parents=True, exist_ok=True); output_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest

def _safe_manifest_path(base, relative):
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts: raise ValueError("Manifest contains an unsafe relative path")
    candidate = (base / rel).resolve()
    try: candidate.relative_to(base)
    except ValueError as exc: raise ValueError("Manifest path escapes the selected folder") from exc
    return candidate

def verify_baseline(folder, manifest_path):
    base = Path(folder).expanduser().resolve(); manifest_file = Path(manifest_path).expanduser().resolve()
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("algorithm") != "sha256" or not isinstance(manifest.get("files"), list):
        raise ValueError("Invalid KORAL SHA-256 manifest")
    results = []; known = set()
    for old in manifest["files"]:
        if not isinstance(old, dict) or not isinstance(old.get("relative_path"), str): raise ValueError("Invalid manifest file entry")
        relative = old["relative_path"]; candidate = _safe_manifest_path(base, relative); known.add(relative)
        if not candidate.is_file(): status, current = "missing", None
        else:
            try: current = sha256_file(candidate); status = "unchanged" if current == old.get("sha256") else "changed"
            except OSError: status, current = "unreadable", None
        results.append({"path": relative, "status": status, "expected": old.get("sha256"), "actual": current})
    for item in iter_files(base):
        try: relative = str(item.resolve().relative_to(base))
        except ValueError: continue
        if relative not in known and item.resolve() != manifest_file:
            results.append({"path": relative, "status": "added", "expected": None, "actual": sha256_file(item)})
    return sorted(results, key=lambda item: item["path"])
