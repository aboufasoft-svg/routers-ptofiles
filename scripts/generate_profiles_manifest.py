#!/usr/bin/env python3
"""يولّد ملف manifest.json مع بصمات SHA-256 لجميع ملفات التوافق في profiles/.

الاستخدام:
    python3 generate_profiles_manifest.py \
        --profiles-dir "كود المصدر/core/profiles" \
        --base-url "https://raw.githubusercontent.com/USER/REPO/main/profiles" \
        --out "manifest.json"
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

_VALID_ID_RE = re.compile(r"^[a-z0-9_]{2,64}$")
_FORBIDDEN_KEYS = {"password", "psd", "pwd", "secret", "credentials"}


def build_manifest(profiles_dir: Path, base_url: str) -> dict:
    base = base_url.rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("يجب أن يبدأ base-url بـ https://")

    entries = []
    for p in sorted(profiles_dir.glob("*.json")):
        if p.name == "manifest.json":
            continue
        raw = p.read_bytes()
        data = json.loads(raw.decode("utf-8"))
        pid = str(data.get("id", ""))
        if not _VALID_ID_RE.match(pid):
            raise ValueError(f"معرّف غير صالح في {p.name}: {pid!r}")
        if any(k in data for k in _FORBIDDEN_KEYS):
            raise ValueError(f"حقل حساس ممنوع داخل {p.name}")

        sha = hashlib.sha256(raw).hexdigest()
        entries.append({
            "id": pid,
            "version": int(data.get("version", 1)),
            "name": data.get("name", pid),
            "url": f"{base}/{p.name}",
            "sha256": sha,
        })

    return {"schema": 1, "profiles": entries}


def main() -> int:
    ap = argparse.ArgumentParser(description="توليد manifest.json لبروفايلات الراوترات")
    ap.add_argument("--profiles-dir", default="profiles", help="مجلد ملفات JSON")
    ap.add_argument("--base-url", required=True, help="رابط HTTPS الأساسي لمجلد profiles")
    ap.add_argument("--out", default="manifest.json", help="مسار ملف الإخراج")
    args = ap.parse_args()

    manifest = build_manifest(Path(args.profiles_dir), args.base_url)
    Path(args.out).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"✅ تم توليد {args.out} بنجاح ({len(manifest['profiles'])} بروفايل).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
