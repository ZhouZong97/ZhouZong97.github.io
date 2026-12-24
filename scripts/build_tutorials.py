#!/usr/bin/env python3
"""Zero-dependency tutorial index builder for Page Bundles under content/<YYYY>/<MM>/<slug>/."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE_JSON = ROOT / "data" / "tutorials-base.json"
OUT_JSON = ROOT / "data" / "tutorials.json"
CONTENT_DIR = ROOT / "content"

REQUIRED_FIELDS = ("id", "title", "category", "summary")
EXTERNAL_PREFIXES = ("http://", "https://", "/", "data:")


def is_external_src(src: str) -> bool:
    lower = src.strip().lower()
    return lower.startswith(EXTERNAL_PREFIXES)


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def build_index() -> int:
    if not BASE_JSON.is_file():
        print(f"ERROR: Missing base tutorials file: {BASE_JSON}", file=sys.stderr)
        return 1

    base_entries = load_json(BASE_JSON)
    if not isinstance(base_entries, list):
        print("ERROR: data/tutorials-base.json must be a JSON array", file=sys.stderr)
        return 1

    seen_ids: set[str] = set()
    for entry in base_entries:
        eid = str(entry.get("id") or "").strip()
        if not eid:
            print("ERROR: Base entry missing id", file=sys.stderr)
            return 1
        if eid in seen_ids:
            print(f"ERROR: Duplicate id in base entries: {eid}", file=sys.stderr)
            return 1
        seen_ids.add(eid)

    bundle_files = sorted(CONTENT_DIR.glob("*/*/*/article.json")) if CONTENT_DIR.is_dir() else []
    bundles: list[tuple[tuple[str, str, str, str], dict]] = []
    verified_images = 0

    for art_path in bundle_files:
        rel_art = art_path.relative_to(ROOT).as_posix()
        bundle_dir = art_path.parent
        month_dir = bundle_dir.parent.name
        year_dir = bundle_dir.parent.parent.name
        slug_dir = bundle_dir.name

        data = load_json(art_path)
        if not isinstance(data, dict):
            print(f"ERROR: {rel_art} must be a JSON object", file=sys.stderr)
            return 1

        for field in REQUIRED_FIELDS:
            if not str(data.get(field) or "").strip():
                print(f"ERROR: {rel_art} missing required field: {field}", file=sys.stderr)
                return 1

        art_id = str(data["id"]).strip()
        if art_id in seen_ids:
            print(f"ERROR: Duplicate article id '{art_id}' in {rel_art}", file=sys.stderr)
            return 1
        seen_ids.add(art_id)

        blocks = data.get("blocks", [])
        if isinstance(blocks, list):
            for idx, block in enumerate(blocks):
                if not isinstance(block, dict) or block.get("type") != "image":
                    continue
                src = str(block.get("src") or "").strip()
                if not src or is_external_src(src):
                    continue
                clean_rel = src[2:] if src.startswith("./") else src
                img_path = (bundle_dir / clean_rel).resolve()
                try:
                    img_path.relative_to(bundle_dir.resolve())
                except ValueError:
                    print(f"ERROR: {rel_art} block {idx} image escapes bundle: {src}", file=sys.stderr)
                    return 1
                if not img_path.is_file():
                    print(f"ERROR: {rel_art} block {idx} missing image: {img_path}", file=sys.stderr)
                    return 1
                verified_images += 1

        published_at = str(data.get("publishedAt") or "").strip()
        sort_key = (published_at or f"{year_dir}-{month_dir}", year_dir, month_dir, art_id)

        fallback_tip = (
            "如果你看到此提示，说明浏览器或 CDN 仍缓存了旧版脚本。请按 Ctrl+F5（macOS 按 Cmd+Shift+R）强制刷新页面。"
        )
        if art_id == "contextlure":
            fallback_tip += (
                " 也可前往 NoteBook 阅读完整图文版：https://note.cqcet.vip/articles/contextlure/index.html"
            )

        index_entry = {
            "id": art_id,
            "category": str(data["category"]).strip(),
            "tag": str(data.get("tag") or "技术文档").strip(),
            "readTime": str(data.get("readTime") or "5 分钟").strip(),
            "title": str(data["title"]).strip(),
            "summary": str(data["summary"]).strip(),
            "contentFile": f"./{rel_art}",
            "sections": [
                {
                    "heading": "页面脚本正在更新",
                    "paragraphs": [fallback_tip],
                }
            ],
        }
        bundles.append((sort_key, index_entry))

    bundles.sort(key=lambda item: item[0], reverse=True)
    merged = list(base_entries) + [item[1] for item in bundles]

    OUT_JSON.write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"Built {OUT_JSON.relative_to(ROOT).as_posix()}: "
        f"{len(base_entries)} base + {len(bundles)} bundle(s), "
        f"{verified_images} relative image(s) verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(build_index())
