#!/usr/bin/env python3
"""Zero-dependency tutorial index builder for Page Bundles under content/<category>/<YYYY>/<MM>/<slug>/."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
OUT_JSON = ROOT / "data" / "tutorials.json"
CONTENT_DIR = ROOT / "content"

REQUIRED_FIELDS = ("id", "title", "summary")
EXTERNAL_PREFIXES = ("http://", "https://", "/", "data:")
PRIMARY_CATEGORY = "网站使用与说明"


def is_external_src(src: str) -> bool:
    lower = src.strip().lower()
    return lower.startswith(EXTERNAL_PREFIXES)


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def build_index() -> int:
    if not CONTENT_DIR.is_dir():
        print(f"ERROR: Missing content directory: {CONTENT_DIR}", file=sys.stderr)
        return 1

    bundle_files = sorted(CONTENT_DIR.glob("*/*/*/*/article.json"))
    seen_ids: set[str] = set()
    category_buckets: dict[str, list[tuple[tuple, dict]]] = {}
    verified_images = 0

    for art_path in bundle_files:
        rel_parts = art_path.relative_to(ROOT).parts
        rel_art = "/".join(rel_parts)
        encoded_rel_art = "/".join(quote(p) for p in rel_parts)
        bundle_dir = art_path.parent
        month_dir = bundle_dir.parent.name
        year_dir = bundle_dir.parent.parent.name
        folder_category = bundle_dir.parent.parent.parent.name

        data = load_json(art_path)
        if not isinstance(data, dict):
            print(f"ERROR: {rel_art} must be a JSON object", file=sys.stderr)
            return 1

        for field in REQUIRED_FIELDS:
            if not str(data.get(field) or "").strip():
                print(f"ERROR: {rel_art} missing required field: {field}", file=sys.stderr)
                return 1

        category = str(data.get("category") or folder_category).strip()
        if not category:
            print(f"ERROR: {rel_art} missing category", file=sys.stderr)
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

        order_val = data.get("order")
        if isinstance(order_val, int) and not isinstance(order_val, bool):
            item_sort_key = (0, order_val, "", "", "", art_id)
        else:
            published_at = str(data.get("publishedAt") or "").strip()
            date_key = published_at or f"{year_dir}-{month_dir}"
            item_sort_key = (
                1,
                0,
                tuple(-ord(c) for c in date_key),
                tuple(-ord(c) for c in year_dir),
                tuple(-ord(c) for c in month_dir),
                tuple(-ord(c) for c in art_id),
            )

        fallback_tip = (
            "如果你看到此提示，说明浏览器或 CDN 仍缓存了旧版脚本。请按 Ctrl+F5（macOS 按 Cmd+Shift+R）强制刷新页面。"
        )
        if art_id == "contextlure":
            fallback_tip += (
                " 也可前往 NoteBook 阅读完整图文版：https://note.cqcet.vip/articles/contextlure/index.html"
            )

        index_entry = {
            "id": art_id,
            "category": category,
            "tag": str(data.get("tag") or "技术文档").strip(),
            "readTime": str(data.get("readTime") or "5 分钟").strip(),
            "title": str(data["title"]).strip(),
            "summary": str(data["summary"]).strip(),
            "contentFile": f"./{encoded_rel_art}",
            "sections": [
                {
                    "heading": "页面脚本正在更新",
                    "paragraphs": [fallback_tip],
                }
            ],
        }
        category_buckets.setdefault(category, []).append((item_sort_key, index_entry))

    sorted_categories = sorted(
        category_buckets.keys(),
        key=lambda cat: (0 if cat == PRIMARY_CATEGORY else 1, cat),
    )

    merged: list[dict] = []
    for cat in sorted_categories:
        items = category_buckets[cat]
        items.sort(key=lambda pair: pair[0])
        merged.extend(pair[1] for pair in items)

    OUT_JSON.write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"Built {OUT_JSON.relative_to(ROOT).as_posix()}: "
        f"{len(merged)} bundle(s) across {len(sorted_categories)} categor(ies), "
        f"{verified_images} relative image(s) verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(build_index())
