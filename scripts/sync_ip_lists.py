#!/usr/bin/env python3
"""Zero-dependency daily IPv4 blocklist compiler & Cloudflare Workers KV uploader.

Bitmask layout (shared with cloudflare-worker/worker.js and assets/js/tools.js):
  1  (bit 0): ipsum      (IPsum score >= 3)
  2  (bit 1): spamhaus   (Spamhaus DROP)
  4  (bit 2): tor        (Tor Exit Nodes)
  8  (bit 3): vpn        (X4BNet VPN IPv4)
  16 (bit 4): datacenter (X4BNet Datacenter IPv4)
  32 (bit 5): firehol    (FireHOL Level 1)
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

BITS = {
    "ipsum": 1,
    "spamhaus": 2,
    "tor": 4,
    "vpn": 8,
    "datacenter": 16,
    "firehol": 32,
}

SOURCES = [
    ("ipsum", "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", BITS["ipsum"]),
    ("spamhaus", "https://www.spamhaus.org/drop/drop.txt", BITS["spamhaus"]),
    ("tor", "https://check.torproject.org/torbulkexitlist", BITS["tor"]),
    ("vpn", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt", BITS["vpn"]),
    ("datacenter", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt", BITS["datacenter"]),
    ("firehol", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", BITS["firehol"]),
]

USER_AGENT = "AI-Radar-Blocklist-Sync/1.0"
BIT_VALUES = (1, 2, 4, 8, 16, 32)
BULK_CHUNK_SIZE = 100


def fetch_text(url: str, timeout: int = 25) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def should_skip_network(net: ipaddress.IPv4Network) -> bool:
    if net.prefixlen < 8:
        return True
    if net.is_loopback or net.is_multicast or net.is_link_local or net.is_unspecified:
        return True
    if net.is_private or net.is_reserved:
        return True
    return False


def add_network_to_shards(
    net: ipaddress.IPv4Network,
    mask: int,
    ranges: list[list[tuple[int, int, int]]],
    points: list[dict[int, int]],
) -> None:
    if should_skip_network(net):
        return
    start = int(net.network_address)
    end = int(net.broadcast_address)
    if start == end:
        a = start >> 24
        offset = start & 0xFFFFFF
        points[a][offset] = points[a].get(offset, 0) | mask
        return

    cur = start
    while cur <= end:
        a = cur >> 24
        octet_end = (a << 24) | 0xFFFFFF
        seg_end = min(end, octet_end)
        ranges[a].append((cur & 0xFFFFFF, seg_end & 0xFFFFFF, mask))
        cur = seg_end + 1


def parse_source(
    name: str,
    text: str,
    mask: int,
    ranges: list[list[tuple[int, int, int]]],
    points: list[dict[int, int]],
) -> int:
    count = 0
    for raw_line in text.splitlines():
        line = raw_line.split(";", 1)[0].split("#", 1)[0].strip()
        if not line:
            continue
        if name == "ipsum":
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                score = int(parts[1])
            except ValueError:
                continue
            if score < 3:
                continue
            token = parts[0]
        else:
            token = line.split()[0]

        try:
            net = ipaddress.IPv4Network(token, strict=False)
        except ValueError:
            continue

        if should_skip_network(net):
            continue
        add_network_to_shards(net, mask, ranges, points)
        count += 1
    return count


def normalize_ranges(raw_ranges: list[tuple[int, int, int]]) -> list[list[int]]:
    if not raw_ranges:
        return []
    events: dict[int, list[int]] = {}
    for start, end, mask in raw_ranges:
        ev_s = events.get(start)
        if ev_s is None:
            ev_s = [0, 0, 0, 0, 0, 0]
            events[start] = ev_s
        ev_e = events.get(end + 1)
        if ev_e is None:
            ev_e = [0, 0, 0, 0, 0, 0]
            events[end + 1] = ev_e
        for idx, bit in enumerate(BIT_VALUES):
            if mask & bit:
                ev_s[idx] += 1
                ev_e[idx] -= 1

    counts = [0, 0, 0, 0, 0, 0]
    cur_mask = 0
    prev_pos: int | None = None
    merged: list[list[int]] = []

    for pos in sorted(events.keys()):
        if prev_pos is not None and pos > prev_pos and cur_mask > 0:
            seg_end = pos - 1
            if merged and merged[-1][1] + 1 == prev_pos and merged[-1][2] == cur_mask:
                merged[-1][1] = seg_end
            else:
                merged.append([prev_pos, seg_end, cur_mask])
        delta = events[pos]
        next_mask = 0
        for idx, bit in enumerate(BIT_VALUES):
            counts[idx] += delta[idx]
            if counts[idx] > 0:
                next_mask |= bit
        cur_mask = next_mask
        prev_pos = pos

    return merged


def upload_kv_bulk(account_id: str, namespace_id: str, token: str, items: list[dict[str, str]]) -> None:
    url = (
        f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
        f"/storage/kv/namespaces/{namespace_id}/bulk"
    )
    # Chunk uploads safely to stay well below Cloudflare bulk body limit (100 MB)
    batch: list[dict[str, str]] = []
    batch_bytes = 0
    for item in items:
        est = len(item["key"]) + len(item["value"]) + 64
        if batch and (len(batch) >= BULK_CHUNK_SIZE or batch_bytes + est > 20 * 1024 * 1024):
            _send_bulk_batch(url, token, batch)
            batch = []
            batch_bytes = 0
        batch.append(item)
        batch_bytes += est
    if batch:
        _send_bulk_batch(url, token, batch)


def _send_bulk_batch(url: str, token: str, batch: list[dict[str, str]]) -> None:
    payload = json.dumps(batch, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="PUT",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if not body.get("success"):
                raise RuntimeError(f"Cloudflare KV bulk failed: {body.get('errors')}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")
        raise RuntimeError(f"Cloudflare KV bulk HTTP {exc.code}: {detail}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile free IPv4 blocklists into Cloudflare KV /8 shards.")
    parser.add_argument("--dry-run", action="store_true", help="Write shards locally instead of uploading to KV.")
    parser.add_argument("--out-dir", type=Path, default=None, help="Output directory when using --dry-run.")
    parser.add_argument("--require-env", action="store_true", help="Fail if Cloudflare KV env vars are missing.")
    args = parser.parse_args()

    account_id = os.environ.get("CF_ACCOUNT_ID", "").strip()
    namespace_id = os.environ.get("CF_KV_NAMESPACE_ID", "").strip()
    api_token = os.environ.get("CF_KV_API_TOKEN", "").strip()

    if not args.dry_run and (not account_id or not namespace_id or not api_token):
        msg = (
            "SKIP: CF_ACCOUNT_ID / CF_KV_NAMESPACE_ID / CF_KV_API_TOKEN not configured yet. "
            "Add them in GitHub Repository Settings -> Secrets and variables -> Actions to enable KV sync."
        )
        print(msg)
        return 1 if args.require_env else 0

    ranges: list[list[tuple[int, int, int]]] = [[] for _ in range(256)]
    points: list[dict[int, int]] = [{} for _ in range(256)]
    source_stats: dict[str, dict[str, object]] = {}
    ok_sources = 0

    for name, url, mask in SOURCES:
        try:
            text = fetch_text(url)
            count = parse_source(name, text, mask, ranges, points)
            source_stats[name] = {"ok": True, "count": count}
            ok_sources += 1
            print(f"OK   {name:12s} {count:7d} entries")
        except Exception as exc:
            source_stats[name] = {"ok": False, "count": 0, "error": str(exc)}
            print(f"WARN {name:12s} failed: {exc}", file=sys.stderr)

    if ok_sources < 2:
        print(f"ERROR: Only {ok_sources} blocklist source(s) succeeded; aborting update.", file=sys.stderr)
        return 1

    items: list[dict[str, str]] = []
    non_empty_shards = 0
    total_ranges = 0
    total_points = 0
    total_bytes = 0
    max_shard_bytes = 0

    for a in range(256):
        norm_r = normalize_ranges(ranges[a])
        norm_p = [[k, points[a][k]] for k in sorted(points[a].keys())]
        if norm_r or norm_p:
            non_empty_shards += 1
        total_ranges += len(norm_r)
        total_points += len(norm_p)
        value = json.dumps({"r": norm_r, "p": norm_p}, separators=(",", ":"))
        vbytes = len(value.encode("utf-8"))
        total_bytes += vbytes
        if vbytes > max_shard_bytes:
            max_shard_bytes = vbytes
        items.append({"key": f"b:{a}", "value": value})

    meta = {
        "updatedAt": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "sources": source_stats,
        "shards": non_empty_shards,
        "totalRanges": total_ranges,
        "totalPoints": total_points,
        "totalBytes": total_bytes,
        "maxShardBytes": max_shard_bytes,
        "bits": BITS,
    }
    meta_json = json.dumps(meta, separators=(",", ":"))
    items.append({"key": "meta", "value": meta_json})

    print(
        f"Compiled 256 shards ({non_empty_shards} non-empty): "
        f"{total_ranges} ranges, {total_points} points, "
        f"total={total_bytes / (1024 * 1024):.2f} MiB, "
        f"maxShard={max_shard_bytes / 1024:.1f} KiB"
    )

    if args.dry_run:
        if args.out_dir is not None:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            for item in items:
                fname = "meta.json" if item["key"] == "meta" else f"{item['key'].replace(':', '_')}.json"
                (args.out_dir / fname).write_text(item["value"], encoding="utf-8")
            print(f"Dry-run shards written to {args.out_dir}")
        return 0

    upload_kv_bulk(account_id, namespace_id, api_token, items)
    print(f"Uploaded {len(items)} KV keys successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
