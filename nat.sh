#!/usr/bin/env bash
# AI Radar · Precise RFC 3489/5780 NAT1–NAT4 Detector (portable bash + stdlib python3, no root required)

set -uo pipefail

CUSTOM_STUN=""

usage() {
  cat <<'EOF'
AI Radar - 精准 NAT1–NAT4 检测脚本（RFC 3489/5780 原生 UDP STUN，免 Root）
用法:
  bash nat.sh [-s host:port] [-h]

参数:
  -s host:port  指定自定义支持 CHANGE-REQUEST 的 STUN 服务器（如 stun.voipbuster.com:3478）
  -h            显示本帮助信息
EOF
}

while getopts "s:h" opt; do
  case "$opt" in
    s) CUSTOM_STUN="$OPTARG" ;;
    h)
      usage
      exit 0
      ;;
    *)
      usage
      exit 1
      ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  printf "\033[31m错误：未检测到 python3，请先安装 python3（无需任何第三方库）。\033[0m\n"
  exit 1
fi

python3 - "$CUSTOM_STUN" <<'PY'
import ipaddress
import os
import socket
import struct
import sys
import time

MAGIC = 0x2112A442
C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_RED = "\033[31m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_CYAN = "\033[36m"

DEFAULT_SERVERS = [
    ("MiWiFi · 国内", "stun.miwifi.com", 3478),
    ("VoipBuster · 海外", "stun.voipbuster.com", 3478),
]

RATINGS = {
    "OPEN": ("Open Internet（独立公网 IPv4，无 NAT）", C_GREEN, "类型 1", "开放 (Open)", "类型 A", "极佳"),
    "FIREWALL": ("Symmetric UDP Firewall（公网 IP，但防火墙拦截入站 UDP）", C_YELLOW, "类型 2 / 3", "中等 (Moderate)", "类型 B / C", "一般（需放行端口）"),
    "NAT1": ("NAT1 · Full Cone（全锥形 NAT）", C_GREEN, "类型 1 / 2", "开放 (Open)", "类型 A", "极佳"),
    "NAT2": ("NAT2 · Restricted Cone（地址受限锥形 NAT）", C_GREEN, "类型 2", "开放 / 中等", "类型 B", "良好"),
    "NAT3": ("NAT3 · Port Restricted Cone（端口受限锥形 NAT）", C_YELLOW, "类型 2", "中等 (Moderate)", "类型 B / C", "一般"),
    "NAT4": ("NAT4 · Symmetric（对称型 NAT）", C_RED, "类型 3", "严格 (Strict)", "类型 D / F", "受限（建议 IPv6 / 中继）"),
    "BLOCKED": ("UDP 受阻（所有 STUN 节点均超时）", C_RED, "失败 / 类型 3", "严格 / 不可用", "类型 F", "受限"),
    "UNKNOWN": ("无法完成入站判定（服务器未返回副地址）", C_YELLOW, "待复测", "待复测", "待复测", "待复测"),
}


def parse_attrs(data):
    attrs = {}
    i = 20
    while i + 4 <= len(data):
        t, l = struct.unpack("!HH", data[i : i + 4])
        v = data[i + 4 : i + 4 + l]
        if t in (0x0001, 0x0004, 0x0005, 0x802C) and len(v) >= 8 and v[1] == 1:
            port = struct.unpack("!H", v[2:4])[0]
            ip = socket.inet_ntoa(v[4:8])
            attrs[t] = (ip, port)
        elif t == 0x0020 and len(v) >= 8 and v[1] == 1:
            port = struct.unpack("!H", v[2:4])[0] ^ (MAGIC >> 16)
            ip_int = struct.unpack("!I", v[4:8])[0] ^ MAGIC
            ip = socket.inet_ntoa(struct.pack("!I", ip_int))
            attrs[t] = (ip, port)
        i += 4 + ((l + 3) & ~3)
    return attrs


def stun_request(sock, addr, change_flags=0, retries=2, timeout=2.0):
    sock.settimeout(timeout)
    attr = struct.pack("!HHI", 0x0003, 4, change_flags) if change_flags else b""
    for _ in range(retries):
        txid = os.urandom(12)
        pkt = struct.pack("!HHI12s", 0x0001, len(attr), MAGIC, txid) + attr
        t0 = time.perf_counter()
        try:
            sock.sendto(pkt, addr)
        except OSError:
            return None, None, None
        deadline = t0 + timeout
        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                break
            sock.settimeout(rem)
            try:
                data, src = sock.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:
                return None, None, None
            if len(data) >= 20 and data[8:20] == txid:
                ms = max(1, round((time.perf_counter() - t0) * 1000))
                return parse_attrs(data), src, ms
    return None, None, None


def get_local_ip(remote_ip, remote_port):
    tmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        tmp.connect((remote_ip, remote_port))
        return tmp.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        tmp.close()


def detect_local_public_ipv6():
    tmp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        tmp.connect(("2606:4700:4700::1111", 53))
        addr = tmp.getsockname()[0]
        ip_obj = ipaddress.ip_address(addr)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.is_global:
            return addr
        return ""
    except OSError:
        return ""
    finally:
        tmp.close()


def parse_server_list(custom_arg):
    if custom_arg:
        raw = custom_arg.strip()
        if ":" in raw:
            host, port_str = raw.rsplit(":", 1)
            try:
                port = int(port_str)
            except ValueError:
                print(f"{C_RED}无效端口：{port_str}{C_RESET}")
                sys.exit(1)
        else:
            host, port = raw, 3478
        return [("自定义节点", host, port)]
    return list(DEFAULT_SERVERS)


def run_rfc3489(label, host, port):
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        primary_ip = infos[0][4][0]
    except OSError as exc:
        return {"ok": False, "err": f"DNS 解析失败 ({exc})", "label": label, "host": host, "port": port}

    local_ip = get_local_ip(primary_ip, port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", 0))
        local_port = sock.getsockname()[1]

        # Test I: Binding Request to primary
        attrs1, src1, rtt1 = stun_request(sock, (primary_ip, port), change_flags=0, retries=2, timeout=2.0)
        if not attrs1:
            return {"ok": False, "err": "Test I 超时 / UDP 无响应", "label": label, "host": host, "port": port}

        mapped1 = attrs1.get(0x0020) or attrs1.get(0x0001)
        changed = attrs1.get(0x0005) or attrs1.get(0x802C)
        if not mapped1:
            return {"ok": False, "err": "未返回 MAPPED-ADDRESS", "label": label, "host": host, "port": port}

        res = {
            "ok": True,
            "label": label,
            "host": host,
            "port": port,
            "primary_ip": primary_ip,
            "rtt_ms": rtt1,
            "local": (local_ip, local_port),
            "mapped1": mapped1,
            "mapped2": None,
            "changed": changed,
            "chg_ip_port": None,
            "chg_port": None,
            "nat_code": "UNKNOWN",
        }

        if local_ip == mapped1[0]:
            # Public IP directly on interface -> Test II
            _, src2, _ = stun_request(sock, (primary_ip, port), change_flags=0x06, retries=2, timeout=1.8)
            if src2 and src2[0] != src1[0]:
                res["chg_ip_port"] = True
                res["nat_code"] = "OPEN"
            else:
                res["chg_ip_port"] = False
                res["nat_code"] = "FIREWALL"
            return res

        # Behind NAT -> Test II: Change IP + Port
        _, src2, _ = stun_request(sock, (primary_ip, port), change_flags=0x06, retries=2, timeout=1.8)
        if src2 and src2[0] != primary_ip:
            res["chg_ip_port"] = True
            res["nat_code"] = "NAT1"
            return res
        res["chg_ip_port"] = False

        if not changed or changed[0] == primary_ip:
            res["nat_code"] = "UNKNOWN"
            return res

        # Test I(B): same local socket to CHANGED-ADDRESS
        attrs_b, _, _ = stun_request(sock, changed, change_flags=0, retries=2, timeout=2.0)
        if not attrs_b:
            res["nat_code"] = "UNKNOWN"
            return res
        mapped2 = attrs_b.get(0x0020) or attrs_b.get(0x0001)
        res["mapped2"] = mapped2
        if not mapped2:
            res["nat_code"] = "UNKNOWN"
            return res

        if mapped2 != mapped1:
            res["nat_code"] = "NAT4"
            return res

        # Mapping is endpoint-independent (Cone) -> Test III: Change Port only
        _, src3, _ = stun_request(sock, (primary_ip, port), change_flags=0x02, retries=2, timeout=1.8)
        if src3 and src3[1] != port:
            res["chg_port"] = True
            res["nat_code"] = "NAT2"
        else:
            res["chg_port"] = False
            res["nat_code"] = "NAT3"
        return res
    finally:
        sock.close()


def main():
    print(f"{C_CYAN}================================================{C_RESET}")
    print(f"{C_BOLD} AI Radar · 精准 NAT1–NAT4 检测（RFC 3489）{C_RESET}")
    print(f"{C_CYAN}================================================{C_RESET}\n")

    servers = parse_server_list(sys.argv[1] if len(sys.argv) > 1 else "")
    final = None
    for label, host, port in servers:
        print(f"正在探测 STUN 节点：{label} ({host}:{port}) ...")
        r = run_rfc3489(label, host, port)
        if r["ok"]:
            final = r
            if r["nat_code"] != "UNKNOWN":
                break
        else:
            print(f"  {C_YELLOW}跳过：{r['err']}{C_RESET}")

    print("")
    if not final:
        code = "BLOCKED"
        title, color, ps5, xbox, switch, p2p = RATINGS[code]
        print(f"  NAT 结论      : {color}{C_BOLD}{title}{C_RESET}")
        print(f"  游戏/P2P 评级 : PS5 {ps5} | Xbox {xbox} | Switch {switch} | P2P/NAS {p2p}")
        print("\n排查建议：请检查本机防火墙、代理是否转发 UDP，或使用 -s 指定可用的 STUN 服务器。")
        return

    code = final["nat_code"]
    title, color, ps5, xbox, switch, p2p = RATINGS.get(code, RATINGS["UNKNOWN"])
    local_ip, local_port = final["local"]
    m1_ip, m1_port = final["mapped1"]

    print(f"  探测节点      : {final['label']} ({final['host']}:{final['port']} → {final['primary_ip']}, {final['rtt_ms']}ms)")
    print(f"  本机 UDP 地址 : {local_ip}:{local_port}")
    print(f"  主映射公网地址: {C_CYAN}{m1_ip}:{m1_port}{C_RESET}")
    if final["mapped2"]:
        m2_ip, m2_port = final["mapped2"]
        print(f"  副映射公网地址: {C_CYAN}{m2_ip}:{m2_port}{C_RESET}")

    chg_ip_str = "通过 (可收异IP回包)" if final["chg_ip_port"] else "未通过 / 被拦截"
    chg_port_str = (
        "未执行"
        if final["chg_port"] is None
        else ("通过 (可收异端口回包)" if final["chg_port"] else "未通过 / 被拦截")
    )
    print(f"  Change IP+Port: {chg_ip_str}")
    print(f"  Change Port   : {chg_port_str}")
    print(f"\n  {C_BOLD}NAT 结论      :{C_RESET} {color}{C_BOLD}{title}{C_RESET}")
    print(f"  {C_BOLD}联机与 P2P 评级:{C_RESET} PS5 {ps5} | Xbox {xbox} | Switch {switch} | P2P/NAS {p2p}")

    # Extra hints: CGNAT interface & local public IPv6
    hints = []
    try:
        if ipaddress.ip_address(local_ip) in ipaddress.ip_network("100.64.0.0/10"):
            hints.append("本机接口处于 RFC 6598 (100.64.0.0/10) 地址段，确认属于运营商级 CGNAT。")
    except ValueError:
        pass
    local_v6 = detect_local_public_ipv6()
    if local_v6:
        hints.append(f"检测到本机存在全局公网 IPv6 地址 ({local_v6})，IPv6 直连通常不受 IPv4 NAT 限制。")
    else:
        hints.append("未检测到全局公网 IPv6 地址（当前为纯 IPv4 或仅内网 IPv6）。")

    if hints:
        print("\n[补充环境提示]")
        for h in hints:
            print(f"  - {h}")

    print("\n检测完成。")


if __name__ == "__main__":
    main()
PY
