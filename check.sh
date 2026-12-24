#!/usr/bin/env bash
# AI Radar & Dual-Stack IP Unlock Checker (portable bash + curl, no root required)

set -uo pipefail

MODE="all"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

C_RESET="\033[0m"
C_BOLD="\033[1m"
C_RED="\033[31m"
C_GREEN="\033[32m"
C_YELLOW="\033[33m"
C_CYAN="\033[36m"

usage() {
  cat <<'EOF'
AI Radar - 双栈 IP 与 AI 地区解锁检测脚本
用法:
  bash check.sh [-M 4|6] [-h]

参数:
  -M 4    仅检测 IPv4 出口与 AI 解锁
  -M 6    仅检测 IPv6 出口与 AI 解锁
  -h      显示本帮助信息
EOF
}

while getopts "M:h" opt; do
  case "$opt" in
    M)
      case "$OPTARG" in
        4) MODE="4" ;;
        6) MODE="6" ;;
        *)
          echo "无效参数 -M $OPTARG（仅支持 4 或 6）"
          exit 1
          ;;
      esac
      ;;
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

if ! command -v curl >/dev/null 2>&1; then
  printf "%b错误：未检测到 curl，请先安装 curl。%b\n" "$C_RED" "$C_RESET"
  exit 1
fi

extract_json_str() {
  printf '%s\n' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" | sed -n '1p'
}

extract_json_num() {
  printf '%s\n' "$1" | sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p" | sed -n '1p'
}

is_restricted_cc() {
  case "$1" in
    CN|HK|MO|RU|BY|KP|IR|SY|CU) return 0 ;;
    *) return 1 ;;
  esac
}

is_real_ipv6_remote() {
  local rip="$1"
  [ -n "$rip" ] || return 1
  case "$rip" in
    ::[fF][fF][fF][fF]:*) return 1 ;;
    *:*) return 0 ;;
    *) return 1 ;;
  esac
}

set_stack_cc() {
  if [ "$1" = "4" ]; then
    IP4_CC="$2"
  else
    IP6_CC="$2"
  fi
}

check_ip_info() {
  local family="$1"
  local url="https://v${family}.ident.me/json"
  local json
  json=$(curl "-${family}" -sL --max-time 6 "$url" 2>/dev/null || true)
  if [ -z "$json" ]; then
    printf "  IPv%s 出口: %b未检测到 / 超时%b\n" "$family" "$C_YELLOW" "$C_RESET"
    set_stack_cc "$family" ""
    return 1
  fi

  local ip cc country city asn aso type
  ip=$(extract_json_str "$json" "ip")
  cc=$(extract_json_str "$json" "cc")
  country=$(extract_json_str "$json" "country")
  city=$(extract_json_str "$json" "city")
  asn=$(extract_json_num "$json" "asn")
  aso=$(extract_json_str "$json" "aso")
  type=$(extract_json_str "$json" "type")

  if [ -z "$ip" ]; then
    printf "  IPv%s 出口: %b解析失败%b\n" "$family" "$C_YELLOW" "$C_RESET"
    set_stack_cc "$family" ""
    return 1
  fi

  set_stack_cc "$family" "$cc"
  printf "  IPv%s 出口: %b%s%b (%s · %s [%s])\n" "$family" "$C_CYAN" "$ip" "$C_RESET" "$country" "$city" "$cc"
  printf "    ASN/类型: AS%s %s | %s\n" "${asn:-?}" "${aso:-unknown}" "${type:-unknown}"
  return 0
}

check_ai_service() {
  local family="$1"
  local name="$2"
  local url="$3"
  local match_block="$4"
  local geo_sensitive="${5:-0}"

  local resp code remote_ip body stack_cc
  resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -w "\nHTTP_CODE:%{http_code}\nREMOTE_IP:%{remote_ip}" "$url" 2>/dev/null || true)
  code=$(printf '%s\n' "$resp" | sed -n 's/^HTTP_CODE://p' | tail -n 1)
  remote_ip=$(printf '%s\n' "$resp" | sed -n 's/^REMOTE_IP://p' | tail -n 1)
  body=$(printf '%s\n' "$resp" | sed -e '/^HTTP_CODE:/d' -e '/^REMOTE_IP:/d')

  if [ -z "$code" ] || [ "$code" = "000" ]; then
    printf "  %-14s: %b不可达 / 连接超时%b\n" "$name" "$C_RED" "$C_RESET"
    return
  fi

  if [ "$family" = "6" ] && ! is_real_ipv6_remote "$remote_ip"; then
    printf "  %-14s: %b不可用（无 IPv6 解析 / 已回退 IPv4: %s）%b\n" "$name" "$C_RED" "${remote_ip:-unknown}" "$C_RESET"
    return
  fi

  if [ -n "$match_block" ] && printf '%s' "$body" | grep -qiE "$match_block"; then
    printf "  %-14s: %b不支持当前地区 (HTTP %s)%b\n" "$name" "$C_RED" "$code" "$C_RESET"
    return
  fi

  if [ "$family" = "6" ]; then
    stack_cc="$IP6_CC"
  else
    stack_cc="$IP4_CC"
  fi

  if [ "$geo_sensitive" = "1" ] && is_restricted_cc "$stack_cc"; then
    printf "  %-14s: %b不支持当前地区（出口 %s，HTTP %s）%b\n" "$name" "$C_RED" "$stack_cc" "$code" "$C_RESET"
    return
  fi

  case "$code" in
    200|301|302)
      printf "  %-14s: %b可访问 (HTTP %s)%b\n" "$name" "$C_GREEN" "$code" "$C_RESET"
      ;;
    403)
      printf "  %-14s: %b受限或触发人机拦截 (HTTP 403)%b\n" "$name" "$C_YELLOW" "$C_RESET"
      ;;
    *)
      printf "  %-14s: %b异常状态 (HTTP %s)%b\n" "$name" "$C_YELLOW" "$code" "$C_RESET"
      ;;
  esac
}

run_ai_suite() {
  local family="$1"
  printf "\n%b[AI 平台连通性探测 - IPv%s]%b\n" "$C_BOLD" "$family" "$C_RESET"
  check_ai_service "$family" "ChatGPT" "https://chatgpt.com/cdn-cgi/trace" "loc=(CN|HK|MO|RU|BY|KP|IR)" 1
  check_ai_service "$family" "Gemini" "https://gemini.google.com/" "unsupported|not available in your country" 1
  check_ai_service "$family" "Claude" "https://claude.ai/cdn-cgi/trace" "loc=(CN|HK|MO|RU|BY|KP|IR)" 1
  check_ai_service "$family" "Grok" "https://grok.com/" "unsupported|not available in your country" 1
  check_ai_service "$family" "Muse" "https://muse.ai/" "unsupported|not available in your country" 1
  check_ai_service "$family" "GitHub" "https://github.com/" "" 0
  check_ai_service "$family" "Qwen" "https://chat.qwen.ai/" "" 0
  check_ai_service "$family" "DeepSeek" "https://chat.deepseek.com/" "" 0
  check_ai_service "$family" "Kimi" "https://kimi.moonshot.cn/" "" 0
}

printf "%b================================================%b\n" "$C_CYAN" "$C_RESET"
printf "%b AI Radar · 双栈 IP 与 AI 地区解锁检测脚本%b\n" "$C_BOLD" "$C_RESET"
printf "%b================================================%b\n" "$C_CYAN" "$C_RESET"

IP4_CC=""
IP6_CC=""
HAS_V4=1
HAS_V6=1

printf "\n%b[网络出口检测]%b\n" "$C_BOLD" "$C_RESET"
if [ "$MODE" = "all" ] || [ "$MODE" = "4" ]; then
  check_ip_info 4 && HAS_V4=0
fi
if [ "$MODE" = "all" ] || [ "$MODE" = "6" ]; then
  check_ip_info 6 && HAS_V6=0
fi

if [ "$HAS_V4" -eq 0 ] && [ "$HAS_V6" -eq 0 ] && [ -n "$IP4_CC" ] && [ -n "$IP6_CC" ] && [ "$IP4_CC" != "$IP6_CC" ]; then
  printf "\n%b[提示] IPv4 (%s) 与 IPv6 (%s) 出口国家不同，部分同时支持 IPv6 的站点可能存在分流影响。%b\n" "$C_YELLOW" "$IP4_CC" "$IP6_CC" "$C_RESET"
fi

if [ "$HAS_V4" -eq 0 ]; then
  if is_restricted_cc "$IP4_CC"; then
    printf "\n%b[提示] IPv4 出口地区 (%s) 属于主流海外 AI 受限地区。%b\n" "$C_YELLOW" "$IP4_CC" "$C_RESET"
  fi
  run_ai_suite 4
fi

if [ "$HAS_V6" -eq 0 ]; then
  if is_restricted_cc "$IP6_CC"; then
    printf "\n%b[提示] IPv6 出口地区 (%s) 属于主流海外 AI 受限地区。%b\n" "$C_YELLOW" "$IP6_CC" "$C_RESET"
  fi
  run_ai_suite 6
fi

printf "\n检测完成。\n"
