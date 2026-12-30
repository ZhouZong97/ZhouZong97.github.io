#!/usr/bin/env bash
# AI Radar & Dual-Stack IP / AI / Streaming Unlock Checker (portable bash + curl, no root required)

set -uo pipefail

MODE="all"
SUITE="all"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

C_RESET="\033[0m"
C_BOLD="\033[1m"
C_RED="\033[31m"
C_GREEN="\033[32m"
C_YELLOW="\033[33m"
C_CYAN="\033[36m"

usage() {
  cat <<'EOF'
AI Radar - 双栈 IP、AI 与流媒体地区解锁检测脚本
用法:
  bash check.sh [-M 4|6] [-A|-S] [-h]

参数:
  -M 4    仅检测 IPv4 出口与解锁
  -M 6    仅检测 IPv6 出口与解锁
  -A      仅检测 AI 平台
  -S      仅检测流媒体与海外常用平台
  -h      显示本帮助信息
EOF
}

while getopts "M:ASh" opt; do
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
    A) SUITE="ai" ;;
    S) SUITE="streaming" ;;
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

format_ms() {
  local sec="${1:-0}"
  awk -v s="$sec" 'BEGIN { printf "%d", s * 1000 }'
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

get_stack_cc() {
  if [ "$1" = "6" ]; then
    printf '%s' "$IP6_CC"
  else
    printf '%s' "$IP4_CC"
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

  local resp code remote_ip time_total ms body stack_cc loc
  resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -w "\nHTTP_CODE:%{http_code}\nREMOTE_IP:%{remote_ip}\nTIME_TOTAL:%{time_total}" "$url" 2>/dev/null || true)
  code=$(printf '%s\n' "$resp" | sed -n 's/^HTTP_CODE://p' | tail -n 1)
  remote_ip=$(printf '%s\n' "$resp" | sed -n 's/^REMOTE_IP://p' | tail -n 1)
  time_total=$(printf '%s\n' "$resp" | sed -n 's/^TIME_TOTAL://p' | tail -n 1)
  body=$(printf '%s\n' "$resp" | sed -e '/^HTTP_CODE:/d' -e '/^REMOTE_IP:/d' -e '/^TIME_TOTAL:/d')
  ms=$(format_ms "${time_total:-0}")
  loc=$(printf '%s\n' "$body" | sed -n 's/^loc=\([A-Z][A-Z]\).*/\1/p' | sed -n '1p')

  if [ -z "$code" ] || [ "$code" = "000" ]; then
    printf "  %-14s: %b不可达 / 连接超时%b\n" "$name" "$C_RED" "$C_RESET"
    return
  fi

  if [ "$family" = "6" ] && ! is_real_ipv6_remote "$remote_ip"; then
    printf "  %-14s: %b不可用（无 IPv6 解析 / 已回退 IPv4: %s）%b\n" "$name" "$C_RED" "${remote_ip:-unknown}" "$C_RESET"
    return
  fi

  if [ -n "$loc" ]; then
    if [ "$geo_sensitive" = "1" ] && is_restricted_cc "$loc"; then
      printf "  %-14s: %b不支持当前地区 (识别地区: %s, %sms)%b\n" "$name" "$C_RED" "$loc" "$ms" "$C_RESET"
      return
    fi
    if [ "$code" = "200" ] || [ "$code" = "301" ] || [ "$code" = "302" ]; then
      printf "  %-14s: %b可访问 (识别地区: %s, %sms)%b\n" "$name" "$C_GREEN" "$loc" "$ms" "$C_RESET"
      return
    fi
  fi

  if [ -n "$match_block" ] && grep -qiE "$match_block" <<< "$body"; then
    printf "  %-14s: %b不支持当前地区 (HTTP %s, %sms)%b\n" "$name" "$C_RED" "$code" "$ms" "$C_RESET"
    return
  fi

  stack_cc=$(get_stack_cc "$family")
  if [ "$geo_sensitive" = "1" ] && is_restricted_cc "$stack_cc"; then
    printf "  %-14s: %b不支持当前地区（出口 %s，HTTP %s, %sms）%b\n" "$name" "$C_RED" "$stack_cc" "$code" "$ms" "$C_RESET"
    return
  fi

  case "$code" in
    200|301|302)
      printf "  %-14s: %b可访问 (HTTP %s, %sms)%b\n" "$name" "$C_GREEN" "$code" "$ms" "$C_RESET"
      ;;
    403)
      printf "  %-14s: %b可连通（触发 WAF / 人机验证，HTTP 403, %sms，浏览器通常可正常打开）%b\n" "$name" "$C_YELLOW" "$ms" "$C_RESET"
      ;;
    *)
      printf "  %-14s: %b异常状态 (HTTP %s, %sms)%b\n" "$name" "$C_YELLOW" "$code" "$ms" "$C_RESET"
      ;;
  esac
}

check_netflix() {
  local family="$1"
  local resp code remote_ip orig_resp orig_code
  resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -w "\nHTTP_CODE:%{http_code}\nREMOTE_IP:%{remote_ip}" "https://www.netflix.com/title/81280792" 2>/dev/null || true)
  code=$(printf '%s\n' "$resp" | sed -n 's/^HTTP_CODE://p' | tail -n 1)
  remote_ip=$(printf '%s\n' "$resp" | sed -n 's/^REMOTE_IP://p' | tail -n 1)

  if [ -z "$code" ] || [ "$code" = "000" ]; then
    printf "  %-14s: %b不可达 / 连接超时%b\n" "Netflix" "$C_RED" "$C_RESET"
    return
  fi
  if [ "$family" = "6" ] && ! is_real_ipv6_remote "$remote_ip"; then
    printf "  %-14s: %b不可用（无 IPv6 解析 / 已回退 IPv4: %s）%b\n" "Netflix" "$C_RED" "${remote_ip:-unknown}" "$C_RESET"
    return
  fi
  if [ "$code" = "200" ]; then
    printf "  %-14s: %b完整解锁 (非自制剧可看)%b\n" "Netflix" "$C_GREEN" "$C_RESET"
    return
  fi
  if [ "$code" = "404" ]; then
    orig_resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -o /dev/null -w "%{http_code}" "https://www.netflix.com/title/80018499" 2>/dev/null || true)
    orig_code="${orig_resp:-000}"
    if [ "$orig_code" = "200" ]; then
      printf "  %-14s: %b仅解锁自制剧 (Originals Only)%b\n" "Netflix" "$C_YELLOW" "$C_RESET"
    else
      printf "  %-14s: %b未解锁 (HTTP %s / %s)%b\n" "Netflix" "$C_RED" "$code" "$orig_code" "$C_RESET"
    fi
    return
  fi
  if [ "$code" = "403" ] || [ "$code" = "451" ]; then
    printf "  %-14s: %b不支持当前地区 (HTTP %s)%b\n" "Netflix" "$C_RED" "$code" "$C_RESET"
    return
  fi
  printf "  %-14s: %b状态待确认 (HTTP %s)%b\n" "Netflix" "$C_YELLOW" "$code" "$C_RESET"
}

check_youtube() {
  local family="$1"
  local resp code remote_ip body region
  resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -H "Accept-Language: en-US,en;q=0.9" -w "\nHTTP_CODE:%{http_code}\nREMOTE_IP:%{remote_ip}" "https://www.youtube.com/premium" 2>/dev/null || true)
  code=$(printf '%s\n' "$resp" | sed -n 's/^HTTP_CODE://p' | tail -n 1)
  remote_ip=$(printf '%s\n' "$resp" | sed -n 's/^REMOTE_IP://p' | tail -n 1)
  body=$(printf '%s\n' "$resp" | sed -e '/^HTTP_CODE:/d' -e '/^REMOTE_IP:/d')

  if [ -z "$code" ] || [ "$code" = "000" ]; then
    printf "  %-14s: %b不可达 / 连接超时%b\n" "YouTube" "$C_RED" "$C_RESET"
    return
  fi
  if [ "$family" = "6" ] && ! is_real_ipv6_remote "$remote_ip"; then
    printf "  %-14s: %b不可用（无 IPv6 解析 / 已回退 IPv4: %s）%b\n" "YouTube" "$C_RED" "${remote_ip:-unknown}" "$C_RESET"
    return
  fi
  if printf '%s' "$body" | grep -qi "Premium is not available in your country"; then
    printf "  %-14s: %bPremium 不支持当前地区%b\n" "YouTube" "$C_YELLOW" "$C_RESET"
    return
  fi
  region=$(printf '%s' "$body" | sed -n 's/.*"countryCode":"\([A-Z][A-Z]\)".*/\1/p' | sed -n '1p')
  if [ "$code" = "200" ]; then
    if [ -n "$region" ]; then
      printf "  %-14s: %b可访问 (识别地区: %s)%b\n" "YouTube" "$C_GREEN" "$region" "$C_RESET"
    else
      printf "  %-14s: %b可访问 (HTTP 200)%b\n" "YouTube" "$C_GREEN" "$C_RESET"
    fi
    return
  fi
  printf "  %-14s: %b异常状态 (HTTP %s)%b\n" "YouTube" "$C_YELLOW" "$code" "$C_RESET"
}

check_tiktok() {
  local family="$1"
  local resp code remote_ip body region
  resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -w "\nHTTP_CODE:%{http_code}\nREMOTE_IP:%{remote_ip}" "https://www.tiktok.com/" 2>/dev/null || true)
  code=$(printf '%s\n' "$resp" | sed -n 's/^HTTP_CODE://p' | tail -n 1)
  remote_ip=$(printf '%s\n' "$resp" | sed -n 's/^REMOTE_IP://p' | tail -n 1)
  body=$(printf '%s\n' "$resp" | sed -e '/^HTTP_CODE:/d' -e '/^REMOTE_IP:/d')

  if [ -z "$code" ] || [ "$code" = "000" ]; then
    printf "  %-14s: %b不可达 / 连接超时%b\n" "TikTok" "$C_RED" "$C_RESET"
    return
  fi
  if [ "$family" = "6" ] && ! is_real_ipv6_remote "$remote_ip"; then
    printf "  %-14s: %b不可用（无 IPv6 解析 / 已回退 IPv4: %s）%b\n" "TikTok" "$C_RED" "${remote_ip:-unknown}" "$C_RESET"
    return
  fi
  region=$(printf '%s' "$body" | sed -n 's/.*"region":"\([A-Z][A-Z]\)".*/\1/p' | sed -n '1p')
  if [ "$code" = "200" ] || [ "$code" = "301" ] || [ "$code" = "302" ]; then
    if [ -n "$region" ]; then
      printf "  %-14s: %b可访问 (识别地区: %s)%b\n" "TikTok" "$C_GREEN" "$region" "$C_RESET"
    else
      printf "  %-14s: %b可访问 (HTTP %s)%b\n" "TikTok" "$C_GREEN" "$code" "$C_RESET"
    fi
    return
  fi
  if [ "$code" = "403" ]; then
    printf "  %-14s: %b可连通（触发 WAF / 人机验证，HTTP 403，浏览器通常可正常打开）%b\n" "TikTok" "$C_YELLOW" "$C_RESET"
    return
  fi
  printf "  %-14s: %b异常状态 (HTTP %s)%b\n" "TikTok" "$C_YELLOW" "$code" "$C_RESET"
}

check_copilot() {
  local family="$1"
  local resp code remote_ip body stack_cc fb_resp fb_code fb_remote
  resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -w "\nHTTP_CODE:%{http_code}\nREMOTE_IP:%{remote_ip}" "https://copilot.microsoft.com/" 2>/dev/null || true)
  code=$(printf '%s\n' "$resp" | sed -n 's/^HTTP_CODE://p' | tail -n 1)
  remote_ip=$(printf '%s\n' "$resp" | sed -n 's/^REMOTE_IP://p' | tail -n 1)
  body=$(printf '%s\n' "$resp" | sed -e '/^HTTP_CODE:/d' -e '/^REMOTE_IP:/d')
  stack_cc=$(get_stack_cc "$family")

  if [ -n "$code" ] && [ "$code" != "000" ]; then
    if [ "$family" = "6" ] && ! is_real_ipv6_remote "$remote_ip"; then
      printf "  %-14s: %b不可用（无 IPv6 解析 / 已回退 IPv4: %s）%b\n" "Copilot" "$C_RED" "${remote_ip:-unknown}" "$C_RESET"
      return
    fi
    if printf '%s' "$body" | grep -qiE "not available in your country|unsupported region"; then
      printf "  %-14s: %b不支持当前地区 (HTTP %s)%b\n" "Copilot" "$C_RED" "$code" "$C_RESET"
      return
    fi
    if is_restricted_cc "$stack_cc" && [ "$code" != "403" ]; then
      printf "  %-14s: %b不支持当前地区（出口 %s，HTTP %s）%b\n" "Copilot" "$C_RED" "$stack_cc" "$code" "$C_RESET"
      return
    fi
    case "$code" in
      200|301|302)
        printf "  %-14s: %b可访问 (HTTP %s)%b\n" "Copilot" "$C_GREEN" "$code" "$C_RESET"
        ;;
      403)
        printf "  %-14s: %b可连通（触发 WAF / 人机验证，HTTP 403，浏览器通常可正常打开）%b\n" "Copilot" "$C_YELLOW" "$C_RESET"
        ;;
      *)
        printf "  %-14s: %b异常状态 (HTTP %s)%b\n" "Copilot" "$C_YELLOW" "$code" "$C_RESET"
        ;;
    esac
    return
  fi

  fb_resp=$(curl "-${family}" -sL --max-time 8 -A "$UA" -o /dev/null -w "HTTP_CODE:%{http_code}\nREMOTE_IP:%{remote_ip}" "https://edgeservices.bing.com/edgesvc/chat" 2>/dev/null || true)
  fb_code=$(printf '%s\n' "$fb_resp" | sed -n 's/^HTTP_CODE://p' | tail -n 1)
  fb_remote=$(printf '%s\n' "$fb_resp" | sed -n 's/^REMOTE_IP://p' | tail -n 1)

  if [ -z "$fb_code" ] || [ "$fb_code" = "000" ]; then
    printf "  %-14s: %b不可达 / 连接超时%b\n" "Copilot" "$C_RED" "$C_RESET"
    return
  fi
  if [ "$family" = "6" ] && ! is_real_ipv6_remote "$fb_remote"; then
    printf "  %-14s: %b不可用（无 IPv6 解析 / 已回退 IPv4: %s）%b\n" "Copilot" "$C_RED" "${fb_remote:-unknown}" "$C_RESET"
    return
  fi
  if is_restricted_cc "$stack_cc" && [ "$fb_code" != "403" ]; then
    printf "  %-14s: %b不支持当前地区（出口 %s，HTTP %s）%b\n" "Copilot" "$C_RED" "$stack_cc" "$fb_code" "$C_RESET"
    return
  fi
  case "$fb_code" in
    200|301|302)
      printf "  %-14s: %b可访问（主域 TLS 被重置，建议将 copilot.microsoft.com 加入代理）%b\n" "Copilot" "$C_YELLOW" "$C_RESET"
      ;;
    403)
      printf "  %-14s: %b可连通（触发 WAF / 人机验证，HTTP 403，浏览器通常可正常打开）%b\n" "Copilot" "$C_YELLOW" "$C_RESET"
      ;;
    *)
      printf "  %-14s: %b异常状态 (HTTP %s)%b\n" "Copilot" "$C_YELLOW" "$fb_code" "$C_RESET"
      ;;
  esac
}

flush_group() {
  local prefix="$1"
  local count="$2"
  local i f
  wait || true
  for i in $(seq 1 "$count"); do
    f=$(printf "%s/%s_%02d" "$TMP_DIR" "$prefix" "$i")
    [ -s "$f" ] && cat "$f"
  done
}

run_ai_suite() {
  local family="$1"
  local p="ai_${family}"
  printf "\n%b[AI 与开发平台连通性探测 - IPv%s]%b\n" "$C_BOLD" "$family" "$C_RESET"
  check_ai_service "$family" "ChatGPT"     "https://chatgpt.com/cdn-cgi/trace"         "loc=(CN|HK|MO|RU|BY|KP|IR)"             1 > "${TMP_DIR}/${p}_01" &
  check_ai_service "$family" "Sora"        "https://sora.chatgpt.com/cdn-cgi/trace"    "loc=(CN|HK|MO|RU|BY|KP|IR)"             1 > "${TMP_DIR}/${p}_02" &
  check_ai_service "$family" "Gemini"      "https://gemini.google.com/"                "unsupported|not available in your country" 1 > "${TMP_DIR}/${p}_03" &
  check_ai_service "$family" "Claude"      "https://claude.ai/cdn-cgi/trace"           "loc=(CN|HK|MO|RU|BY|KP|IR)"             1 > "${TMP_DIR}/${p}_04" &
  check_ai_service "$family" "Grok"        "https://grok.com/"                         "unsupported|not available in your country" 1 > "${TMP_DIR}/${p}_05" &
  check_ai_service "$family" "Muse"        "https://muse.ai/"                          "unsupported|not available in your country" 1 > "${TMP_DIR}/${p}_06" &
  check_ai_service "$family" "Midjourney"  "https://www.midjourney.com/cdn-cgi/trace"  "loc=(CN|HK|MO|RU|BY|KP|IR)"             1 > "${TMP_DIR}/${p}_07" &
  check_ai_service "$family" "OpenRouter"  "https://openrouter.ai/cdn-cgi/trace"       ""                                         0 > "${TMP_DIR}/${p}_08" &
  check_ai_service "$family" "Cursor"      "https://www.cursor.com/"                   ""                                         0 > "${TMP_DIR}/${p}_09" &
  check_ai_service "$family" "HuggingFace" "https://huggingface.co/"                   ""                                         0 > "${TMP_DIR}/${p}_10" &
  check_ai_service "$family" "GitHub"      "https://github.com/"                       ""                                         0 > "${TMP_DIR}/${p}_11" &
  check_ai_service "$family" "Qwen"        "https://chat.qwen.ai/"                     ""                                         0 > "${TMP_DIR}/${p}_12" &
  check_ai_service "$family" "DeepSeek"    "https://chat.deepseek.com/"                ""                                         0 > "${TMP_DIR}/${p}_13" &
  check_ai_service "$family" "Kimi"        "https://kimi.moonshot.cn/"                 ""                                         0 > "${TMP_DIR}/${p}_14" &
  flush_group "$p" 14
}

run_streaming_suite() {
  local family="$1"
  local p="st_${family}"
  printf "\n%b[流媒体与国际常用平台解锁 - IPv%s]%b\n" "$C_BOLD" "$family" "$C_RESET"
  check_netflix "$family"                                                                                                           > "${TMP_DIR}/${p}_01" &
  check_ai_service "$family" "Disney+"    "https://www.disneyplus.com/"               "unavailable|not available in your region|sorry, disney" 1 > "${TMP_DIR}/${p}_02" &
  check_youtube "$family"                                                                                                           > "${TMP_DIR}/${p}_03" &
  check_tiktok "$family"                                                                                                            > "${TMP_DIR}/${p}_04" &
  check_copilot "$family"                                                                                                           > "${TMP_DIR}/${p}_05" &
  check_ai_service "$family" "Perplexity" "https://www.perplexity.ai/cdn-cgi/trace"   "loc=(CN|HK|MO|RU|BY|KP|IR)"               1 > "${TMP_DIR}/${p}_06" &
  flush_group "$p" 6
}

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

run_suites_for_family() {
  local family="$1"
  local cc
  cc=$(get_stack_cc "$family")
  if is_restricted_cc "$cc"; then
    printf "\n%b[提示] IPv%s 出口地区 (%s) 属于主流海外 AI 受限地区。%b\n" "$C_YELLOW" "$family" "$cc" "$C_RESET"
  fi
  if [ "$SUITE" = "all" ] || [ "$SUITE" = "ai" ]; then
    run_ai_suite "$family"
  fi
  if [ "$SUITE" = "all" ] || [ "$SUITE" = "streaming" ]; then
    run_streaming_suite "$family"
  fi
}

printf "%b================================================%b\n" "$C_CYAN" "$C_RESET"
printf "%b AI Radar · 双栈 IP / AI / 流媒体解锁检测脚本%b\n" "$C_BOLD" "$C_RESET"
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
  run_suites_for_family 4
fi

if [ "$HAS_V6" -eq 0 ]; then
  run_suites_for_family 6
fi

printf "\n检测完成。\n"
