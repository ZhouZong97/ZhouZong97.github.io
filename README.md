# AI Radar · AI 导航与双栈网络自检站

本站已由 2017–2022 年的旧版「重电人导航（`www.cqcet.vip`）」重构为新一代 **AI Radar** —— 集 **AI 网站导航、隐私优先的 IPv4/IPv6 双栈出口与环境自检、AI 官方状态监控及终端检测工具** 于一体的纯静态网站，无需后端或构建流程，直接托管即可使用（旧版完整源码仍保留在历史提交 [`6a9fbf7`](../../commit/6a9fbf7) 中，可通过 `git checkout 6a9fbf7` 回溯）。

## 解决了什么问题

- **分不清为什么打不开海外 AI**：一次性把 IPv4 / IPv6 出口地区、IP 类型（住宅 / 机房）、国内直连分流对照、DNS 泄露、浏览器时区/语言/WebRTC 与各家官方故障状态摆在同一页，快速定位是本地代理漏了 IPv6、DNS 走偏、浏览器环境暴露，还是官方服务器本身在故障。
- **打开网页不想暴露真实 IP**：所有 IP、WebRTC、多源对照及 DNS 泄露探测均**默认不自动执行**，需手动点击触发；同时提供一键模糊开关方便截图分享。
- **AI 常用入口分散难找**：把常用对话、编程、绘图视频、模型 API 与诊断工具集中收纳，支持按「国内直连 / 需海外网络」筛选直达。
- **终端查 IP 和测解锁缺少顺手工具**：既支持裸域名 `curl test.cqcet.vip` 一行返回纯文本中文 IP 与归属地，也内置免 Root 的 `check.sh` 地区解锁脚本。

## 能做什么

- **多视图切换与自动换肤**：顶部首个入口为**可折叠下拉菜单**（整合 `基础网络检测`、`深度网络检测`、`AI 检测`、`游戏 & NAT 检测` 四大检测视图），右侧独立保留 **`状态监测与测速`**、**`AI 导航`**、**`实用教程`**、**`终端脚本`**。默认按本地时间（`06:00–18:59` 浅色 / `19:00–05:59` 黑夜）自动切换主题，也支持手动锁定。
- **基础网络检测（`#/ip`）**：专注最基础直观的 IP 检测——默认不自动获取或展示任何 IP，需手动点击触发；提供「隐藏所有 IP / 隐藏境内信息」截图模糊开关；整齐 4 宫格展示 IPv4、IPv6、境内直连 IPv4/IPv6、浏览器时区与 WebRTC 多地址探测；附带本地 `设备与浏览器` 卡片、2 CN + 2 US 双栈多源测速、DNS 泄露检测与全中文终端汇总视图。
- **深度网络检测（`#/tools`）**：收纳 4 个进阶子标签：
  - **环境深度与画像**：IPv4 vs IPv6 速度对比、40+ 项详细浏览器画像与伪装自查、以及 Scamalytics / BGP Toolkit / Whoer / Ping0.cc 四个第三方快捷入口。
  - **IP 质量与 `/24` C 段热力图**：任意 IP 质量查询（支持一键点击填入所有已探测的境内外 IPv4 / IPv6，海外流媒体预判按国家/地区识别），配合 **GitHub Actions + 免费 Cloudflare Workers KV** 每日同步 6 大公开黑名单，渲染**平铺全宽 32×8 `/24` 邻居热力图**；内置 **Cloudflare Turnstile 人机验证实测**（拆分展示「人机挑战」与「服务端验签」耗时）。
  - **域名与 HTTPS 体检**：并发向 Cloudflare、Google、阿里 AliDNS、腾讯 DNSPod 比对解析一致性，检查 DNSSEC、SPF/DMARC、RDAP 注册信息，以及 **HTTP→HTTPS 重定向、6 大安全响应头、HTTP/3 与最近证书（`crt.sh`）**。
  - **DoH DNS 测速**：浏览器实测 8 家国内外公共 DoH（预热 1 次 + 3 次中位）及 DNSSEC 支持。
- **AI 检测（`#/ai`）**：集中展示 **AI 环境可用度评分**（0–100 仪表盘 + ChatGPT/Gemini/Claude 可用提示）、**AI 访问关键环境速览**（海外主力 IPv4/IPv6、境内直连对照、DNS 泄露、WebRTC 3 行风险评估、时区/语言两行对照、Cloudflare 边缘观测）、**边缘安全与深度风控检测**及**跨项综合发现**。
- **AI 导航（`#/nav`）**：独立顶层页面，收录 28 个常用 AI 网站（含 Muse），支持按分类、关键词与「国内直连 / 需海外网络」筛选。
- **游戏与 NAT 检测（`#/gaming`）**：右上角**一键触发全部检测**——双阶段 WebRTC STUN 探测（共享 Socket + 4 节点独立可达性校验）判定锥形映射（NAT1–3）与对称型（NAT4），以及**区分「中国大陆（境内）」与「海外（境外）」的游戏平台和区服延迟测速**。
- **中美双栈多源测速、DNS 泄露与终端视图**：内置 2 个中国源（樱花落、DDNSPod）+ 2 个美国/海外源（Cloudflare、ident.me）各自并发测 IPv4 + IPv6 归属地与耗时；支持随机子域名 DNS 泄露检测、全中文终端汇总视图（可一键复制），以及一键跳转 Scamalytics / BGP Toolkit / Whoer / Ping0.cc 深度检测。
- **AI 官方状态与分区域连通测速（`#/status`）**：按 `OpenAI → Claude → Gemini → Grok → Muse → GitHub → Cloudflare → Qwen → DeepSeek → Kimi` 顺序展示官方状态与 24 小时 / 60 分钟时间轴（其中 Muse / DeepSeek / Qwen 受限于官方未开放公共历史 JSON 或跨域/超时策略，展示实时可达性或官网直达），右侧按「中国大陆（境内）/ 海外（境外）」分组实测 3 次平均 RTT（含 Muse），两侧均支持即时搜索过滤。
- **实用教程（`#/tutorials`）**：左侧默认折叠按「分类 / 年份 / 月份」组织的文档与 AI 安全专栏。
- **终端脚本（`#/cli`）**：支持直接运行 `curl test.cqcet.vip`（及 `-4` / `-6` / `-:` 双栈查询）返回纯文本中文 IP 与归属地；内置免 Root 的 [check.sh](./check.sh) 并发检测脚本（支持 `-M 4` / `-M 6` / `-A` / `-S`，覆盖 **14 个主流 AI / 开发平台 + 6 个流媒体/国际平台**并显示识别地区与耗时，单栈全量约 8s），以及独立 [nat.sh](./nat.sh) 脚本（原生 UDP STUN RFC 3489 精准区分 **NAT1–NAT4**）。

## 部署与使用

```bash
# 本地预览（任意静态服务器即可）
python3 -m http.server 8765 --bind 127.0.0.1

# 终端一行查 IP 与中文归属地（无需安装任何脚本）
curl test.cqcet.vip

# 跨平台同时查 IPv4 + IPv6（无 IPv6 或 IPv4 超时时 3 秒自动切换；Win PowerShell 把 curl 改为 curl.exe）
curl -4 -s -m 3 test.cqcet.vip -: -6 -s -m 3 test.cqcet.vip

# 终端 AI 与流媒体地区解锁检测（支持 -M 4 / -M 6 / -A / -S；14 AI/开发 + 6 流媒体）
bash <(curl -Ls https://www.cqcet.vip/check.sh)

# 终端精准 NAT1–NAT4 检测（原生 UDP STUN RFC 3489，免 Root）
bash <(curl -Ls https://www.cqcet.vip/nat.sh)

# 干跑测试每日免费 IPv4 黑名单分片编译
python3 scripts/sync_ip_lists.py --dry-run

# 新增或删除 content/<分类>/<年份>/<月份>/<slug>/ 文章与配图后，重建实用教程目录索引
python3 scripts/build_tutorials.py
```

> **可选增强（均免费、免绑卡）**：将 [cloudflare-worker/worker.js](./cloudflare-worker/worker.js) 部署到 Cloudflare Worker（提供 `/api/health`、`/api/ip`、`/api/ip-geo`、`/api/myip`、`/api/status`、`/api/ip-quality`、`/api/turnstile-*`、`/api/dig`、`/api/rdap`、`/api/https-check` 与 `test.cqcet.vip/*` 路由，并默认开启同域 CORS 白名单防刷）。绑定免费 Workers KV（`IP_LIST_KV`）并配置 GitHub Secrets（`CF_ACCOUNT_ID` / `CF_KV_NAMESPACE_ID` / `CF_KV_API_TOKEN`）即可启用每日黑名单同步与 `/24` C 段热力图；配置 `TURNSTILE_SITEKEY` + 加密 Secret `TURNSTILE_SECRET` 即可启用 Cloudflare 人机验证实测。

## 来源与致谢

- 早期导航历史来源：[byrwiki/byrwiki](https://github.com/byrwiki/byrwiki)（旧版校园导航基于该项目构建，历史提交保留于 `6a9fbf7`）
- IP 与 AI 环境风控思路参考：[CleanIP](https://cleanip.io/)
- 终端解锁脚本思路参考：[lmc999/RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck)
- IPv6 支持标识与检测参考：[柠檬味 nipw.cn](https://nipw.cn/doc/server/ipv6_sign)
- 公开检测接口、深度入口与状态源：`ip-api.com`、`ipwho.is`、`ipify`、`ident.me`、`icanhazip.com`、`yinghualuo.cn`、`ddnspod.com`、`wsmdn.top`、`surfsharkdns.com`、`scamalytics.com`、`bgp.he.net`、`whoer.net`、`ping0.cc` 及各 AI 平台官方状态接口

## 开源协议

本项目采用 [MIT License](./LICENSE) 开源（`Copyright (c) 2026 ZhouZong97`）。
