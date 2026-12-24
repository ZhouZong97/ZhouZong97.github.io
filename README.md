# AI Radar · AI 导航与双栈网络自检站

本站已由 2017–2022 年的旧版「重电人导航（`www.cqcet.vip`）」重构为新一代 **AI Radar** —— 集 **AI 网站导航、隐私优先的 IPv4/IPv6 双栈出口与环境自检、AI 官方状态监控及终端检测工具** 于一体的纯静态网站，无需后端或构建流程，直接托管即可使用（旧版完整源码仍保留在历史提交 [`6a9fbf7`](../../commit/6a9fbf7) 中，可通过 `git checkout 6a9fbf7` 回溯）。

## 解决了什么问题

- **分不清为什么打不开海外 AI**：一次性把 IPv4 / IPv6 出口地区、IP 类型（住宅 / 机房）、国内直连分流对照、DNS 泄露、浏览器时区/语言/WebRTC 与各家官方故障状态摆在同一页，快速定位是本地代理漏了 IPv6、DNS 走偏、浏览器环境暴露，还是官方服务器本身在故障。
- **打开网页不想暴露真实 IP**：所有 IP、WebRTC、多源对照及 DNS 泄露探测均**默认不自动执行**，需手动点击触发；同时提供一键模糊开关方便截图分享。
- **AI 常用入口分散难找**：把常用对话、编程、绘图视频、模型 API 与诊断工具集中收纳，支持按「国内直连 / 需海外网络」筛选直达。
- **终端查 IP 和测解锁缺少顺手工具**：既支持裸域名 `curl test.cqcet.vip` 一行返回纯文本中文 IP 与归属地，也内置免 Root 的 `check.sh` 地区解锁脚本。

## 能做什么

- **多视图切换与自动换肤**：顶部支持 `IP 双栈检测`、`状态监控`、`AI 导航`、`实用教程`、`终端脚本` 五个模块无缝切换；默认按本地时间（`06:00–18:59` 浅色 / `19:00–05:59` 黑夜）自动切换主题，也支持手动锁定。
- **隐私优先的双栈 IP 与环境自检（`#/ip`）**：默认不自动获取或展示任何 IP，需手动点击触发；顶部提供「隐藏所有 IP / 隐藏境内信息」截图模糊开关；整齐 6 宫格展示 AI 环境评分、海外 IPv4 / IPv6、境内直连 IPv4 / IPv6、浏览器环境与 WebRTC 多地址探测（已过滤 `0.0.0.0` / `::` 占位符）及 Cloudflare 边缘风控信息。
- **本地设备与浏览器面板**：页面打开即纯本地读取（不暴露 IP），展示操作系统、浏览器、语言、本地时区、屏幕、网络类型及在线 / 安全上下文 / Cookie / 请勿追踪状态。
- **中美双栈多源测速、DNS 泄露与终端视图**：内置 2 个中国源（樱花落、DDNSPod）+ 2 个美国/海外源（Cloudflare、ident.me）各自并发测 IPv4 + IPv6 归属地与耗时；支持随机子域名 DNS 泄露检测、全中文终端汇总视图（可一键复制），以及一键跳转 Scamalytics / BGP Toolkit / Whoer / Ping0.cc 深度检测。
- **AI 官方状态与分区域连通测速（`#/status`）**：按 `OpenAI → Claude → Gemini → Grok → Muse → GitHub → Cloudflare → Qwen → DeepSeek → Kimi` 顺序展示官方状态与 24 小时 / 60 分钟时间轴（其中 Muse / DeepSeek / Qwen 受限于官方未开放公共历史 JSON 或跨域/超时策略，展示实时可达性或官网直达），右侧按「中国大陆（境内）/ 海外（境外）」分组实测 3 次平均 RTT（含 Muse），两侧均支持即时搜索过滤。
- **AI 网站导航与实用教程（`#/nav`、`#/tutorials`）**：收录 28 个常用站点（含 Muse，支持搜索与直连/海外筛选）及左侧默认折叠的实用教程与 AI 安全专栏。
- **终端一行查 IP 与解锁脚本（`#/cli`）**：支持直接运行 `curl test.cqcet.vip`（及 `-4` / `-6` / `-:` 双栈查询）返回纯文本中文 IP 与归属地，并内置免 Root 的 [check.sh](./check.sh) 地区解锁脚本（支持 `-M 4` / `-M 6`）。

## 部署与使用

```bash
# 本地预览（任意静态服务器即可）
python3 -m http.server 8765 --bind 127.0.0.1

# 终端一行查 IP 与中文归属地（无需安装任何脚本）
curl test.cqcet.vip

# 跨平台同时查 IPv4 + IPv6（无 IPv6 时 2 秒超时仅显示 IPv4；Win PowerShell 把 curl 改为 curl.exe）
curl -4 -s test.cqcet.vip -: -6 -s -m 2 test.cqcet.vip

# 终端 AI 地区解锁检测（支持 -M 4 / -M 6）
bash <(curl -Ls https://zhouzong97.github.io/check.sh)

# 新增或删除 content/<分类>/<年份>/<月份>/<slug>/ 文章与配图后，重建实用教程目录索引
python3 scripts/build_tutorials.py
```

> **可选增强**：如需在 HTTPS 下代理地理位置查询、查看边缘节点归属与连接详情、提供 `/api/myip` 或绑定 `test.cqcet.vip/*` 裸域名测速，可将 [cloudflare-worker/worker.js](./cloudflare-worker/worker.js) 部署到 Cloudflare Worker（提供 `/api/ip`、`/api/ip-geo`、`/api/myip`、`/api/status` 与 `test.cqcet.vip/*` 路由）；若为 `test.cqcet.vip` 保留明文 HTTP，可配合 Redirect Rule `(not ssl) and (http.host ne "test.cqcet.vip")` 保持其余子域名强制 HTTPS。

## 来源与致谢

- 早期导航历史来源：[byrwiki/byrwiki](https://github.com/byrwiki/byrwiki)（旧版校园导航基于该项目构建，历史提交保留于 `6a9fbf7`）
- IP 与 AI 环境风控思路参考：[CleanIP](https://cleanip.io/)
- 终端解锁脚本思路参考：[lmc999/RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck)
- IPv6 支持标识与检测参考：[柠檬味 nipw.cn](https://nipw.cn/doc/server/ipv6_sign)
- 公开检测接口、深度入口与状态源：`ip-api.com`、`ipwho.is`、`ipify`、`ident.me`、`icanhazip.com`、`yinghualuo.cn`、`ddnspod.com`、`wsmdn.top`、`surfsharkdns.com`、`scamalytics.com`、`bgp.he.net`、`whoer.net`、`ping0.cc` 及各 AI 平台官方状态接口

## 开源协议

本项目采用 [MIT License](./LICENSE) 开源（`Copyright (c) 2026 ZhouZong97`）。
