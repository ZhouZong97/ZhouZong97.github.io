# AI Radar · 科技风 AI 导航 & 双栈 IP 检测

本站已由 2017–2022 年的旧版「重电人导航（`www.cqcet.vip`）」重构为新一代科技风 **AI Radar** —— 集 **AI 网站导航、IPv4/IPv6 双栈出口与环境诊断、AI 官方状态监控及终端解锁脚本** 于一体的零构建纯静态站点（旧版完整源码仍保留在历史提交 [`6a9fbf7`](../../commit/6a9fbf7) 中，可通过 `git checkout 6a9fbf7` 回溯）。

## 核心功能

- **多视图顶部导航 & 时间自适应主题**：`#/ip`、`#/status`、`#/nav`、`#/tutorials`、`#/cli` 单页内无缝切换；默认按浏览器本地时间（`06:00–18:59` 浅色 / `19:00–05:59` 黑夜）自动切换，支持手动调整。
- **IPv4 / IPv6 双栈与 AI 环境自检**：探测 IPv4/IPv6 出口、中文归属地（`ip-api.com` + 10 分钟缓存，HTTPS 下自动支持同域代理或 `ipwho.is` 降级）、境内直连 IPv4/IPv6 分流对照、浏览器时区/语言、WebRTC 多地址地区与 0–100 综合评分。
- **AI 官方状态 & 3 次平均 RTT**：按 OpenAI → Gemini → Claude → Grok → GitHub → Cloudflare → Qwen → DeepSeek → Kimi 顺序直读官方状态与 24h/60m 时间轴，并在浏览器实测 3 次平均 RTT 延迟。
- **AI 导航 & 可折叠教程**：27 个精选站点（搜索 + 分类 + 直连/海外筛选），以及左侧可折叠分类目录文档（默认展示「本网站说明」）。
- **终端一键检测脚本**：内置免 Root Bash 脚本 [check.sh](./check.sh)，支持 `-M 4` / `-M 6`。

## 快速使用

```bash
# 本地预览
python3 -m http.server 8765 --bind 127.0.0.1

# 终端一键检测（支持 -M 4 / -M 6）
bash <(curl -Ls https://zhouzong97.github.io/check.sh)
```

> **可选 Cloudflare 增强**：在 Cloudflare Worker 部署 [cloudflare-worker/worker.js](./cloudflare-worker/worker.js) 并绑定路由 `www.cqcet.vip/api/*`，即可在 HTTPS 下代理 `ip-api.com`、查看边缘信息（colo/ASN/TLS）与同步阿里云状态历史；开启 Cloudflare 代理后可在后台直接启用 **Cloudflare Web Analytics**。

## 来源与致谢（References & Credits）

- 早期导航历史来源：[byrwiki/byrwiki](https://github.com/byrwiki/byrwiki)（旧版校园导航基于该项目构建，历史提交保留于 `6a9fbf7`）
- IP 与 AI 环境风控思路参考：[CleanIP](https://cleanip.io/)
- 终端解锁脚本思路参考：[lmc999/RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck)
- IPv6 支持标识与检测参考：[柠檬味 nipw.cn](https://nipw.cn/doc/server/ipv6_sign)
- 公开检测接口与状态源：`ip-api.com`、`ipwho.is`、`ipify`、`ident.me`、`wsmdn.top`、`ipip.net` 及各 AI 平台官方 Status 接口

## 开源协议（License）

本项目采用 [MIT License](./LICENSE) 开源（`Copyright (c) 2026 ZhouZong97`）。
