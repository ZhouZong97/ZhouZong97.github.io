# AI Radar · AI 导航与双栈网络自检站

本站已由 2017–2022 年的旧版「重电人导航（`www.cqcet.vip`）」重构为新一代 **AI Radar** —— 集 **AI 网站导航、IPv4/IPv6 双栈出口与环境自检、AI 官方状态监控及终端解锁脚本** 于一体的纯静态网站，无需后端或构建流程，直接托管即可使用（旧版完整源码仍保留在历史提交 [`6a9fbf7`](../../commit/6a9fbf7) 中，可通过 `git checkout 6a9fbf7` 回溯）。

## 解决了什么问题

- **分不清为什么打不开海外 AI**：一次性把 IPv4 / IPv6 出口地区、IP 类型（住宅 / 机房）、国内分流对照、浏览器时区/语言/WebRTC 与各家官方故障状态摆在同一页，快速定位是本地代理漏了 IPv6、浏览器环境暴露，还是官方服务器本身在故障。
- **AI 常用入口分散难找**：把常用对话、编程、绘图视频、模型 API 与诊断工具集中收纳，支持按「国内直连 / 需海外网络」筛选直达。
- **网页受限无法测真实地区解锁**：配套提供终端一键脚本，弥补浏览器无法直接探测目标平台地区解锁限制的盲区。

## 能做什么

- **多视图切换与自动换肤**：顶部支持 `IP 双栈检测`、`状态监控`、`AI 导航`、`实用教程`、`终端脚本` 五个模块无缝切换；默认按本地时间（`06:00–18:59` 浅色 / `19:00–05:59` 黑夜）自动切换主题，也支持手动锁定。
- **双栈 IP 与浏览器环境自检**：探测 IPv4 / IPv6 出口及中文归属地、境内直连对照、浏览器时区与语言一致性、WebRTC 暴露地址，并给出 0–100 综合环境评分。
- **AI 官方状态与连通测速**：按 OpenAI → Gemini → Claude → Grok → GitHub → Cloudflare → Qwen → DeepSeek → Kimi 顺序直读官方状态与 24 小时 / 60 分钟时间轴，并在本机实测 3 次平均响应延迟（RTT）。
- **AI 网站导航与实用教程**：收录精选站点（支持搜索、分类与直连/海外筛选）及左侧可折叠的实用教程栏目。
- **终端一键检测脚本**：内置免 Root 的 [check.sh](./check.sh) 脚本，支持只测 IPv4（`-M 4`）或 IPv6（`-M 6`）。

## 部署与使用

```bash
# 本地预览（任意静态服务器即可）
python3 -m http.server 8765 --bind 127.0.0.1

# 终端一键检测（支持 -M 4 / -M 6）
bash <(curl -Ls https://zhouzong97.github.io/check.sh)
```

> **可选增强**：如需在 HTTPS 下进一步代理地理位置查询、查看边缘节点归属与连接详情，可把 [cloudflare-worker/worker.js](./cloudflare-worker/worker.js) 部署到 Cloudflare Worker 并绑定路由 `www.cqcet.vip/api/*`；开启 Cloudflare 代理后也可在后台启用访客统计。

## 来源与致谢

- 早期导航历史来源：[byrwiki/byrwiki](https://github.com/byrwiki/byrwiki)（旧版校园导航基于该项目构建，历史提交保留于 `6a9fbf7`）
- IP 与 AI 环境风控思路参考：[CleanIP](https://cleanip.io/)
- 终端解锁脚本思路参考：[lmc999/RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck)
- IPv6 支持标识与检测参考：[柠檬味 nipw.cn](https://nipw.cn/doc/server/ipv6_sign)
- 公开检测接口与状态源：`ip-api.com`、`ipwho.is`、`ipify`、`ident.me`、`wsmdn.top`、`ipip.net` 及各 AI 平台官方状态接口

## 开源协议

本项目采用 [MIT License](./LICENSE) 开源（`Copyright (c) 2026 ZhouZong97`）。
