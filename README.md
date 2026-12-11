# AI Radar · 科技风 AI 导航 · 双栈 IPv4/IPv6 与环境检测

本项目已由原 **重电人导航（`www.cqcet.vip`，2017–2022）** 静态校园导航页全面重构为新一代科技风 **AI Radar** —— 集 **AI 网站导航、IPv4/IPv6 双栈出口诊断、浏览器环境防泄漏自查、AI 服务官方状态监控与终端解锁脚本** 于一体的零构建纯静态控制台（直接兼容 GitHub Pages `master` 根目录部署）。

---

## 一、从旧版到新版的演进对比

> **旧版存档说明**：原有「重电人导航」全部静态源码与历史记录完整保留在 Git 提交 [`6a9fbf7`](../../commit/6a9fbf7) 中，随时可通过 `git checkout 6a9fbf7` 回溯查看。本次重构原样保留了 [CNAME](./CNAME)（`www.cqcet.vip`）与 [LICENSE](./LICENSE)。

| 对比维度 | 旧版（重电人导航，2017–2022） | 新版（AI Radar，当前） |
| :--- | :--- | :--- |
| **核心定位** | 校园网址导航与个人静态主页 | AI 导航 + IPv4/IPv6 双栈与 AI 访问环境风控雷达 |
| **前端架构** | Bootstrap / jQuery / Materialize 静态页面 | 零依赖原生 HTML5 + CSS3 + ES Modules（零构建即部署） |
| **视觉与主题** | 固定背景大图与传统列表布局 | 科技风网格 + 玻璃拟态；支持「**自动（按浏览器时间）/ 浅色 / 黑夜**」三态切换 |
| **页面交互** | 单页滚动 / 多 HTML 跳转 | 顶部导航栏单页内无缝切换独立视图（`#/ip`、`#/status`、`#/nav`、`#/tutorials`、`#/cli`） |
| **网络与 IP 检测** | 无 | IPv4/IPv6 双栈出口、境内 IPv4/IPv6 分流对照、WebRTC 多地址地区、时区与语言自查 |
| **AI 状态与测速** | 无 | 9 大平台官方状态 + 24小时/60分钟时间轴 + 浏览器 3 次连续采样平均 RTT 延迟 |
| **导航与教程** | 固定校园链接 | 27 个精选 AI 站点（搜索 + 分类 + 直连/海外筛选）+ 左侧可折叠分类教程文档 |
| **终端工具** | 无 | 内置免 Root Bash 解锁检测脚本 `check.sh`（参考 `RegionRestrictionCheck`） |

---

## 二、当前核心功能

### 1. 顶部多页面视图 & 时间自适应科技风主题
* **多视图切换**：顶部导航点击即切换对应独立视图，不跳新窗口、不长页面滚到底。
* **智能主题切换**：默认 `自动` 模式按浏览器本地时间切换（`06:00 - 18:59` 浅色模式，`19:00 - 05:59` 黑夜模式），随时可通过右上角按钮手动锁定「浅色 / 黑夜 / 自动」并持久化在 `localStorage`。

### 2. IPv4 / IPv6 双栈出口与 AI 环境风控自检（`#/ip`）
* **双栈出口识别**：分别探测当前 IPv4 与 IPv6 出口地址、中文归属地（`ip-api.com` + 10 分钟缓存，HTTPS 下自动支持同域 Worker 代理或 `ipwho.is` 降级）、ASN/运营商、网络类型（住宅 / 机房 / 移动 / 代理）与出口时区。
* **温和 IPv6 双栈提醒**：当 IPv4 与 IPv6 归属国家不一致时给出温和提醒，避免因双栈路由差异导致部分海外 AI 站点被拦截。
* **国内直连对照（境内 IPv4 + 境内 IPv6）**：同时探测境内 IPv4 与境内 IPv6 直连出口并比对主力出口，直观判断分流是否生效。
* **浏览器环境与 WebRTC 多地址探测**：核对浏览器时区、语言与出口是否一致，并解析 WebRTC ICE 探测到的所有公网/局域网候选 IP 及其归属地。
* **AI 环境可用度评分（0–100）**：结合地区合规、双栈一致性、IP 类型、时区与 WebRTC 综合打分，并给出 ChatGPT / Gemini / Claude 可用状态提示。

### 3. AI 官方状态监控与 3 次平均 RTT 测速（`#/status`）
* 严格按 **OpenAI → Gemini → Claude → Grok → GitHub → Cloudflare → Qwen → DeepSeek → Kimi** 顺序展示。
* **官方服务运行状态**：仅读取官方公开状态与故障历史接口（不以本地 ping 冒充官方状态），支持切换 **24小时 / 60分钟** 故障时间轴。
* **3 次平均 RTT 测速**：在浏览器端对 9 大目标站点连续采样 3 次计算算术平均往返耗时（ms），并列出每次采样明细。

### 4. AI 网站导航 & 可折叠教程文档（`#/nav` & `#/tutorials`）
* **AI 导航**：内置 27 个常用 AI 对话、编程、图像视频、模型 API 与 IP 工具站点，支持关键词实时搜索以及「国内直连 / 需海外网络」筛选。
* **实用小教程**：采用左侧可折叠分类目录 + 右侧正文阅读排版，默认展示「本网站说明」，涵盖 IPv6 排查、住宅 vs 机房 IP、WebRTC 防泄漏、`check.sh` 与 Cloudflare 配置说明。

### 5. 终端一键检测脚本（`#/cli`）
* 参考 [RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) 编写的轻量免 Root Bash 脚本 [check.sh](./check.sh)，补充浏览器跨域限制无法直接探测的站点地区响应检测。

---

## 三、目录结构

```text
.
├── CNAME                        # GitHub Pages 自定义域名配置 (www.cqcet.vip)
├── LICENSE                      # 开源协议
├── README.md                    # 项目说明文档
├── check.sh                     # 终端一键双栈 IP 与 AI 解锁检测脚本
├── favicon.svg                  # 站点 SVG 图标
├── index.html                   # 单页多视图主入口（内联防闪烁主题脚本）
├── assets/
│   ├── css/
│   │   └── style.css            # 科技风暗/亮双主题样式与响应式布局
│   └── js/
│       ├── app.js               # Hash 路由控制、复制与模块初始化
│       ├── config.js            # 全局配置、同域 API 路径与工具函数
│       ├── theme.js             # 按时间自动切换与手动三态主题控制器
│       ├── ip-check.js          # IPv4/IPv6、境内直连、WebRTC 多地址与评分引擎
│       ├── ai-status.js         # 官方状态时间轴与 3 次平均 RTT 测速
│       ├── nav.js               # AI 网站导航筛选与渲染
│       └── tutorials.js         # 左侧可折叠目录与教程正文渲染
├── data/
│   ├── ai-sites.json            # AI 网站导航数据源
│   └── tutorials.json           # 网站说明与实用教程数据源
└── cloudflare-worker/
    ├── worker.js                # 可选同域 Worker（/api/ip、/api/ip-geo、/api/status）
    └── wrangler.toml            # Wrangler 配置说明
```

---

## 四、本地预览与终端脚本用法

### 本地启动预览

```bash
python3 -m http.server 8765 --bind 127.0.0.1
```

浏览器打开 `http://127.0.0.1:8765` 即可使用（无需任何 Node 构建步骤）。

### 终端运行 `check.sh`

```bash
# 全量检测（IPv4 + IPv6 + AI 平台）
bash <(curl -Ls https://zhouzong97.github.io/check.sh)

# 仅检测 IPv4
bash <(curl -Ls https://zhouzong97.github.io/check.sh) -M 4

# 仅检测 IPv6
bash <(curl -Ls https://zhouzong97.github.io/check.sh) -M 6
```

---

## 五、可选进阶：Cloudflare 同域 Worker 与统计

1. **同域路由挂载 Worker（零地址/密钥暴露）**
   * 前端仅静默探测相对路径 `/api/ip`、`/api/ip-geo` 与 `/api/status`，源码中不写死任何外部 Worker 地址或 API Key。
   * 在 Cloudflare Workers 控制台使用「从 Hello World! 开始」粘贴 [cloudflare-worker/worker.js](./cloudflare-worker/worker.js) 部署后，于 **设置 → 域和路由** 绑定 `www.cqcet.vip/api/*` 路由，即可在 HTTPS 下为 `ip-api.com` 提供服务端代理缓存、展示 Cloudflare 边缘节点信息（colo/ASN/TLS）并同步阿里云 Qwen 官方历史事件；若未绑定，前端自动降级为纯静态模式。
   * 第三方风控密钥（`PROXYCHECK_KEY`、`ABUSEIPDB_KEY`、`IPINFO_TOKEN`）为纯可选项，仅需在需要时放入 Cloudflare Worker 加密机密（Secrets），不填不影响任何功能。
2. **Cloudflare Web Analytics**
   * 当域名通过 Cloudflare 代理访问时，直接在 Cloudflare 后台 **Analytics & Logs → Web Analytics** 开启自动注入即可统计真实访问数据，无需在仓库中添加第三方脚本。
