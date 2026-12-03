# 影子 AI 发现（F43）

管控的前提是先知道全网有几个 Agent。终端盘点（F23）只盘已受管、主动心跳的
Agent；装了但没接入网关的「野生」Agent 是企业 IT 的普遍盲区。本功能让
ag-guard 在心跳里顺带上报「本机检出的 Agent 迹象」，平台据此给出「未受管
Agent」视图，管理员看到之后引导接入（下发用户包 / 发起开通）。

## 证据模型：只盘 Agent，不盘别的软件

检出只认特征库里的已知 Agent，不做全机软件盘点。证据分三类，借鉴
osquery 的软件盘点表（见下「借鉴来源」）：

| 证据 | 含义 | 例子 |
|---|---|---|
| `install` | 安装路径或状态目录存在 | `/Applications/WorkBuddy.app`、`~/.claude` |
| `process` | 同名进程正在运行 | 进程名 `codex` |
| `install+process` | 两者都有 | 已安装且正在运行 |

状态目录是强证据：它表示 Agent 实际跑起来过，不只是磁盘上有个二进制。
检出的是「装没装、在不在跑」，不是「怎么用的」——不读提示词、不读文件
内容、不看网络流量。

## 特征库（v1，切片 1）

特征库在 `internal/shadow` 的 `DefaultSignatures()` 里，是数据不是代码。
每条路径都按下表来源核实过才入库；核实不了的路径不加，错过的只是漏检
（见「诚实边界」）。

| Agent | 安装 / 状态目录 | 进程名 | 路径来源 |
|---|---|---|---|
| DSH | macOS：`/Applications/DSH Desktop.app`、`/Applications/dsh-desktop.app`、`~/Applications/…`；Linux：`~/.local/bin/dsh`、`/usr/local/bin/dsh`；Windows：`%LOCALAPPDATA%\ai.deepseek.dsh.desktop`；各平台：`~/.dsh` | `dsh`、`dsh-desktop`、`DSH Desktop` | dsh-desktop 安装文档（dsh-desktop.cc.cd/en/docs/install/）、DeepSeek Harness macOS 打包文章（`~/.dsh` 首启种子目录） |
| Claude Code | `~/.local/bin/claude`、`/usr/local/bin/claude`、`~/.claude`、`~/.claude.json` | `claude` | osquery 检出文章（arthur.ai）：CLI 经 npm 安装、状态目录是强证据；`~/.claude` 为 Claude Code 的状态目录 |
| Codex | `~/.local/bin/codex`、`/usr/local/bin/codex`、`~/.codex` | `codex` | 同上：CLI 经 npm 安装、状态目录 `~/.codex` |
| WorkBuddy | macOS：`/Applications/WorkBuddy.app`、`~/Applications/WorkBuddy.app`、`~/WorkBuddy`（工作区目录）；Windows：`%LOCALAPPDATA%\Programs\WorkBuddy`、`~/workbuddy` | `WorkBuddy`、`workbuddy` | WorkBuddy 安装指南（neohoy.github.io/workbuddybook，腾讯云 Techpedia）：macOS 拖入 Applications、Windows 用户级安装路径 |

版本：只有 macOS `.app` 包能从 `Contents/Info.plist` 的
`CFBundleShortVersionString` 读到版本；CLI 类 Agent 不执行被检二进制去问
版本（执行陌生二进制是更大的信任动作），版本留空表示未知。存在是信号，
版本是附赠。

## 数据流

1. **端侧扫描**（`internal/shadow.Scan`）：ag-guard 每次心跳时扫一次。
   只做 `stat` + 读本机进程表（Linux 读 `/proc`、macOS 调 `ps`、Windows
   调 `tasklist`，均 5 秒超时、失败即空表）；扫描失败不影响心跳。
2. **心跳上报**（`terminal.Heartbeat.Shadow`，上限 32 条）：只报类型、版本、
   证据种类，不报路径、不报用户名、不报扫描碰到的任何其他内容。
3. **服务端存储**（`terminal.Terminal.ShadowAgents`）：每次心跳整体替换
   （归一化：按 Agent ID 去重、取最强证据、按 ID 排序）。卸载即消失，
   不留僵尸记录。
4. **未受管判定**：某检出是「未受管」的，当且仅当同一用户没有任何
   `AgentType` 等于该 Agent ID 的终端记录。受管 Agent 自身的检出天然不
   入选；某 Agent 一旦接入（建了终端记录），立刻从未受管视图消失。
5. **发现审计与告警**：某台终端首次出现某未受管检出时，记一条
   `shadow_agent_detected` 审计事件（只含类型、版本、证据）；重复上报不
   重记。只记首次发现，不给心跳本身记审计（否则审计会被心跳淹没）。
   该事件进 F5 Webhook（`alert.FromEvent`：warning「发现未受管 Agent
   （影子 AI）」）。
6. **未受管视图**（`GET /api/shadow-agents`，仅管理员）：按类型 / 部门
   聚合的行 + `by_agent` 计数；支持 `agent_id`、`department` 过滤；
   管理台「未受管 Agent」页（切片 2）在同一接口上加了误报标记与
   引导接入（见下）。

## 切片 2（2026-12-01）：管理台页面 + 误报标记 + 引导接入 + 告警

- **页面**：管理台「未受管 Agent」页（导航「接入与身份」组，高级设置
  内，仅 admin/security 可见）：按类型计数 chips、Agent / 部门筛选、
  未受管清单（用户 / 部门 / Agent / 版本 / 证据 / 所在终端 / 最近发现）
  与「已标为误报」表（标记者 / 标记时间 / 原因 / 检出中·已卸载状态）。
- **误报标记**：`POST /api/shadow-agents/dismiss`（仅管理员）：按
  （终端，Agent）存一条 `store.ShadowDismissal`（快照：用户名 / 部门 /
  Agent 名 + 标记者 / 时间 / 原因 ≤200 字），行即从未受管清单消失；
  标记是持久的——该 Agent 卸载后重装也不会再次出现，直到恢复。
  `POST /api/shadow-agents/restore` 恢复；两动作各记一条审计事件
  （`shadow_agent_dismissed` / `shadow_agent_restored`，Detail 只含
  类型与名称，不含原因原文）。误报原因只存于标记记录本身，不进审计
  明细。已标为误报的行仍在 `GET` 响应的 `dismissed` 数组里列出
  （`live` 表示该 Agent 此刻是否仍在终端上），随时可恢复；重复标记
  是幂等的（`already=true`，不重复审计）。
- **引导接入**：①「发起开通」不开通码——设备码只能由员工端 `ag-setup`
  自己生成（10 分钟有效，无人轮询的码会白白过期），页面改为展示
  一条可直接发给员工的命令（`ag-setup -server <当前网关地址> -agent
  <检出类型> -tier managed`）并给出去「设备接入」页批准的入口；
  ②「下发用户包」：该 Agent 已有已校验的用户包时直接下载，否则跳
  到「安装包分发」页并预填 Agent 类型、请管理员生成（生成要网关地址
  与策略输入，检出本身给不出）。
- **告警接入**：首次发现事件进 F5 Webhook（见上数据流第 5 步）；
  标记与恢复不告警。

## 切片 2 未做的事

- 无。F43 验收至此全部达成，标记 `done`；队列下一位为 F44。

## 诚实边界（明说）

- 基于特征的检出必然有漏检：改名、便携版（解压即用、无固定路径）、网页
  版 AI 工具不在检出范围。产品口径是「发现主流桌面 Agent」，不承诺全
  覆盖；网页端 AI 使用归网络侧管理手段。
- 进程名可伪造、安装路径可改名：检出是待核查的线索，不是定罪。管理员
  在视图里看到的是「某台机器上有某 Agent 的迹象」，核实与处置走人工
  流程（切片 2 的误报标记即为此而设）。
- 特征库会过期：厂商改名、换包名、换状态目录时，旧特征失效、新特征要
  补。库随 sidecar 版本走，更新即发版；文档里的「来源」列是每次补库时
  核对的依据。
- 检出不等于使用：机器上装了 Agent 不代表员工正在用它处理公司数据；
  「用没用、用来干什么」是网关审计与 F23 盘点回答的问题，不是本功能
  的问题。

## 借鉴来源

- osquery 软件盘点表（`apps` / `programs` / `deb_packages` /
  `rpm_packages` / `npm_packages` / `homebrew_packages`、文件表与进程表）：
  证据分五类（安装应用、包管理器记录、编辑器与浏览器扩展、状态目录、
  运行进程）的模型；Fleet 的心跳上报 + 服务端聚合形态与 F23 同源。
- arthur.ai《Can osquery Detect AI Agents? Tables and Queries》
  （2026-11）：AI 编码 Agent 的检出方法与标识符目录（`ai-detection-spec`，
  每条标识符均在 CI 里对真实安装验证过）；「状态目录是强证据」「未加
  作用域的 npm 包名会误报，要用带作用域的包名 + 第二信号佐证」两条教训
  直接进了本实现（只认状态目录与二进制路径，不认裸包名）。
- DSH Desktop 与 WorkBuddy 的官方安装文档（见特征库表）：每条路径的
  一手来源，未核实的不入库。
