# 网络出口白名单（F45）

受管 Agent 栈只允许拨打白名单内的端点。管理员维护一份手动清单，渠道的模型端点自动并入生效清单；ag-guard 在本机自检网关地址是否在名单内，不在即本地拒发；服务端按终端心跳上报的模型端点与实际连接摘要判定漂移并告警。

## 匹配规则

- 条目两种：`domain`（域名，含子域，不区分大小写、忽略末尾点与端口）与 `cidr`（IP 网段，v4/v6 均可）。
- 条目可限定适用等级：`managed` 只对受管终端生效，`byoa` 只对自带终端生效，空值对全部等级生效。
- 回环永远放行：`127.0.0.0/8`、`::1`、`localhost`——受管路径本来就走本机 sidecar/网关，不应被名单拦住。
- 策略关闭时不做任何判定（功能关闭，不是拒绝全部）；没有模型端点证据的心跳不做判定（旧版 sidecar 上报为空时不算漂移，沿用 F40 的规则）。

## 数据流

1. 管理员在管理台「网络出口」页维护手动条目（`GET/PUT /api/egress`，仅 admin；PUT 为部分更新，省略字段保持原值；`source:"channel"` 的条目拒绝写入——渠道派生条目从不落盘）。
2. 服务端把手动条目 + 已启用渠道的 BaseURL 主机合并为生效清单（手动优先去重），随策略快照下发给 sidecar（`GET /api/sidecar/policy` 返回 `egress` + `egress_enabled`；版本号哈希含这两项，旧缓存验签失败即重新拉取）。
3. sidecar 每次加载/刷新快照时自检本机网关地址：不在名单内时，`handleChatCompletions` 在转发前以 403 `egress_not_allowlisted` 拒发（计数 `Counters.EgressBlocked`，`/status` 可见 `EgressChecked/EgressOK/EgressHost`）。Dry-run 不豁免——Dry-run 管的是内容，不管目的地。
4. sidecar 每次心跳上报自检结果；服务端同时按心跳 `config.model_endpoint` 重新判定（服务端判定为准，覆盖旧版 sidecar）。不在名单内即记漂移（原因码 `egress_endpoint_not_allowlisted`，终端记录存 `EgressDrift` 主机名，从不含凭证），回到名单内即清除。
5. sidecar 每次心跳还上报连接摘要（切片 2）：本机实际拨打的端点——ag-guard 自己拨打的主机（来源 `guard`，精确域名）与本地连接表中属于已知 Agent 进程的建连端点（来源 `os`，原始 IP + 进程名）。服务端逐条按生效清单重判（权威裁决），违规端点进入终端记录的 `EgressConnDrift`（排序去重的主机/IP 清单）与同一原因码 `egress_endpoint_not_allowlisted`；摘要本身（含每条的裁决）也存在终端记录上，供管理台终端清单展示。
6. 告警：`terminal_egress_drift`（warning，标题「终端出口端点不在白名单（可能绕过网关直连模型）」）。为避免与 `terminal_drift` 重复告警，专用事件只在终端已因其他原因漂移时才发；清除时记 `terminal_egress_remediated`，不告警。连接摘要的告警只在**新出现**违规端点时触发一次（同一批违规端点重复上报不重复告警），事件明细里 `connections` 列出本次新出现的端点（逗号分隔）；首次漂移由 `terminal_drift` 事件覆盖（明细含 `egress_connections`），不重复发。

## 切片 1（2026-12-04）：策略对象 + 判定引擎 + 快照下发 + 端侧自检拒发 + 服务端心跳判定 + 管理台页

- 新包 `internal/egress`：`Entry`（kind/value/tier/source/note）、`Policy`（Enabled/Entries/UpdatedAt/UpdatedBy，上限 128 条）、域名与 CIDR 匹配、`ChannelHosts`（从渠道 BaseURL 派生）、`EffectiveEntries`（手动 + 渠道派生去重）、`EvaluateEndpoint`（解析端点 URL → host/allowed/judged）。
- 存储：`State.EgressPolicy`，新状态默认启用；`PolicyOrDefault` 兼容旧快照。
- 终端快照：`PolicySnapshot` 增 `Egress []egress.Entry` + `EgressEnabled bool`，`WithEgress` 重算版本号。
- API：`GET/PUT /api/egress`（仅 admin），写操作审计 `egress_policy_updated`（只记条数，不记内容）。
- 心跳：服务端重判 `config.model_endpoint`，回退到 sidecar 自报（无端点时），无证据不判定；漂移原因与主机存入终端记录，专用告警事件按上述规则触发。
- sidecar：快照加载/刷新时自检，离线走缓存策略（缓存里有名单即按缓存执行）；心跳上报自检结果。
- 管理台：新增「网络出口」页（启用开关、一键添加当前网关地址、手动条目增删、生效清单表含来源列），终端清单的漂移格出现出口 pill。

## 切片 2（2026-12-05）：心跳连接摘要上报

- 新包内 `internal/egress` 的连接摘要模型（`connections.go`）：`ConnectionSummary`（端点 + 进程名 + 命中数 + 来源 `guard`/`os` + 服务端裁决 `Allowed`）、上限 64 条/心跳、归一化（按端点+进程+来源去重并累加命中数、排序、截断）与服务端判定 `JudgeConnections`（逐条 `Check`，返回违规端点排序去重清单）。
- `guard` 来源：sidecar 的两个出站 HTTP 客户端共用一个带拨号记录的 Transport（由默认 Transport 克隆，代理与 TLS 设置不变）：每次拨号记主机名（去端口、归一化，拨号前记录——拒发或不可达的主机也算拨过）。心跳窗口内的拨号汇总随心跳上报，心跳成功后才清空（失败重报不丢，与 `dirReads` 同一模式）。
- `os` 来源：`ScanOSConnections`（Linux，`scan_linux.go`；非 Linux 为空实现，见诚实边界）：读 `/proc/net/tcp{,6}` 取已建立（state 01）的出站连接，经 `/proc/<pid>/fd` 的 `socket:[inode]` 归属到进程、读 `comm` 取进程名，只保留已知 Agent 进程（F43 影子特征库的进程名集合）的连接；回环、未指定地址、监听态、本 sidecar 自身的 socket 一律排除。摘要只有端点 IP + 进程名 + 命中数。
- 服务端：心跳 `egress_connections` 字段（`terminal.Heartbeat`），形状校验（上限 64、来源合法）；`internal/api/terminals.go` 在心跳处理中重判并存入终端记录（`EgressConnections` 含裁决、`EgressConnDrift` 违规清单），违规时沿用同一原因码进 `DriftReasons`；告警按上述「只在新出现时触发一次」规则；心跳响应回 `egress_conn_drift`。策略关闭时不判定、不存储（功能关闭，与切片 1 同口径）。
- 管理台：终端清单漂移格除 `egress: <端点>` 外，对摘要中每条违规连接再出一枚 pill（`egress: <端点> (<进程>)`，无进程时只显示端点）；出口页描述同步更新（中英双语）。

## 切片 3（2026-12-05）：降级处置（与 F40 处置梯度联动）

- 出口策略新增 `action` 字段（`observe` / `warn` / `downgrade` / `block_sensitive`，空值默认 `downgrade`，与 F40 的 `config_action` 默认值一致）：任一出口信号漂移（名单外模型端点或名单外连接摘要）即按该处置执行；干净心跳自动清除（与 F38 插件、F40 配置基线同一口径）。`GET/PUT /api/egress` 读写该字段（非法值 400、部分更新保留原值、响应总返回生效值）。
- 终端记录新增 `EgressAction`（`store.EgressActionFor` 供网关/MCP 每次调用时读取，与 `PluginActionFor`/`ConfigActionFor` 同款实时口径）；心跳响应回 `egress_action`。处置变迁审计：`terminal_egress_action`（含 action + 端点/连接），清除时沿用已有的 `terminal_egress_remediated` 事件（明细补 `previous_action`，不另发第二条清除事件——漂移与处置同时清除）；`terminal_egress_action` 本身不告警（首次漂移的告警已覆盖）。
- 执行面与 F38/F40 完全平行：网关把出口处置纳入生效等级计算（downgrade/block_sensitive 时按自带级处理），机密调用 403 理由码 `egress_policy`（与 `plugin_policy`/`config_baseline` 并列、可区分）；MCP 的 `tools/list` 与 `tools/call` 在 block_sensitive 时隐藏/拒绝知识工具，理由码 `egress_block_sensitive`。例外放行（F24）不豁免出口处置（与插件/配置处置一致）；Dry-run 不豁免（端侧自检拒发本就与 Dry-run 无关）。
- 管理台：出口页新增「违规处置」下拉（四档 + 梯度说明），终端清单漂移格显示当前处置（与 `config_action` 同款红字）；中英双语新增 6 键。

## 切片 1 未做的事（后续切片）

- 渠道派生条目的等级分档：渠道主机目前对全部等级生效，不按渠道 `max_data_level` 区分。

## 诚实边界（明说）

- 无内核级流量拦截：有管理员权限的员工改 hosts、或用另一条网络通道直连模型，可以绕过本机制。定位是「受管体系内的配置锁定 + 违规可发现」，真正的强制出口管控须配合公司防火墙/代理。管理台提示文案与本页均明说这一点。
- 网关自己的地址不在渠道清单里：网关地址须管理员手动加一条（管理台有一键添加按钮，取的就是本管理台的地址）。忘记加会导致 sidecar 拒发全部聊天——这是 fail-closed 的设计，不是故障。
- 服务端判定依赖心跳上报的 `model_endpoint`：终端不上报（或上报为空）时服务端无法判定，只能依赖 sidecar 自报；一台完全不上报心跳的终端，服务端只能从「流量消失」间接察觉。
- 连接摘要的判定口径：域名端点按域名条目判定、IP 端点只按 CIDR 条目判定——服务端不对原始 IP 做反向 DNS（PTR 不可靠，且查询本身会泄漏），所以一个已放行域名的 IP 直连仍会被标为违规，管理员按进程名自行判断。`guard` 来源的条目是精确域名，不受此限。
- OS 连接表扫描只在 Linux 实现（读 `/proc/net/tcp{,6}` + fd 归属）；macOS/Windows 本切片不扫描，只上报 `guard` 来源的拨号摘要。扫描只归属已知 Agent 进程（F43 特征库进程名）：其他软件（浏览器、`curl` 等）的直连不在摘要里，这是「只盘 Agent」的边界；改名或便携版 Agent 同样不在检出范围。
- 摘要是心跳窗口内的采样汇总（去重 + 计数），不是逐条连接日志；短暂的单次直连若发生在两次心跳之间且进程已退出，仍会被本窗口的扫描或拨号记录捕获一次，但无法保证逐条不漏。
- 审计与告警只记端点主机名，不记路径、查询串与任何凭证。

## 借鉴来源

无直接对标实现：出口白名单是本项目 F38–F45 队列中「进程白名单 + 网络出口白名单 + 模型白名单三件套」的终端侧一环（2026-11-21 分析）。形态上与 F40 的配置基线共用同一套心跳判定与漂移模型（原因码 + 主机名 + 专用告警事件只在已漂移终端上触发，避免重复告警），与 F42 的快照版本失效规则共用同一条「加字段即改版本哈希、旧缓存重拉」的做法。
