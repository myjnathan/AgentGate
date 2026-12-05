# 网络出口白名单（F45）

受管 Agent 栈只允许拨打白名单内的端点。管理员维护一份手动清单，渠道的模型端点自动并入生效清单；ag-guard 在本机自检网关地址是否在名单内，不在即本地拒发；服务端按终端心跳上报的模型端点判定漂移并告警。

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
5. 告警：`terminal_egress_drift`（warning，标题「终端出口端点不在白名单（可能绕过网关直连模型）」）。为避免与 `terminal_drift` 重复告警，专用事件只在终端已因其他原因漂移时才发；清除时记 `terminal_egress_remediated`，不告警。

## 切片 1（2026-12-04）：策略对象 + 判定引擎 + 快照下发 + 端侧自检拒发 + 服务端心跳判定 + 管理台页

- 新包 `internal/egress`：`Entry`（kind/value/tier/source/note）、`Policy`（Enabled/Entries/UpdatedAt/UpdatedBy，上限 128 条）、域名与 CIDR 匹配、`ChannelHosts`（从渠道 BaseURL 派生）、`EffectiveEntries`（手动 + 渠道派生去重）、`EvaluateEndpoint`（解析端点 URL → host/allowed/judged）。
- 存储：`State.EgressPolicy`，新状态默认启用；`PolicyOrDefault` 兼容旧快照。
- 终端快照：`PolicySnapshot` 增 `Egress []egress.Entry` + `EgressEnabled bool`，`WithEgress` 重算版本号。
- API：`GET/PUT /api/egress`（仅 admin），写操作审计 `egress_policy_updated`（只记条数，不记内容）。
- 心跳：服务端重判 `config.model_endpoint`，回退到 sidecar 自报（无端点时），无证据不判定；漂移原因与主机存入终端记录，专用告警事件按上述规则触发。
- sidecar：快照加载/刷新时自检，离线走缓存策略（缓存里有名单即按缓存执行）；心跳上报自检结果。
- 管理台：新增「网络出口」页（启用开关、一键添加当前网关地址、手动条目增删、生效清单表含来源列），终端清单的漂移格出现出口 pill。

## 切片 1 未做的事（后续切片）

- 心跳连接摘要上报（F45 验收第三条「名单外端点连接摘要命中即降级」中的摘要部分）：本切片只判定心跳上报的 `model_endpoint`，不汇总实际连接。
- 降级处置：本切片只记漂移 + 告警，不自动降级终端等级（与 F40 配置基线的处置梯度联动，待后续切片定）。
- 渠道派生条目的等级分档：渠道主机目前对全部等级生效，不按渠道 `max_data_level` 区分。

## 诚实边界（明说）

- 无内核级流量拦截：有管理员权限的员工改 hosts、或用另一条网络通道直连模型，可以绕过本机制。定位是「受管体系内的配置锁定 + 违规可发现」，真正的强制出口管控须配合公司防火墙/代理。管理台提示文案与本页均明说这一点。
- 网关自己的地址不在渠道清单里：网关地址须管理员手动加一条（管理台有一键添加按钮，取的就是本管理台的地址）。忘记加会导致 sidecar 拒发全部聊天——这是 fail-closed 的设计，不是故障。
- 服务端判定依赖心跳上报的 `model_endpoint`：终端不上报（或上报为空）时服务端无法判定，只能依赖 sidecar 自报；一台完全不上报心跳的终端，服务端只能从「流量消失」间接察觉。
- 审计与告警只记端点主机名，不记路径、查询串与任何凭证。

## 借鉴来源

无直接对标实现：出口白名单是本项目 F38–F45 队列中「进程白名单 + 网络出口白名单 + 模型白名单三件套」的终端侧一环（2026-11-21 分析）。形态上与 F40 的配置基线共用同一套心跳判定与漂移模型（原因码 + 主机名 + 专用告警事件只在已漂移终端上触发，避免重复告警），与 F42 的快照版本失效规则共用同一条「加字段即改版本哈希、旧缓存重拉」的做法。
