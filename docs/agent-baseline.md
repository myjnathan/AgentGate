# Agent 版本与配置基线（F40）

- 状态：切片 1 已落地（版本策略三件套）；切片 2 已落地（配置基线断言）。F40 至此全部完成。
- 归属：F38 管 Agent 装什么插件，本项管 Agent 母体本身——版本与关键配置的企业基线。
- 共用栈：F14 证明评估（`internal/attest`）+ 心跳漂移（`internal/terminal` / `POST /api/terminals/heartbeat`）+ 证明策略管理面（`GET/POST /api/attestation/policies`、管理台「Agent 证明」页）。

## 切片 1：版本策略三件套

策略仍是每 Agent 类型一条 `attest.Policy`，新增两个字段（旧策略缺字段时行为与之前完全一致）：

| 字段 | 语义 |
| --- | --- |
| `min_version`（已有） | 最低版本；低于即降级（无期限时） |
| `blocked_versions` | 禁用版本清单：精确版本号，已知漏洞版本；命中即降级，无论是否满足最低版本 |
| `min_version_deadline` | 最低版本强制期限（RFC 3339）：期限前低于最低版本只警告、不降级；到期后降级 |

判定（`attest.EvaluateAt`，`Evaluate` 以当前时间为准）：

1. 禁用版本：`CompareVersion(上报版本, 清单项) == 0` 即命中（`v1.2.0` 与 `1.2.0` 是同一版本）；原因码 `version_blocked`。
2. 低于最低版本：
   - 未设期限 → 原因码 `version_below_minimum`（旧行为）。
   - 已设期限且未到期 → 通过 + 警告码 `version_upgrade_due`（`Verdict.Warnings`，只伴随通过裁决）。
   - 已设期限且已到期 → 原因码 `version_upgrade_overdue`。
3. 低于最低版本且命中禁用版本时两个原因码并列；警告永不进入降级裁决（降级时警告无意义）。

执行点（与 F14 同一套评估，登录与心跳共用）：

- 登录：`deviceAttest` 返回完整裁决（含 `warnings`），批准时按裁决发令牌；`attest_submit` 审计明细含 `warnings`（只含原因码，不含版本号以外的任何值——版本号本身不是敏感值）。
- 心跳：`terminal.DriftReasons` 复用同一评估——禁用 / 超期版本进终端漂移（标红 + 告警，`terminal_drift` / `terminal_drift_cleared`）；`terminal.VersionWarnings` 取同一评估的警告，存于终端记录（`version_warnings`）、随心跳响应返回，管理台终端清单以琥珀色徽标显示；警告不漂移、不告警。
- 升级后自动恢复：心跳每次重评，版本合规后漂移与警告同时清空，无需管理员再点一次（与 F38 切片 2 的处置自动恢复同一口径）。

管理面：证明策略页新增「禁用版本」（逗号分隔）与「最低版本强制期限」（datetime-local）两栏；策略列表新增两列；中英双语同步。策略 upsert 的审计明细含 `blocked_versions` 与 `min_version_deadline`。

### 诚实边界

- 与 F14 同一条红线：本轮证明是软件自报证据，防误配置、给平台一个可审计的降级决定；不防有意伪造上报（硬件根证据见 F14 文档的未来工作）。
- 期限是管理员定的日历时间，不是 Agent 本地时间——判定用服务端时间；心跳与登录共用服务端时钟，Agent 改本地时间改不了裁决。
- 禁用版本是精确匹配，不含范围表达式（如 `>=1.2.0`）：范围语义留给插件策略的三元组版本约束，版本基线保持「点名」口径，管理员一眼能看清禁了哪几个版本。

## 切片 2（2026-12-01）：配置基线断言

以键值断言定义关键配置项期望值（`attest.Policy.ConfigAssertions`，`{key, op, value}`，op 为 `eq`（默认）/ `ne`）；ag-guard / 受管 Agent 只上报基线涉及的键（`Report.Config` / `Heartbeat.Config`，不全量上报），不符按项标漂移并按梯度处置（复用 F38 处置梯度口径）；旧版 Agent 不报配置明细时按「未验证」处理、不误判。

键注册表（`attest.KnownConfigKeys`，封闭注册表——写错的键会静默永不匹配，故只认注册表里的键，错键在策略保存时即 400）：

| 键 | 值形 | 常规断言 |
| --- | --- | --- |
| `audit_enabled` | bool | `eq true`（关审计等于自盲，平台收不到心跳） |
| `model_endpoint` | string | `eq <网关地址>`（Agent 被改指到公网模型即不符） |
| `im_remote_enabled` | bool | `eq false`（F34 已定：能碰加密文件的 Agent 不开 IM 远程通道） |

判定（`attest.EvaluateAt`，登录与心跳共用同一评估）：

1. 上报了值但不满足断言 → 失败键（`ConfigFailedKeys`，按键名排序）；处置（`Policy.ConfigAction`，空值默认 `downgrade`，与 F38 同一套梯度名）：`downgrade` / `block_sensitive` 时原因码 `config_assertion_failed`、登录降级；`observe` / `warn` 时登录不降级、原因仍记入批准时裁决（与 F38 插件合并同一口径，见 `auth.ApproveDeviceCode`），漂移与实时切断另行承载。
2. 未上报的键 → 未验证（`Verdict.Unverified`，按键名排序）： verdict 不变、永不降级；终端记录存 `ConfigUnverified`，管理台琥珀色徽标展示。
3. 失败键与未验证键可并存于同一裁决（部分上报：报了的判、没报的只记未验证）。

执行点（与 F14 同一套评估，登录与心跳共用）：

- 登录：`deviceAttest` 返回完整裁决（含 `unverified`），`attest_submit` 审计明细含 `config_failed_keys` / `config_unverified`（只含键名，永不含上报值）；批准时按 `ConfigAction` 决定是否降级发令牌。
- 心跳：失败键一个心跳周期内进 `terminal.DriftReasons`（原因码 `config_assertion_failed`，不论处置——F38 插件规则：只观察也标红告警），终端记录存 `ConfigDrift`（失败键）、`ConfigUnverified`（未验证键）、`ConfigAction`（当前处置）；合规心跳同时清空三者、自动恢复（与 F38 处置自动恢复同一口径）；处置变迁另记 `terminal_config_action` / `terminal_config_remediated` 审计事件（漂移本身不说明当前是哪一档）。
- 网关与 MCP：`store.ConfigActionFor` 与 `PluginActionFor` 平行——`downgrade` / `block_sensitive` 时生效等级按自带级处理（网关机密级调用 403 理由 `config_baseline`、MCP 知识工具列表隐藏 + 调用拒 `-32004`、审计理由 `config_block_sensitive`，与插件切断可区分）；`observe` / `warn` 不切断。`block_sensitive` 与插件处置互不掩盖（任一档生效即切断）。

上报方（只报基线键，不报全量配置）：

- ag-guard 心跳（`sidecar.ConfigDetails`）：`audit_enabled`（心跳是否开启）、`model_endpoint`（网关地址——sidecar 唯一出口）、`im_remote_enabled`（`false`——ag-guard 不开任何 IM 远程通道）。
- ag-setup 登录证明：只报 `model_endpoint`（即将写入的模型出口）；其余两键非 ag-setup 所知，留空读作未验证、不误判。

管理面：证明策略页新增「配置基线断言」（每行一条 `键 操作 值`，两段式默认 `eq`，格式不对前端即拦）与「配置不符处置」两栏；策略列表新增「配置基线断言」列（断言 + 处置）；终端清单漂移格新增失败键红徽标、未验证键琥珀徽标与当前处置；中英双语新增 4 键、613/613 零缺失。策略 upsert 的审计明细含 `config_assertion_keys`（键名）与 `config_action`。

### 诚实边界

- 与 F14 同一条红线：本轮证明是软件自报证据，防误配置、给平台一个可审计的降级决定；不防有意伪造上报（硬件根证据见 F14 文档的未来工作）。
- 断言只判「上报值等不等于期望值」：不校验值的真实性——Agent 谎报 `audit_enabled=true` 而实际关了心跳，平台只能从「心跳失联」间接察觉（终端状态离线），基线本身不做交叉验证。
- 键注册表是封闭的：新键须先加进 `KnownConfigKeys` 并明确上报方与含义，再配断言；不在表里的键策略保存即拒，避免静默失效。
- 审计与终端记录只存键名、不存上报值：`model_endpoint` 本是管理员配的网关地址、不敏感，但「只记键名」一条口径管全部键，值永远不上平台。

## 复用检查（切片 1）

无新依赖、无外部代码复制：三件套是 F14 评估器内约 40 行的扩展（`CompareVersion` 与 `Evaluate` 均已存在）；心跳漂移、审计、告警、管理台页面全部复用既有链路。调研中未找到可直接复用的版本基线实现——版本比较与证明评估已是本仓库自研形态，外接通用库反而要多一层适配。
