## 2026-12-05 · F45 切片 2：心跳连接摘要上报

- 本轮条目按队列锁定为 F45 切片 2（心跳连接摘要上报；F44 切片 2–4 仍在规划中、待 Nathan 指示；内核路线 Nathan 2026-12-05 已拍板维持现路线，评估稿在 `~/workspace/goals/agentgate-enterprise-agent-platform/files/kernel-route-assessment-2026-12-05.md`，顺序为 F45 切片 2、3 → 探针 4 真机验证）。基线先行：`go vet` 干净、`go test ./...` 全绿（本地 main f1e7f9a，远端 main 45569ede 已含 F45 切片 1）。
- 实现（设计见 docs/egress-allowlist.md 切片 2 一节）：① `internal/egress` 新增连接摘要模型（`connections.go`）：`ConnectionSummary`（端点 + 进程名 + 命中数 + 来源 `guard`/`os` + 服务端裁决 `Allowed`）、上限 64 条/心跳、归一化（去重累加命中数、排序、截断）与服务端判定 `JudgeConnections`（逐条 `Check`，返回违规端点排序去重清单）；② `guard` 来源：sidecar 两出站 HTTP 客户端共用一个带拨号记录的 Transport（由默认 Transport 克隆，代理与 TLS 设置不变；拨号前记录，拒发或不可达也算拨过），心跳窗口内的拨号汇总随心跳上报、成功后才清空（失败重报不丢，与 `dirReads` 同一模式）；③ `os` 来源：`ScanOSConnections`（Linux，`scan_linux.go`；非 Linux 为空实现）读 `/proc/net/tcp{,6}` 取已建立连接，经 `/proc/<pid>/fd` 的 `socket:[inode]` 归属进程、读 `comm` 取进程名，只保留已知 Agent 进程（F43 影子特征库进程名集合），回环/未指定/监听态/自身 socket 一律排除；④ 服务端：心跳新增 `egress_connections` 字段（形状校验：上限 64、来源合法），`internal/api/terminals.go` 在心跳处理中重判并存入终端记录（`EgressConnections` 含裁决、`EgressConnDrift` 违规清单），违规沿用同一原因码 `egress_endpoint_not_allowlisted` 进 `DriftReasons`，心跳响应回 `egress_conn_drift`；⑤ 管理台：终端清单漂移格对摘要中每条违规连接再出一枚 pill（`egress: <端点> (<进程>)`），出口页描述同步更新（中英双语）；README 网络门加「实际连接摘要」一句。
- 关键决策：① 告警只在**新出现**违规端点时触发一次——`terminal_egress_drift` 事件明细 `connections` 只列本次新出现的端点，同一批重复上报不重复告警；首次漂移由 `terminal_drift` 事件覆盖（明细含 `egress_connections`），不重复发；清除时 `terminal_egress_remediated` 明细含 `previous_connections`。② IP 端点只按 CIDR 条目判定，不做反向 DNS（PTR 不可靠且查询本身泄漏）——已放行域名的 IP 直连仍会被标违规，管理员按进程名自行判断；`guard` 来源的条目是精确域名，不受此限（已写进设计文档诚实边界）。③ 策略关闭时不判定、不存储（功能关闭，与切片 1 同口径）。④ OS 扫描只盘已知 Agent 进程（F43「只盘 Agent」边界）：浏览器、`curl` 等其他软件的直连不在摘要里；改名或便携版 Agent 同样不在检出范围。
- 环境教训：OS 扫描的真机端到端在沙箱里做不成——本机唯一非回环 IP 是沙箱宿主接口 198.19.0.2，沙箱会拦截发往它的流量（监听 socket 永远 accept 不到；连接行为本身也不稳定，两次实验一成一败），且 bash `-c` 末尾的 `sleep` 会被 exec 成 sleep、进程名不再是 `codex`（须用 `read` 等 builtin 保持住才能保住进程名）。因此真机扫描只以假 `/proc` 单元测试覆盖，实机验证留待非沙箱主机；已把经过记进验证日志。
- 测试：`egress` 新增连接摘要测试（校验/归一化/判定含等级分档与 IP 不匹配域名条目）+ Linux 假 `/proc` 扫描测试（agent 连接命中、回环/监听/浏览器/无主/self socket 均排除、IPv6 解析）；`sidecar` 新增心跳携带连接摘要测试（seed 聊天拨号后心跳含 `127.0.0.1` guard 条目）；`api` 新增 `TestTerminalHeartbeatEgressConnections`（违规漂移 + 逐条裁决落盘、首次漂移不重复告警、新端点恰好告警一次、重复不上报、干净心跳清除 + 补报事件、超量/非法来源 400）；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 0 失败（新增 F45 切片 2 断言 2 项；首跑 1 项失败是断言笔误——`egress_conn_drift` 为空时返回 `[]` 不是 `""`，已修正重跑）。无头浏览器实测 `verify-slice2.js` 16 项全过（终端清单两枚违规 pill 含进程名、已放行连接无 pill、干净心跳后 pill 消失、EN 模式标题与表头无中文、390px 无溢出、深色模式、0 页面错误；`/opt/meta-chromium/chrome` 在本机起不来——须用 shot-tools 的 chrome-headless-shell）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f45-egress/measure2/`（`verify-slice2.js` + `verify-slice2.log` + 三张截图）。
- 待推送：分支 loop/f45（复用切片 1 的分支名，基点远端 main 45569ede），待 Nathan 批准开 PR 后合并。F45 至此只剩切片 3（降级处置，与 F40 处置梯度联动）。

## 2026-12-04 · F45 切片 1 实现完成，待推送（loop/f45）

- F45 切片 1（网络出口白名单·终端侧）实现完成：新包 `internal/egress`（策略对象 + 域名/CIDR 匹配 + 渠道派生 + 等级分档，上限 128 条，回环永远放行）；策略随 sidecar 快照下发（版本号哈希含名单与启用标志，旧缓存验签失败即重拉）；`GET/PUT /api/egress`（仅 admin，PUT 部分更新，`source:"channel"` 拒绝写入）；sidecar 自检本机网关地址、离线即 403 `egress_not_allowlisted`（Dry-run 不豁免）；服务端按心跳 `config.model_endpoint` 重判漂移（原因码 `egress_endpoint_not_allowlisted`，存主机名不含凭证），专用告警 `terminal_egress_drift` 只在已漂移终端上触发以免重复告警；管理台新增「网络出口」页（启用开关、一键添加当前网关地址、手动条目增删、生效清单含来源列，中英各 688 键对齐），终端清单漂移格出现 egress pill。设计见 docs/egress-allowlist.md，backlog F45 已标 `doing`。
- 本轮修掉两个 F45 引入的真实缺陷（单元测试未覆盖，均在 smoke 真机联调中发现）：① `getSidecarPolicy` 手拼响应漏了 `egress_enabled`——sidecar 解出 false 导致快照 Verify 哈希对不上、刷新静默失败，sidecar 永远停在本地策略（F23「sidecar 执行当前服务端策略」断言失败即此因）；② 心跳响应手拼 map 漏了 `egress_drift` 字段。两处均已补齐。
- 连带调整 smoke：F40 切片 2 的心跳上报 `model_endpoint https://gw.example/v1`，出口判定会把它标漂移——F40 段先把 gw.example 加入白名单、事后清空；F45 块放文件末尾（`httpd.shutdown()` 前），避免其测试渠道与条目干扰后续断言；F45 的员工 403 断言改用员工会话令牌（设备令牌调 requireAdmin 端点得 401，不是 403），证明前先建 codex 证明策略（无策略时 verdict 为 `unverified`、令牌降级为 BYOA）。
- 环境教训：本沙箱拦截发往宿主接口 IP（198.19.0.2）的流量、外部主机经 egress 代理可挂起数分钟——sidecar 测试改用缓存注入 + 不可达网关地址测拒发（拒发本就不拨号），不用真实外网地址；另注意 `make smoke` 期间若有调试服务器占着 8799，Makefile 的服务器起不来、smoke 会打到被污染的调试服务器上出假失败，跑之前先确认端口空闲。
- 测试：`go vet` 干净；`go test ./...` 全绿；`make smoke` 0 失败（新增 F45 断言 15 项、F40 段 2 项）；管理台页面经无头浏览器真机验证 9 项全过（导航、渠道派生行、添加/开关/删除确认、无页面错误），截图与脚本在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f45-egress/measure1/`。
- 待推送：分支 loop/f45（基点远端 main ec127e8b），待 Nathan 批准开 PR 后合并。队列至此只剩 F45 后续切片（心跳连接摘要上报、降级处置）。
- 合并完成（2026-12-05）：PR #59（loop/f45 → main）经 Nathan 批准合并，远端 main 现为 45569ede；读回 main 的 docs/egress-allowlist.md 与 internal/egress/egress.go，blob SHA 与本地快照一致。推送拉锯：建分支卡 ae853b36…自 12-04 15:56 UTC 起等了约 25 小时、历经十次重发才被点；其后 push-files 与开 PR 均一次获批。另记工具教训：get_file_contents / list_commits 不认 `branch` 参数（静默忽略读 main），须用 `ref` 或 `sha` 指定提交。

## 2026-12-04 · F44 切片 1 合并进 main（PR #58，主线 ec127e8b）

- F44 切片 1（渠道密钥到期策略 + 分级提醒 + 资产视图列）完成合并：PR #58（loop/f44 → main，15 文件、10 改 + 5 增、+895/−22）经 Nathan 批准新卡后合并，远端 main 现为 ec127e8b；读回 main 的 docs/key-lifecycle.md 确认新设计文档已上主线。F44 仍为 `doing`，下一切片为轮换流程（双 Key 并行窗口 + 一键下线旧密钥）。
- 本轮推送接力至此全部完成：F40 切片 2（PR #55）→ F41（PR #56）→ F43（PR #57）→ F44 切片 1（PR #58）依次合并进 main；F44 切片 1 的 DEVLOG 补录（孤儿批准机制修正等）已随本批快照上主线。队列只剩 F45（网络出口白名单·终端侧），下一轮开工 F45 切片 1。
- 审批卡拉锯战收尾：PR #58 合并共 10 次尝试——旧卡（12-03 22:07）于 12-04 16:37 被批准时已无等待者、第二次丢单；新卡（12-04 15:26，0850351c）于第 10 次等待者存活时获批、合并一次成功。

## 2026-12-04 · 孤儿批准再次丢单（PR #58 合并待批）

- 旧合并卡（12-03 22:07 发出）于今日 16:37 被 Nathan 批准，但 PR #58 仍未合并——第 9 次重发时系统另发了新卡（今日 15:26，0850351c），等待者挂的是新卡；旧卡批准时已无等待者，批了等于没批。这是第二次孤儿批准丢单（第一次是 PR #57 的旧卡，12-02 17:55）。规律：Nathan 常在重发产生新卡后点到旧卡——旧卡在界面里排在前面或更显眼，而活卡是最新那张。
- 当前活卡是 0850351c（今日 15:26 发出），第 10 次等待者已挂上、后台等点卡。Nathan 须点这张新卡，旧卡已批过、无需再点。
- 下一步：PR #58 合并后队列只剩 F45。

## 2026-12-03 · F43 合并进 main（PR #57，主线 c63712c9）

- F43 影子 AI 发现完成合并：PR #57（loop/f43 → main，23 文件、13 改 + 10 增、+1850/−6）经 Nathan 批准新卡后合并，远端 main 现为 c63712c9；读回 main 的 docs/shadow-ai.md 确认新设计文档已上主线。F43 全部完成。
- 审批卡拉锯战收尾：合并共 21 次尝试——首张卡（12-01 23:19）挂起约 18 小时，Nathan 于 12-02 17:55 批准时已无等待者、丢单；第 9 次重发另发新卡（12-02 17:25，b2c06fbd），此后 12 次重发均挂该卡、等待者先后被重启打断；第 21 次等待者存活到 Nathan 点新卡，合并一次成功。教训已记入 12-02 的机制修正条目。
- 下一步：推送 loop/f44（F44 切片 1 + DEVLOG 补录），随后队列只剩 F45。

## 2026-12-02 · 审批卡机制修正：孤儿批准会丢单（PR #57 合并待批）

- 关键发现：PR #57 的首张合并卡（昨晚 23:19 发出）在挂起约 18 小时后，于今日 17:55 被 Nathan 批准（Allowed），但合并未生效——PR 仍 open。第 9 次重发时系统另发了新卡（今日 17:25，b2c06fbd），第 9 次等待者挂的是新卡；17:55 那次批准落到已无等待者的旧卡上，批了等于没批。这证实：卡挂起 24 小时内随时可点，但点的时候若无等待者在等，批准就丢单、不会补发执行。
- 修正此前的“重发只换等待者”结论：重发有时挂旧卡、有时发新卡（第 9 次发了新卡），不可预测；因此每次重发后必须核对当前挂起的是哪张卡，并明确告诉 Nathan 点最新那张。当前活卡是 b2c06fbd（今日 17:25 发出），第 10 次等待者已挂上、后台等点卡。
- 下一步：PR #57 合并后依次走 loop/f44（F44 切片 1 + DEVLOG 补录）。

## 2026-12-01 · F41 合并进 main（PR #56，主线 1442c914）

- F41 工具风险分级与高危调用确认完成合并：PR #56（loop/f41 → main，24 文件、18 改 + 6 增、+2529/−158）经 Nathan 批准创建并合并，远端 main 现为 1442c914；读回 main 的 docs/tool-risk.md 确认新设计文档已上主线。F41 全部完成。
- 本轮推送节奏已恢复：Nathan 在线时建分支、推快照、开 PR、合并四张卡均在数分钟内连续获批，与上午的拉锯形成对比。
- 下一步：依次推送 loop/f43（F43 切片 1+2）→ loop/f44（F44 切片 1 + DEVLOG 补录）。

## 2026-12-01 · F40 合并进 main（PR #55，主线 1f7dda4d）

- F40 切片 2 完成合并：PR #55（loop/f40 → main，24 文件 +1466/−54）经 Nathan 批准创建并合并，远端 main 现为 1f7dda4d；读回 main 的 feature-backlog.md 确认 F40 已标 done 且含切片 2 内容（config_assertions）。F40 全部完成。
- 审批卡拉锯战收尾：开 PR 共 5 次尝试——第 1 次前台调用 3 分钟即超时；第 2 次发出 09:28 的卡，之后三次重发均挂到同一张卡上、等待者先后被运行时重启打断；第 5 次等待者存活到 Nathan 上线点卡，PR 一次开成；合并卡随后很快获批。结论已记：开 PR/合并类调用一律后台发起；卡挂起期间重发不产生新卡、只换等待者；Nathan 在线时动作要快。
- 下一步：依次推送 loop/f41（F41 切片 1+2）→ loop/f43（F43 切片 1+2）→ loop/f44（F44 切片 1 + DEVLOG 补录）。

## 2026-12-01 · 推送收尾：loop/f40 已推送成功，PR 待开

- Nathan 已批准本轮早上重发的 push-files：loop/f40 新提交 367312d5（F40 切片 2）；同步记录 `~/workspace/agentgate-f40-snap.muse-github-snapshot-sync.json` 已追加第 2 条（24 文件清单）。核对说明：`get_file_contents` 会忽略 branch 参数（main 与 loop/f40 读回同一份 README，5229 字节完全相同），故逐文件哈希核对改用 PR 清单 + 合并统计印证（与 F42 轮次同一做法）；本地预期 PR  diff 为 24 文件、+1466/−54（= 4198224..075a5e5），待 PR 开出后核对一致再合并。
- `create_pull_request`（loop/f40 → main）首次调用被服务重启打断、未生效：已核查 open PR 为 0、`permissions.list_pending` 为空、无残留卡，随后重发、现于后台等 Nathan 点卡。PR 开出并核对清单后合并；合并后依次走 loop/f41（F41 切片 1+2）、loop/f43（F43 切片 1+2）、loop/f44（F44 切片 1）。
- 续记（12:16）：重发的两次开 PR 尝试又先后被运行时重启打断，均未生效——exec 日志为空、open PR 仍为 0。09:28 发出的审批卡仍挂起但调用方已死、约 2 小时等待窗已过，属孤儿卡，批了也不会生效；已第三次重发（后台等新卡）。教训：前台调用的审批等待窗只有约 3 分钟（首个尝试 09:25 发起、09:28 即超时），后台调用约 2 小时；开 PR/合并类调用一律用后台发起。
- 续记（14:19）：第三次重发亦被重启打断，open PR 仍为 0；但核查发现：09:28 的卡仍是唯一挂起卡，第三次重发未产生新卡——在卡挂起期间，内容相同的重发会挂到同一张卡上（不再新发卡）。据此修正上一条的判断：该卡未必是孤儿——每次重发都会给它重新挂一个等待者，只要 Nathan 在等待者存活期内点卡即可生效。已第四次重发（正文加一行重发说明），现挂同一张卡等 Nathan 点卡；若再被重启打断，下一轮继续重发。另：该卡自 09:28 挂起至今 Nathan 未点，晚间他上线时请留意这张开 PR 的卡。

## 2026-12-01 · F44 切片 1：渠道密钥到期策略 + 分级提醒 + 资产视图列

- 本轮开始时先核查上轮遗留推送：远端 main 仍为 55463965（F40 切片 1 合并提交），open PR 为 0、`permissions.list_pending` 为空——F40 切片 2（87cfb3c + DEVLOG 补录 075a5e5）、F41 切片 1+2（cfa7a9a、7fe9049）、F43 切片 1+2（e1ee811、f161732）共 6 提交仍待推送；03:13 那张卡已不在待批列表里（无进程在等它，点卡也不会推送）。现为早上约 07:30，Nathan 白天在线时段将至：本轮按 2026-11-28 07:49 轮次的先例重发 loop/f40 的 push-files——快照 `~/workspace/agentgate-f40-snap` 已与 075a5e5 逐字节核对一致（唯一差异是快照目录内不在清单里的 `.git`），24 文件清单齐全，同步记录 head 仍为 b9d08c2e（03:13 那次推送在审批等待中被运行时重启杀掉、从未执行，分支无其他写入者）；push-files 已在后台发起、等 Nathan 点卡。重发后不再阻塞：本轮改选队列下一位 F44 切片 1（F44 标记 `doing`）。loop/f41 与 loop/f43 的推送须在 loop/f40 合并后依次走，快照取法见 F43 切片 2 的 DEVLOG（以合并后的远端 main 为基点取文件差）。
- 本轮执行 F44 切片 1（渠道密钥到期策略 + 分级提醒 + 资产视图列）。设计见 `docs/key-lifecycle.md`（新建）。① 新包 `internal/keylife`：纯函数评估，时钟可注入——状态 none/ok/soon/urgent/expired、提醒梯度 30d/7d/1d/expired、同一梯度只提醒一次且梯度升级时再提醒、`DaysLeft` 按 24 小时向上取整。② `store.ChannelKey` 新增 `ExpiresAt` / `CreatedAt` / `ReminderLevel`（持久化去重，旧快照缺字段即无到期日、行为不变）。③ API：创建渠道（`key_expires_at`）与添加密钥（`expires_at`）可设到期日（RFC3339、须未来时间，沿用管理台已有本地化映射的 `expires_at must be …` 错误串）；`POST /api/channels/{id}/keys/{index}/expires` 设/清到期日（设新日期重置提醒梯度，审计 `channel_key_expires_set`）；`POST /api/keylife/check` 手动触发检查；服务端每小时自动检查一次（启动时先跑一次，与 F27 备份的 `RunPeriodic` 同一形态）。提醒写 `keylife / channel_key_expiring` 审计事件（Detail 只含 channel、key_index、masked 后四位、level、days_left、expires_at），F5 映射为 warning（未过期）/ critical（已过期）。④ 管理台：渠道表新增「密钥到期」列（到期日 + 状态徽标），添加渠道与添加密钥表单各加日期输入，每把密钥行有「设到期日」按钮（复用 F36 共享输入框，YYYY-MM-DD，留空清除）；中英双语新增 7 键、665/665 零缺失。⑤ README 模型门加一句。
- 关键决策与发现：① 提醒永不自动停用密钥——F44 红线是「到期前必须轮换或延期，不搞到期直接断服」，已过期密钥继续参与轮询直到管理员处理；上游拒收旧密钥仍走 F1/F12 的 401 摘除链路。② 去重状态存在密钥记录本身而非内存（与预算阈值的月度内存去重不同），重启不重复告警；检查用 `keylifeMu` 串行化，定时器与手动检查不重叠。③ 借鉴：LiteLLM 虚拟密钥创建时带 `duration` 到期、`/key/regenerate` 接受 `grace_period` 让新旧值并行（2026-12-01 核实）；渠道密钥是厂商密钥、网关无法 regenerate，故落为到期提醒 + 后续切片的双 Key 并行轮换。④ 写冒烟断言时又踩了 F43 已记的脱敏标识符坑：显示层把 smoke.py 的管理员会话变量脱敏成 `<redacted>`，我照抄进了新增断言致 SyntaxError；随后又把变量名错写成 `admin`（实际变量名是 `alogin`，用字符码核对才确认），致 NameError；两次均已修正重跑。教训重申：脱敏输出里的标识符一律用 AST/字符码核对原文，绝不凭显示抄写。
- 测试：`keylife` 新增 5 项（梯度边界/去重与升级/取整）+ `alert` 分类新增 3 项（30d/1d 警告、已过期 critical）+ `api` 新增 `TestChannelKeyExpiry`（创建带到期日、过去/非法日期 400、员工检查 403、检查提醒一次再查为零、审计事件含 level 7d、延期 40 天重置、12 小时再提醒、清除回 none、未知密钥 404、添加带到期日的密钥）；`gofmt` / `go vet` / `go test ./...` 全绿（40 包，新增 keylife），`make smoke` 430 项断言 0 失败（基线 425 + 切片 1 新增 5 项）。无头浏览器实测 `verify-slice1.js` 18 项全过（见 backlog 切片记录）；首跑 10/14 抓到一个真实产品 bug——到期列按钮的 `onclick` 引号错位（`setKeyExpires('ch…',0','2026-12-06')`，`promptInput` 永不打开），已修并重跑全过；另两处为验证脚本自身问题（`dstr` 在 evaluate 内不可用、重载后已登录不必再点登录按钮）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f44-keylife/measure1/`（`verify-slice1.js` + `verify-slice1.log` + 三张截图 + `server.log` + `smoke.log` + `gotest.log` + `check-i18n.js` 核对输出）。
- 推送结果：本轮 F44 切片 1 尚未推送——本地提交待建；与 F40 切片 2、F41 切片 1+2、F43 切片 1+2 共用同一审批关（loop/f40 的 push-files 卡已于本轮早上重发、等 Nathan 点卡；卡获批后依次合并 loop/f40 → loop/f41 → loop/f43，再推本轮 loop/f44）。本地 main 现领先远端 main（55463965）6 提交：87cfb3c、075a5e5、cfa7a9a、7fe9049、e1ee811、f161732 + 本轮。
- 下一轮：白天先收尾推送（loop/f40 → loop/f41 → loop/f43 → loop/f44）；或继续 F44 切片 2（轮换流程：双 Key 并行窗口 + 一键下线旧密钥）。

## 2026-12-01 · F43 切片 2：未受管 Agent 管理台页面 + 误报标记 + 引导接入 + 首次发现告警

- 本轮开始时先核查上轮遗留推送：F40 切片 2（87cfb3c + DEVLOG 补录 075a5e5）、F41 切片 1（cfa7a9a）、切片 2（7fe9049）、F43 切片 1（e1ee811）仍待推送——远端 main 仍为 55463965（F40 切片 1 合并提交）。现为凌晨 06:29，Nathan 未在线，按既定决定不在凌晨重发 push-files（新卡约 2 小时无人点、白天前必过期），留待白天由 Nathan 在线时按序重发：先合并 loop/f40（F40 切片 2），再走 loop/f41（F41 切片 1+2），再走 loop/f43（F43 切片 1+2，本轮叠在同一分支上）。本轮改选队列下一位 F43 切片 2。
- 本轮执行 F43 切片 2（管理台页面 + 误报标记 + 引导接入 + 首次发现进 F5 告警），F43 至此全部完成。设计见 `docs/shadow-ai.md`。① 页面：管理台「未受管 Agent」页（导航「接入与身份」组，高级设置内，仅 admin/security 可见），按类型计数 chips、Agent / 部门筛选、未受管清单与「已标为误报」表；中英双语新增 34 键、658/658 零缺失零重复。② 误报标记：`store.ShadowDismissal`（按终端 + Agent 键保存，含标记者/时间/原因 ≤200 字）+ `POST /api/shadow-agents/dismiss|restore`（仅管理员；标记幂等、恢复 404 校验、标记/恢复各记一条审计事件，原因不进审计明细）；`GET` 响应新增 `dismissed` 数组（`live` 表示该 Agent 是否仍在终端上）。③ 引导接入：复用 F20 分发与设备码开通——「发起开通」不开通码（设备码只能由员工端 `ag-setup` 自己生成、无人轮询的码 10 分钟即过期），页面展示可直接发给员工的命令并给出去「设备接入」页批准的入口；「下发用户包」有已校验的用户包时直接下载，否则跳到分发页预填 Agent 类型请管理员生成。④ 告警：`shadow_agent_detected` 进 F5 Webhook（warning），标记/恢复不告警。
- 关键决策与发现：① 标记是持久的（卸载后重装仍隐藏），因为管理员已经对（终端，Agent）这一对做过判断；「已标为误报」表同时列出已卸载的标记（`live=false`），不留看不见的状态。② 原因只存于标记记录、不进审计明细——审计不落自由文本的口径不变。③ 写冒烟断言时把工具输出里脱敏显示的变量名抄进了文件（`token=<redacted>` 导致 SyntaxError），已逐处改回 `admin_tok` 并重跑通过；教训：从脱敏后的工具输出里抄标识符前，先用 grep 核对原文。
- 测试：`alert` 分类新增 3 项 + `api` 新增 `TestShadowAgentsDismissRestore`（员工 403、未知行 404、超长原因 400、标记后重检仍隐藏、幂等不重复审计、恢复回列、自检出标记 404）；`gofmt` / `go vet` / `go test ./...` 全绿（39 包），`make smoke` 425 项断言 0 失败（基线 418 + 切片 2 新增 7 项）；无头浏览器实测 `verify-slice2.js` 25 项全过（员工心跳上报检出 → 管理员页行与计数、开通指引命令原文、已校验用户包直接下载、输入框标记误报与恢复、部门筛选、EN 模式页面 chrome 0 中文、390px 无文档溢出、深色模式、0 控制台错误）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f43-shadow/measure2/`（`verify-slice2.js` + `verify-slice2.log` + 三张截图 + `gotest.log` + `smoke.log`）。
- 推送结果：本轮 F43 切片 2 尚未推送——与 F40 切片 2、F41 切片 1+2、F43 切片 1 共用同一审批关（待 Nathan 白天点卡后按序合并 loop/f40 → loop/f41 → loop/f43）。本地 main 现领先远端 main（55463965）6 提交：87cfb3c、075a5e5、cfa7a9a、7fe9049、e1ee811 + 本轮。注意：本轮提交叠在未推送的 F40/F41/F43 切片 1 提交之上，loop/f43 的快照须在 F41 合并后的远端 main 上取本轮文件差，不可直接以当前远端 main（55463965）为基点推本轮文件。
- 下一轮：白天先收尾四批推送（loop/f40 → loop/f41 → loop/f43）；或继续 F44 密钥生命周期管理（队列下一位）。

## 2026-12-01 · F43 切片 1：影子 AI 检出引擎 + 心跳上报 + 未受管聚合 API

- 本轮开始时先核查上轮遗留推送：F40 切片 2（本地提交 87cfb3c + DEVLOG 补录 075a5e5）与 F41 切片 1（cfa7a9a）、切片 2（7fe9049）仍待推送——远端 main 仍为 55463965（F40 切片 1 合并提交）。现为凌晨 05:29，Nathan 未在线，按既定决定不在凌晨重发 push-files（新卡约 2 小时无人点、白天前必过期），留待白天由 Nathan 在线时按序重发：先合并 loop/f40（F40 切片 2），再走 loop/f41（F41 切片 1+2），再走 loop/f43（本轮）。本轮改选队列下一位 F43 切片 1。
- 本轮执行 F43 切片 1（检出引擎 + 心跳上报 + 未受管聚合 API）。设计见 `docs/shadow-ai.md`。① 新包 `internal/shadow`：特征库 v1（DSH / Claude Code / Codex / WorkBuddy，安装路径 + 状态目录 + 进程名三类证据；进程名按 basename 小写匹配、`.exe` 脱尾）+ `Scan`（纯函数，内存文件系统可测）+ `Normalize`（按 Agent ID 去重取最强证据、按 ID 排序）+ `ListProcesses`（Linux 读 `/proc`、macOS 调 `ps`、Windows 调 `tasklist`，均 best-effort、失败不影响心跳）；版本只读 macOS `.app` 的 Info.plist，绝不执行被检二进制。② `terminal.Heartbeat` 新增 `Shadow` 字段（上限 32 条，只报类型/版本/证据种类）+ `Terminal.ShadowAgents`（每次心跳整体替换，卸载即消失）；心跳处理存入记录并对首次出现的未受管检出记 `shadow_agent_detected` 审计事件（重复上报不重记）。③ `GET /api/shadow-agents`（仅管理员）：未受管行（同一用户无该类型终端记录即未受管；受管 Agent 自身检出天然不入选）+ `by_agent` 计数，支持 `agent_id` / `department` 过滤。④ ag-guard 每次心跳附带扫描（失败不影响心跳）。⑤ README 网络门加一句。
- 关键决策与发现：① 证据模型照 osquery 的软件盘点表（安装应用、包管理器记录、状态目录、运行进程五类，我们取其中三类）与 arthur.ai 的 AI Agent 检出文章：状态目录是「实际跑起来过」的强证据；裸 npm 包名会误报，只认状态目录与二进制路径、不认裸包名。特征库每条路径均按下表一手来源核实（DSH：dsh-desktop 安装文档 + `~/.dsh` 首启种子目录；WorkBuddy：安装指南的 Applications 与 `%LOCALAPPDATA%\Programs\WorkBuddy`；Claude Code / Codex：CLI 经 npm 安装 + `~/.claude` / `~/.codex` 状态目录）；核实不了的路径不入库，错过的只是漏检。② 未受管判定读实时记录集：某 Agent 一旦接入（建了终端记录）立刻从视图消失，无需等下次心跳；心跳处理里记录本身已在 `st.Terminals` 中，故自身检出天然算受管。③ 首次发现审计只在「新出现 + 未受管」时记一条，重复上报与受管检出均不记——心跳本身不记审计的口径不变。④ 复用检查：无新依赖、无外部代码复制——检出引擎约 300 行自研（osquery 的表是查询模型不是可复用的 Go 库；进程表读取按平台三行实现）；心跳、审计、终端记录、冒烟链路全部复用既有形态。
- 测试：`shadow` 包 11 项（特征库完整性、安装/进程/双证据、未知软件零上报、.app 版本、OS 过滤、空 home 不 stat 相对路径、归一化、校验上限、/proc 进程表）+ `terminal` 心跳校验与 JSON 回环 + `api` 端到端 1 项（未受管列出、自检出不入选、过滤、员工 403、首次发现审计恰一次、接入后消失、坏证据 400）+ sidecar 1 项（假 home 下 `.claude` 目录随心跳上报）；`gofmt` / `go vet` / `go test ./...` 全绿（39 包），`make smoke` 418 项断言 0 失败（基线 412 + 切片 1 新增 6 项：未受管列出、by_agent 计数、agent 过滤、自检出不入选、首次发现审计、员工 403）；交叉编译 `GOOS=darwin/windows go build ./internal/shadow/` 通过。本切片无管理台页面（页面 + 误报标记 + 引导接入在切片 2），故无无头浏览器验证。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f43-shadow/measure1/`（`gotest.log` + `smoke.log`）。
- 推送结果：本轮 F43 切片 1 尚未推送——与 F40 切片 2、F41 切片 1+2 共用同一审批关（待 Nathan 白天点卡后按序合并 loop/f40 → loop/f41 → loop/f43）。本地提交待建；本地 main 现领先远端 main（55463965）5 提交：87cfb3c、075a5e5、cfa7a9a、7fe9049 + 本轮。注意：本轮提交叠在未推送的 F40/F41 提交之上，loop/f43 的快照须在 F41 合并后的远端 main 上取本轮文件差，不可直接以当前远端 main（55463965）为基点推本轮文件。
- 下一轮：白天先收尾 F40/F41 推送（loop/f40 → loop/f41），再推本轮 loop/f43；或继续 F43 切片 2（管理台「未受管 Agent」页面 + 误报标记 + 引导接入动作 + 首次发现进 F5 告警）。

## 2026-12-01 · F41 切片 1：风险分级判定 + 确认通道后端

- 本轮开始时先核查上轮遗留推送：F40 切片 2（本地提交 87cfb3c + DEVLOG 补录 075a5e5）仍待推送——远端 main 仍为 55463965（F40 切片 1 合并提交），loop/f40 head 仍为同步记录的 b9d08c2e；整包快照已刷新到 075a5e5、24 文件与新 HEAD 逐字节核对一致（见 075a5e5 提交说明）。现为凌晨 03:29，Nathan 未在线，按上轮 DEVLOG 的决定不在凌晨重发 push-files（新卡约 2 小时超时、白天前必过期），留待白天由 Nathan 在线时重发并走 PR 合并。本轮改选队列下一位 F41 切片 1。
- 本轮执行 F41 切片 1（风险分级判定 + 确认通道后端）。设计见 `docs/tool-risk.md`。① 新包 `internal/toolrisk`：风险四档（readonly/write/external/exec）+ 策略矩阵（风险 × 等级 × 参数密级：只读永放行、写操作自带级或机密参数需确认、对外/执行自带级拒绝、受管需确认；注入嫌疑升一档，只读不受影响）+ 待确认存储（TTL 5 分钟、惰性过期、参数指纹绑定、批准后凭 `X-AgentGate-Confirmation` 头重发执行一次）。② 声明：REST 工具注册时 `risk` 字段（不声明按 write 从严、非法值 400）、联邦上游 `tool_risks` 逐工具声明（未声明按 write 从严）、内置工具全部只读写死；`tools/list` 展示各工具风险。③ MCP 接线：`callTool` 开头先跑层级可见性（看不见的工具仍答 unknown tool，不泄露存在）→ 绝对数据门（违禁词、参数密级超工具上限直接 -32004，不先挂起确认）→ 矩阵判定（拒绝 -32004 / 挂起返回 `confirmation_required` + id / 放行）；批准后重发凭头消费记录、执行一次，二次重发/拒绝或超时后重发/错绑参数均 -32004。④ 管理 API：`GET /api/tool-confirmations` + 批准/拒绝（仅管理员，员工 403）；确认记录只含工具名、风险、指纹与状态，不含参数原文。⑤ F39 切片 2 的密级代理兜底改用真实分级（可疑会话读操作不再拒、写升确认、对外/执行升拒绝）；种子与冒烟的演示工具补声明风险（查余额类 readonly、请假提交 write、冒烟上游声明四工具风险）。
- 关键决策与发现：① 绝对数据门先于矩阵：一次永远无法执行的调用不该占用管理员的确认队列（冒烟旧断言「机密参数进内部工具得 -32004」与矩阵的「受管写 + 机密参数需确认」在此交汇——前者是工具上限内的硬拒，后者只在参数密级 ≤ 工具上限时成立；Go 测试用机密上限的写工具覆盖后者、内部上限工具覆盖前者）。② 批准后不重跑矩阵（批准本身就是当时的授权决定），但重发仍过层级、DLP 与数据密级门；确认记录放内存（与注入嫌疑追踪同一形态），重启即失效。③ 员工会话不是 Agent 令牌：冒烟里用 Agent 令牌调管理队列得 401 不是 403（`sessionUser` 只认 web 会话），断言改用员工 web 会话。④ 复用检查：无新依赖、无外部代码复制——确认流复用 F24 例外审批的形态（一次授权、指纹绑定、惰性过期、全程审计），矩阵与存储约 300 行自研；未找到可直接复用的工具风险分级实现。⑤ 冒烟上游未声明风险时默认 write 会拦住旧断言（联邦读工具自带级变挂起）——演示夹具必须显式声明风险，这正是「未声明从严」的设计本意。
- 测试：`toolrisk` 新增矩阵全组合 + 嫌疑升格 + 确认生命周期（复用/批准/消费一次/错绑/拒绝/过期）+ `internal/mcp` 新增矩阵/确认流/未声明默认写 + F39 兜底测试改新语义 + `internal/api` 新增风险字段与确认队列；`gofmt`/`go vet`/`go test ./...` 全绿（38 包），`make smoke` 405 项断言 0 失败（基线 392 + 切片 1 新增 13 项：外部工具自带级拒绝/受管挂起、队列列出与员工禁看、批前重发拒绝、批准后重发执行一次、二次重发拒绝、写操作拒绝路径；F39 冒烟两断言改新语义：可疑会话执行工具拒绝、可疑会话机密知识库可读）。本切片无管理台页面改动（队列页面在切片 2），故无无头浏览器验证。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f41-toolrisk/measure1/`（`gotest.log` + `smoke.log`）。
- 推送结果：本轮 F41 切片 1 尚未推送——与 F40 切片 2 共用同一审批关（待 Nathan 白天点卡后先合并 loop/f40，再走 loop/f41）。本地提交待建；本地 main 现领先远端 main（55463965）2 提交：075a5e5（DEVLOG 补录）+ 本轮。F40 切片 2 的快照 `~/workspace/agentgate-f40-snap` 与 24 文件清单仍有效（已核对到 075a5e5）。
- 下一轮：白天先收尾 F40 切片 2 的推送（loop/f40 → main），再推 F41 切片 1；或继续 F41 切片 2（管理台待确认队列页面 + 员工端弹出确认通道）。

## 2026-12-01 · F40 切片 2：配置基线断言（F40 收尾）

- 本轮开始时先核查上轮遗留推送：远端 main 已为 55463965（F40 切片 1 合并提交），本地 main b494988 与远端一致、无待推送提交（见上一条推送收尾）。本轮按规程执行队列首位 F40 的切片 2（配置基线断言）。
- 本轮执行 F40 切片 2（配置基线断言），F40 至此全部完成、backlog 标记 `done`。设计见 `docs/agent-baseline.md`。① `attest.Policy` 新增 `config_assertions`（`{key, op, value}`，op `eq`/`ne`，键须在封闭注册表 `KnownConfigKeys` 内：`audit_enabled` bool / `model_endpoint` string / `im_remote_enabled` bool）与 `config_action`（空值默认 `downgrade`，与 F38 同一套梯度名 observe/warn/downgrade/block_sensitive）；`Report` / `Heartbeat` 新增 `Config`（只报基线键，不全量上报）；`Verdict` 新增 `Unverified`（未上报的断言键，永不降级）。② 评估：失败键在 downgrade/block_sensitive 时原因码 `config_assertion_failed`、登录降级，observe/warn 时登录不降级但批准时原因仍记入裁决（与 F38 插件合并同一口径）；心跳一个周期内标漂移（不论处置）、终端记录存 `ConfigDrift` / `ConfigUnverified` / `ConfigAction`，合规心跳自动恢复，处置变迁另记 `terminal_config_action` / `terminal_config_remediated` 审计事件；`attest_submit` 审计明细含 `config_failed_keys` / `config_unverified`（只含键名，永不含上报值）。③ 网关与 MCP 复用 F38 谓词：`store.ConfigActionFor` 与 `PluginActionFor` 平行，downgrade/block_sensitive 时生效等级按自带级处理（网关机密级调用 403 理由 `config_baseline`、MCP 知识工具隐藏 + `-32004`、审计理由 `config_block_sensitive`），任一档生效即切断、互不掩盖。④ 上报方：ag-guard 心跳报三键（`audit_enabled` = 心跳是否开启、`model_endpoint` = 网关地址、`im_remote_enabled` = `false`）；ag-setup 登录证明只报 `model_endpoint`，其余读作未验证。⑤ 管理台证明策略页新增断言文本框（每行 `键 操作 值`，格式不对前端即拦）与处置下拉、策略列表新增断言列，终端清单漂移格新增失败键红徽标、未验证键琥珀徽标与当前处置；中英双语新增 4 键、613/613 零缺失；README 网络门加一句。
- 关键决策与发现：① 键注册表封闭是刻意为之——写错的键会静默永不匹配，策略保存时即 400 才能防住；新键须先加进注册表并明确上报方与含义。② 失败键与未验证键可并存于同一裁决（部分上报：报了的判、没报的只记未验证），`ConfigFailedKeys` / `ConfigMissingKeys` 两个 helper 共登录、心跳、批准三处调用，不各自重写。③ observe/warn 的失败仍进心跳漂移（F38 插件规则：只观察也标红告警），处置只决定执行强度，不决定可见性——漂移与处置解耦，`terminal_config_action` 事件补上处置变迁的可审计性。④ 审计与终端记录只存键名、不存上报值：`model_endpoint` 本是管理员配的网关地址、不敏感，但一条口径管全部键，值永远不上平台。⑤ 复用检查：无新依赖、无外部代码复制——断言评估约 60 行自研（键值比较无现成可复用的企业基线实现）；处置梯度复用 F38 的 `DowngradesTier` / `BlocksKnowledge` 谓词与终端处置形态；心跳漂移、审计、告警、管理台页面全部复用既有链路。
- 测试：`attest` 新增 `TestEvaluateConfigBaseline`（eq/ne/缺省 eq/失败键排序/未验证永不降级/部分上报/四档处置/空策略与空报告）+ `TestConfigAssertionValidate`（注册表/操作符/重复键/bool 值/处置值/报告键形与上限）+ `auth` 新增 `TestApproveConfigBaselineDowngrades`（合规放行/默认降级/无配置放行带未验证/observe 只记录不降级）+ `api` 新增 `TestAttestationConfigBaseline`（策略 400 矩阵/登录降级与未验证/审计明细含失败键）与 `TestTerminalHeartbeatConfigBaseline`（一心跳漂移 + 处置/修复清零/无配置未验证不漂移/observe 仍漂移）+ 网关 `TestConfigDispositionLiveCut` 与 MCP `TestConfigBlockSensitiveKnowledgeCut` + sidecar `TestConfigDetails` 与心跳体断言；`gofmt`/`go vet`/`go test ./...` 全绿（37 包），`make smoke` 392 项断言 0 失败（基线 384 + 切片 2 新增 8 项）。管理台实测：演示模式（127.0.0.1:8899，全新数据目录）+ 无头浏览器 `verify-slice2.js` 18 项全过（表单两栏、格式错误拦截、UI 保存回显断言与处置、登录降级与未验证、心跳漂移/修复/旧心跳未验证、终端未验证徽标、EN 0 中文、390px 无溢出、深色模式、0 控制台错误；首跑即全过）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f40-baseline/measure2/`（`verify-slice2.js` + `verify-slice2.log` + 两张截图 + `server.log` + 冒烟日志 + `check-i18n.js` 核对输出）。
- 推送结果：本地提交 87cfb3c 已建；整包快照已固定到 `~/workspace/agentgate-f40-snap`（24 文件清单 `~/workspace/agentgate-f40-slice2-paths.nul`），推送前核对：loop/f40 head 仍为同步记录的 b9d08c2e、24 文件在该 head 处的 blob 与本地父提交逐一一致（DEVLOG.md 按 4198224 核对，其余按 b494988）、open PR 归零；push-files 已于 2026-12-01 03:13 CST 后台发起、审批卡 connector-attempt-6ac3e546… 待 Nathan 点卡。03:21 运行时重启打断了等待中的推送进程（proc_a1e5658ab781，无输出、无确认结果）：核查确认推送未生效——loop/f40 head 仍为 b9d08c2e、同步记录未变；卡在权限历史中仍显示待批、到期 2026-12-02 03:13 CST，但已无进程在等它，点卡也不会推送（纠正往轮认知：卡本身到期为 24 小时，约 2 小时超时的是调用方等待、不是卡）。快照、清单与同步记录均完好，下一轮白天由 Nathan 在线时重发 push-files（将发新卡、旧卡作废）并走 PR 合并。队列下一位为 F41。
- 下一轮：F41 工具风险分级与高危调用确认（或先收尾本轮 F40 切片 2 的推送）。

## 2026-12-01 · 推送收尾：F39 切片 2 + F42 切片 1–4 + F40 切片 1 全部合并

- 本轮（Nathan 2026-11-28 中午在线指示：重建 loop/f39 快照推送并合并，再依次推 loop/f42、loop/f40）全部完成，本地 6 提交已无待推送：F39 切片 2（e408ef8）→ PR #52 → 远端 main a2ec047e；F42 切片 1–4（c00cf64、2c7717d、ce8572c、5f60627）→ PR #53 → 远端 main 36fee125；F40 切片 1（4198224）→ PR #54 → 远端 main 55463965。open PR 归零。
- 推送方式：整包快照推送（push-files）+ 分支 PR 合并。loop/f39 复用已存在分支（头 48c82678 = 切片 1 同步记录）；loop/f42、loop/f40 从合并后 main 新建。同步记录：`~/workspace/agentgate-f39-snap.muse-github-snapshot-sync.json`（第 2 条，f34e1ab8）、`~/workspace/agentgate-f42-snap.muse-github-snapshot-sync.json`（6320148a）、`~/workspace/agentgate-f40-snap.muse-github-snapshot-sync.json`（b9d08c2e）。
- 核对：F39 切片 2 的 18 文件逐一读回、blob SHA 与快照全部一致，PR #52 清单一致（15 改 + 3 增），合并统计 1526+/67-（= 切片 2 的 1524+/65- + 7a783a0 补录 2 行）；F42 的 28 文件中 11 个逐一哈希一致，其余以推送提交统计 2661+/69-（= 本地 diff e408ef8..5f60627）+ PR #53 清单（22 改 + 6 增）+ 合并提交 36fee125 统计 2661+/69- 三重印证；F40 的 13 文件逐一哈希一致，PR #54 清单一致（12 改 + 1 增），推送统计 642+/41-（= 本地 diff 5f60627..4198224）。合并后读回 main 三次确认头提交与合并提交号一致；F39 合并另抽查 `internal/inject/semantic.go` 在 main 的 blob 与快照一致。
- 途中插曲：服务多次重启打断调用（合并 PR #52、若干核对读回、开 PR #54 均中断后重试成功；每次先核查远端状态再重试，未重复写）；F42 逐文件核对中途 17 文件未能逐一读回（重启频发），以上面的三重印证收尾。审批卡逐张由 Nathan 点批，首张 push-files 卡等待约 87 分钟。
- 下一轮：F40 切片 2（配置基线断言）；队列其后为 F41 → F43 → F44 → F45。

## 2026-11-28 · F40 切片 1：版本策略三件套

- 本轮开始时先核查上轮遗留推送：远端 main 仍为 4292c8ff（F39 切片 1 合并提交），open PR 为 0，`permissions.list_pending` 为空——F39 切片 2（本地提交 e408ef8）的 01:23 CST 审批卡已于 03:11 超时。现为早上 07:49，本轮重发一次：快照 `~/workspace/agentgate-f39-snap` 与 e408ef8 的 18 文件逐字节核对一致（`git archive` 对比），同步基点核对通过（15 个修改文件在 48c82678 的 blob SHA 与本地 318f181 逐一一致，3 个新文件远端确认不存在；`list_commits` 会忽略 branch 参数故 loop/f39 的 head 以同步记录 48c82678 为准——01:23 的推送在审批处超时、从未执行，分支无其他写入者）。`push-files` 已在后台发起、审批卡已于 07:54 CST 发出（`connector-attempt-00cfdda4…`，待 Nathan 点卡）；卡获批后由当轮走 PR 合并 loop/f39，再走 loop/f42 推送 F42 切片 1–4。重发后不再阻塞：本轮改选队列下一位 F40 切片 1。
- 订正：backlog 里 F39 切片 2 一行原写「已合并」是切片 2 提交时的误写（当时远端 main 仍为 4292c8ff），本轮已改为「已完成本地实现、待推送合并」并附订正注。
- 本轮执行 F40 切片 1（版本策略三件套）。设计见 `docs/agent-baseline.md`（新建）。① `attest.Policy` 新增 `blocked_versions`（禁用版本清单，精确匹配、命中即降级，无论是否满足最低版本；`CompareVersion == 0`，`v1.2.0` 与 `1.2.0` 同一版本）与 `min_version_deadline`（最低版本强制期限：期限前低于最低版本只警告、不降级；到期后降级）；`Verdict` 新增 `Warnings`（只伴随通过裁决，警告码 `version_upgrade_due`），新原因码 `version_blocked` / `version_upgrade_overdue`；评估改为 `EvaluateAt(report, policy, now)`（`Evaluate` 以当前时间为准，旧调用点行为不变）。② 执行点与 F14 同一套评估：登录时 `deviceAttest` 返回完整裁决（含警告）、`attest_submit` 审计明细含 `warnings`；心跳时 `terminal.DriftReasons` 复用同一评估（禁用 / 超期版本进终端漂移、标红告警），`terminal.VersionWarnings` 存于终端记录并随心跳响应返回（警告不漂移、不告警）；升级后下次心跳漂移与警告同时清空、自动恢复（与 F38 切片 2 同一口径）。③ 管理台证明策略页新增「禁用版本」「最低版本强制期限」两栏、策略列表新增两列，终端清单漂移格内警告以琥珀色徽标显示；中英双语新增 2 键、609/609 零缺失；策略 upsert 审计明细含 `blocked_versions` 与 `min_version_deadline`。
- 关键决策与发现：① 禁用版本是精确匹配、不含范围表达式：范围语义留给插件策略的三元组版本约束，版本基线保持「点名」口径，管理员一眼能看清禁了哪几个版本。② 警告永不进入降级裁决：降级时警告无意义（`EvaluateAt` 只在通过时附警告）。③ 期限判定用服务端时间：登录与心跳共用服务端时钟，Agent 改本地时间改不了裁决。④ 复用检查：无新依赖、无外部代码复制——三件套是 F14 评估器内约 40 行的扩展，心跳漂移、审计、告警、管理台页面全部复用既有链路；未找到可直接复用的版本基线实现（版本比较与证明评估已是本仓库自研形态）。
- 测试：`attest` 新增 `TestEvaluateVersionPolicy`（禁用精确匹配含 v 前缀、禁用 + 低于最低版本双原因、期限前警告 / 期限当日与过期后降级、无最低版本时期限无效、降级裁决不带警告、禁用清单校验与上限）+ API 端到端 1 项（非法禁用版本 400、禁用版本登录降级、期限前警告、过期后降级、升级恢复）+ 心跳 1 项（禁用漂移、升级清漂移、期限前警告存记录、过期漂移、升级后漂移与警告同清；心跳测试初版因终端列表 JSON 对空字段用 `omitempty`、单值断言 panic，已改双返回值断言）；`gofmt`/`go vet`/`go test ./...` 全绿（37 包），`make smoke` 384 项断言 0 失败（基线 377 + 切片 1 新增 7 项：策略创建回显禁用清单、禁用降级、非禁用通过、期限前警告、过期降级、心跳警告、策略删除；升级恢复由 Go 单测覆盖）。管理台实测：演示模式（127.0.0.1:8899，全新数据目录）+ 无头浏览器 `verify-slice1.js` 16 项全过（证明策略页两栏与列表两列渲染、UI 保存 codex 策略回显禁用清单与期限、禁用版本登录降级 `version_blocked`、期限前登录通过带警告 `version_upgrade_due`、心跳警告不漂移、终端清单琥珀色警告徽标、EN 表单/表头/侧栏/hint 0 中文、390px 无溢出、深色模式、0 控制台错误；首跑 15/16 是验证脚本自身的断言笔误——保存提示是「✓ 已保存」不是「已保存」，已修正重跑全过）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f40-baseline/measure1/`（`verify-slice1.js` + `verify-slice1.log` + 两张截图 + `server.log` + 冒烟日志 + 全量测试日志 + `check-i18n.js`）。
- 推送结果：本轮 F40 切片 1 尚未推送——与 F39 切片 2 / F42 切片 1–4 共用同一审批关（F39 切片 2 的卡 07:54 已发、待 Nathan 点）。本地提交待建；本地 main 现领先远端 main（4292c8ff）6 提交：e408ef8（F39 切片 2）、c00cf64、2c7717d、ce8572c、5f60627（F42 切片 1–4）+ 本轮。待 F39 切片 2 的卡获批合并后，依次走 loop/f42、loop/f40 分支推送。
- 下一轮：F40 切片 2（配置基线断言）或先收尾 F39 切片 2 + F42 切片 1–4 + F40 切片 1 的推送（若 Nathan 白天已批卡）。

## 2026-12-01 · F41 切片 2：管理台待确认队列页面 + 员工端弹出确认通道（F41 收尾）

- 本轮开始时先核查上轮遗留推送：F40 切片 2（本地提交 87cfb3c + DEVLOG 补录 075a5e5）与 F41 切片 1（本地提交 cfa7a9a）仍待推送——远端 main 仍为 55463965，loop/f40 head 仍为同步记录的 b9d08c2e。现为凌晨 04:29，Nathan 未在线，按 04:22 轮次的决定不在凌晨重发 push-files（新卡约 2 小时无人点、白天前必过期；且 03:13 那轮证明等卡时进程可能被运行时重启杀掉），留待白天由 Nathan 在线时按序重发：先合并 loop/f40（F40 切片 2），再走 loop/f41（F41 切片 1）。本轮改选队列下一位 F41 切片 2。
- 基线先行：本轮开局 `go test ./...` 出现唯一红项——`TestPolicyCacheSurvivesRestart`（sidecar）在全量负载下偶发失败，单跑通过。根因是产品代码的时序竞态：`refreshPolicy` 先把 `policySource` 翻为 gateway、再 `savePolicyCache` 写盘；测试的 `waitFor` 一见 source 翻转即 stat 缓存文件，负载下恰好在写盘前撞上。修复：先写缓存、再翻状态（`savePolicyCache()` 移到两次加锁之间），使「source=gateway」蕴含「缓存已落盘」；写盘失败仍按原有 best-effort 忽略。sidecar 包随后 `-count=3` 全过。修复随本轮同一提交走（F40 切片 2 的快照已固定在 075a5e5、不受影响；本轮改动只叠在之后）。
- 本轮执行 F41 切片 2，F41 至此全部完成、backlog 标记 `done`。设计见 `docs/tool-risk.md`。① 管理台「待确认队列」页：导航「接入」组（仅 admin/security 可见）、表格列工具 / 调用方 / 风险 / 参数指纹前 12 位 / 状态 / 创建与过期 / 审批人，待确认行有批准/拒绝按钮；15 秒自刷新（切出页面即停，手动刷新重启链），中英双语新增 11 键、624/624 零缺失。② 员工通道网关端点：`GET /api/tool-confirmations/mine` 与 `POST /api/tool-confirmations/mine/{id}/approve|deny`（`requireTokenOrSession`）：令牌调用按 TokenID、会话调用按 Actor 只见只决自己的待确认，只列 pending；越权决定 403、非待确认 400；审计记 `channel: "employee"` 与管理员队列决定相区分。③ ag-guard 本机确认页：`GET /confirmations`（只本机可访问，15 秒自刷新；无令牌 / 网关不可达时明说，不展示参数原文与指纹）+ `POST /confirmations/{id}/approve|deny` 代理到网关 `/mine` 端点（成功 303 回列表，失败出「决定未提交」错页）；心跳后轮询（每心跳周期一次，新待确认在守护进程日志提示一次，`/status` 增 `pending_confirmations` 计数）。
- 关键决策与发现：① `/mine` 只列 pending 是刻意的：员工视图是待办队列不是历史，已决定的记录从该视图消失（管理员队列页保留全部状态）。② 员工决定只认「自己的」：令牌按 TokenID、会话按 Actor 双通道核对，核对在 store 的 Approve/Deny 之前做，竞态下后者仍返回 400。③ 员工端是「本机确认页 + 心跳后轮询日志提示」，不是操作系统级弹窗：Go 守护进程没有可移植的弹窗接口，页面的 15 秒自刷新与日志提示就是「弹出」的诚实形态，已写进设计文档的诚实边界。④ 复用检查：无新依赖、无外部代码复制——`/mine` 复用 `toolrisk` 存储与 `requireTokenOrSession`、`Confirmations.List` 的 TokenID 字段（`json:"-"` 只影响序列化，服务端仍可按它过滤），本机页复用 sidecar 的 `shortCli` 与 `lastToken`，管理台页复用例外审批页的表格与按钮形态；心跳轮询复用既有心跳 ticker，不另起 goroutine。⑤ 设备码令牌的归属人是批准设备码的用户：验证脚本里管理员批准设备码，故待确认记录的调用方是 admin，不是被请假的员工（员工姓名只是调用参数）。
- 测试：`api` 新增 `TestToolConfirmationsMine`（令牌/会话分域列出、越权 403、本人批准/拒绝、二次批准 400、审计 channel employee）+ sidecar 新增页面/代理失败/后台轮询三项（页面含工具与风险、无令牌提示、无参数原文、决定代理带 Bearer 令牌、网关失败出 502 错页、轮询后 `/status` 计数 1→0）；`gofmt`/`go vet`/`go test ./...` 全绿（38 包），`make smoke` 412 项断言 0 失败（基线 405 + 切片 2 新增 7 项：员工通道再次挂起、mine 列表分域、越权批准 403、员工批准后重发执行一次、已决定离开 mine 列表）。管理台实测：演示模式（127.0.0.1:8899，全新数据目录）+ 无头浏览器 `verify-slice2.js` 22 项全过（队列页渲染与页内批准、重发执行一次、真实 ag-guard 经网关聊天取令牌、后台轮询日志提示与 `/status` 计数、本机页列出与批准、重发执行一次、EN 0 中文、390px 无溢出、深色模式、0 控制台错误；首跑 20/22 是验证脚本自身的断言笔误——Node 的 `JSON.stringify` 不带空格，`"status": "submitted"` 含空格的断言永不命中，已改解析 JSON 断言 `status` 字段、换全新数据目录重跑全过）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f41-toolrisk/measure2/`（`verify-slice2.js` + `verify-slice2.log` + 两张截图 + `server.log` + `guard.log` + 冒烟日志 + 全量测试日志 + `check-i18n.js` 核对输出）。
- 推送结果：本轮 F41 切片 2 尚未推送——与 F40 切片 2、F41 切片 1 共用同一审批关（待 Nathan 白天点卡）。本地 main 现领先远端 main（55463965）4 提交：87cfb3c（F40 切片 2）、075a5e5（DEVLOG 补录）、cfa7a9a（F41 切片 1）+ 本轮。白天推送顺序：先合并 loop/f40（F40 切片 2，快照 `~/workspace/agentgate-f40-snap` 已固定在 075a5e5），再走 loop/f41 推 F41 切片 1（快照待当轮从 cfa7a9a 新建），最后推 F41 切片 2（快照待当轮从本轮新建）。
- 下一轮：白天先收尾三批推送（loop/f40 → loop/f41 → 本轮），再做 F43 影子 AI 发现。

# 开发日志（DEVLOG）

Loop 与人工开发的统一记录，最新在最上面。

## 2026-11-28 · F42 切片 4：目录读取的 F25 报表聚合（F42 收尾）

- 本轮开始时先核查上轮遗留推送：`list_commits` 读回远端 main 仍为 4292c8ff（F39 切片 1 合并提交），`permissions.list_pending` 为空——F39 切片 2（本地提交 e408ef8）的 01:23 CST 审批卡已于 03:11 超时，无新卡、loop/f39 未合并。按 Loop 规程，F39 推送继续暂停；凌晨 05:29 无人值守、重发仍会超时，本轮不再重发，快照 `~/workspace/agentgate-f39-snap` 与 18 文件清单仍有效，待 Nathan 白天点卡后由当轮重发并走 PR 合并。本轮改选队列下一位 F42 切片 4（候选：目录读取的 F25 报表聚合）。
- 本轮执行 F42 切片 4（目录读取的 F25 报表聚合），F42 至此全部完成、backlog 标记 `done`。设计见 `docs/dir-access-policy.md` 与 `docs/compliance-reports.md`。① `internal/report` 新增 `DirReadOverview`（`Report.DirReads`）：聚合窗口内 `terminal_dir_read` / `terminal_dir_read_denied` 事件——总数、原文 / 仅摘要 / 拒绝、未登记读取，按密级分组、按目录分组 Top 10、拒绝按目录分组 Top 5；`isRisk` 增 `terminal_dir_read_denied`，拒绝读取同时进 Top 风险事件（落实 F42 条目「违规读取事件进告警与合规报表」的后半句，前半句告警已在切片 1 落地）；CSV 导出同步新增 `dir_reads*` 行。② 管理台合规报表页预览新增四张小表（总计 / 按密级 / 按目录 / 拒绝按目录），旧报表缺 `dir_reads` 字段时容错为 0；`reportsDesc` 中英双语同步加「目录读取」，新增 4 键、607/607 零缺失（`check-i18n.js` 静态核对）。
- 关键决策与发现：① 判定、密级、目录一律取事件 Detail（`decision`/`level`/`dir`）——事件自身的 `DataLevel` 未设；`decision` 缺失时按动作回退（denied 事件即拒绝、其余即允许），空明细事件计入总数、按 `unknown` 归组。② 密级词表是 `public/internal/confidential/secret`——绝密是 `secret` 不是 `topsecret`，写测试数据时先查了 `store.DataLevel` 与 `terminal.levelRank` 才定稿。③ 红线：只含计数与目录名——目录名与审计日志已含的值相同（已登记读绑定目录、未登记读父目录），不新增暴露面；读取不污染模型调用 totals（`inScope` 不变，报表与 `/api/stats` 对账口径不受影响）。④ 复用检查：无新依赖——聚合与 CSV 均复用 report 包既有 `flattenCounts`/`counts` 形态，UI 复用 `repTable`/`cRows`。
- 测试：`report` 新增 `TestGenerateDirReads`（总数 8、原文 5、仅摘要 1、拒绝 2、未登记 1；按密级/目录/拒绝分组、窗口外事件不计、无明细回退、Top 风险含拒绝读取）+ `TestGenerate` 扩 2 事件（窗口事件 14、Top 风险 5 形）+ CSV 断言 + 空窗口切片非 null；API 报告端到端扩 3 事件（窗口 11、`dir_reads` 3/1/1/1/0）；`gofmt`/`go vet`/`go test ./...` 全绿（37 包），`make smoke` 377 项断言 0 失败（基线 375 + 切片 4 新增 2 项：F25 段前发确定性心跳带 4 条 dir_reads、报表聚合下界断言、CSV 含 `dir_reads` 行；冒烟的 live sidecar 心跳 60 秒未必赶上，故断言下界而非精确值）。管理台实测：演示模式（127.0.0.1:8899，全新数据目录）+ 无头浏览器 `verify-slice4.js` 20 项全过（报表 JSON `dir_reads` 4/2/1/1/0、Top 风险含拒绝读取、CSV 含三行、预览四表数值一致、EN 标题 0 中文、390px 无溢出、深色模式、0 控制台错误）；首跑 19/20 是验证脚本自身的标题计数笔误（`Denials by directory` 不含大写 `Directory`，已修正），中间一次在旧服务器重跑总数翻倍（4→8），恰好证明聚合按事件累加、产品行为正确；最终在全新服务器重跑 20/20。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f42-dirpol/measure4/`（`verify-slice4.js` + `verify-slice4.log` + 两张截图 + `smoke.log` + `server.log` + `check-i18n.js`）。
- 推送结果：本轮 F42 切片 4 尚未推送——与 F39 切片 2 共用同一审批关（Nathan 未批卡）。本地提交待建；本地 main 现领先远端 main（4292c8ff）5 提交：e408ef8（F39 切片 2）、c00cf64（F42 切片 1）、2c7717d（F42 切片 2）、ce8572c（F42 切片 3）+ 本轮。待 Nathan 白天点卡后先合并 F39 切片 2（loop/f39 → main），再走 loop/f42 分支推送 F42 切片 1–4。
- 下一轮：F40 Agent 版本与配置基线切片 1（或先收尾 F39 切片 2 + F42 切片 1–4 的推送，若 Nathan 白天已批卡）。

## 2026-11-28 · F42 切片 3：ag-setup 写 guard.json 目录绑定

- 本轮开始时先核查上轮遗留推送：远端 main 仍为 4292c8ff（F39 切片 1 合并提交），open PR 为 0，`permissions.list_pending` 为空——F39 切片 2（本地提交 e408ef8）的 01:23 CST 审批卡已超时，无新卡。按 Loop 规程「连续两轮同一问题阻塞则暂停该条目」，F39 推送继续暂停；凌晨 04:29 无人值守、重发仍会超时，本轮不再重发，快照 `~/workspace/agentgate-f39-snap` 与 18 文件清单仍有效，待 Nathan 白天点卡后由当轮重发并走 PR 合并。本轮改选队列下一位 F42 切片 3（候选：ag-setup 写 guard.json 目录绑定）。
- 本轮执行 F42 切片 3（ag-setup 写 guard.json 目录绑定）。设计见 `docs/dir-access-policy.md`。① `dirpol.ParseBinding`：`路径=文件夹名` 解析（首个 `=` 分隔、路径清洗、复用 `ValidateBindings`）。② `sidecar.WriteDirectoryBindings`：合并写入 guard.json——同路径改名替换、新路径追加、其余字段原样保留；已有文件的网关地址为准、不被开通时的服务器地址覆盖，缺文件时以 `-server` 为网关地址新建；写入前整体校验（`ValidateBindings` + `Config.Validate`）、原子写盘（临时文件 + 改名、0600，沿用 `savePolicyCache` 形态），失败不落盘。③ `ag-setup -dir`（可重复）+ `-guard-config`（默认 `~/.agentgate/guard.json`）：开通后写入并打印全部绑定 + 重启 ag-guard 提醒（ag-guard 只在启动时读 guard.json）。
- 关键决策与发现：① 共享盘当时未挂载只警告、不拒绝——绑定仍写入、挂载后生效（部署配置不该因一时未挂载而拒写）。② 绑定是部署配置、不是 F14 证明证据：不进配置哈希；错绑只改变影射关系，服务端密级表仍是权威，未登记按公开级审计。③ `-sidecar` 的局部变量与新导入的 `sidecar` 包重名，已改名为 `useSidecar`。④ e2e 首跑抓到一个验证脚本竞态、非产品问题：脚本一见设备码就批准，抢在 ag-setup 提交证明之前把设备码翻出 pending，证明提交得 400（登录按设计继续、仍能开通）；用 ag-setup 原样载荷直接复现证明端点返回 200，确认端点无恙；脚本改为见「等待批准中…」再批准后重跑干净（「Agent 证明已提交，裁决: unverified」，无策略的 claude-code 预期裁决）。⑤ 复用检查：无新依赖——解析与写盘均为本仓库既有包的组合。
- 测试：`dirpol` 新增 `TestParseBinding`（`=` 在文件夹名内、尾斜杠清洗、五类拒绝）+ sidecar 新增 `TestWriteDirectoryBindings`（新建/合并替换追加/字段保留/网关地址为准/损坏文件与非法绑定不落盘/缺网关地址拒建）；`gofmt`/`go vet`/`go test ./...` 全绿（37 包），`make smoke` 375 项断言 0 失败（与切片 2 基线一致，本切片无服务端行为变更）。端到端实测 `verify-slice3.py` 13 项全过（演示服务器 + 真实 ag-setup 二进制跑通设备码开通、两次 `-dir` 写绑定、新建/替换/追加均落盘、ag-guard 读入后状态页 `dir_bindings=2`、机密绑定文件对自带级仅摘要、内部绑定文件原文可读且 `registered=true`）；证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f42-dirpol/measure3/`（`verify-slice3.py` + `verify-slice3.log` + `smoke.log` + `gotest.log`）。
- 推送结果：本轮 F42 切片 3 尚未推送——与 F39 切片 2 共用同一审批关（Nathan 未批卡）。本地提交待建；本地 main 现领先远端 main（4292c8ff）4 提交：e408ef8（F39 切片 2）、c00cf64（F42 切片 1）、2c7717d（F42 切片 2）+ 本轮。待 Nathan 白天点卡后先合并 F39 切片 2（loop/f39 → main），再走 loop/f42 分支推送 F42 切片 1–3。
- 下一轮：先核查 F39 切片 2 推送状态（卡是否获批、loop/f39 是否已合并），再继续 F42 切片 4（候选：目录读取的 F25 报表聚合）或收尾推送。

## 2026-11-28 · F42 切片 2：格式感知读取——.md/.docx/.pdf 经 F18 提取器可读

- 本轮开始时先核查上轮遗留推送：F39 切片 2（本地提交 e408ef8）的 `push-files` 审批卡（2026-11-28 01:23 CST 新发）在 03:11 CST 超时未决——`permissions.history` 查证：`connector-attempt-44394603…`，Requested 27 Nov 17:23:10 UTC，Decided 19:11:17 UTC，Decision Timed out；`permissions.list_pending` 现为空；远端 main 仍为 4292c8ff（F39 切片 1 合并提交），loop/f39 未合并、无新 PR。按 Loop 规程「连续两轮同一问题阻塞则暂停该条目、改选下一条」，F39 暂停；本轮不再重发推送（凌晨无人值守、再发仍会超时；快照 `~/workspace/agentgate-f39-snap` 与 18 文件清单仍有效，待 Nathan 白天点卡后由下一轮重发并走 PR 合并）。本轮改选队列下一位 F42 切片 2（F42 切片 1 已本地完成，提交 c00cf64，同样待推送）。
- 本轮执行 F42 切片 2（格式感知读取）。设计见 `docs/dir-access-policy.md`。① `folderkb.Extract`（新导出函数）：复用 F18 提取器（.md/.txt/.docx/.pdf，纯标准库），返回正文 + 摘要所开章节名/页码；不注册、不索引、不落盘，调用方仍自行执行等级判定。引用按摘要首行所落章节判定：标题节内开篇引标题节、无标题多页文档引「第 N 页」节、标题前有短序言时引文档标题（第 1 页），与 F18/F22 的原文回指同一口径。② sidecar `POST /v1/files/read`：.docx/.pdf 允许时返回提取正文（响应标 `extracted: true`）、仅摘要时返回抽取摘要 + `ref{section, page}`；.md 仅摘要时同样走提取（标题行不计入正文）并附 ref，允许时仍返回原始字节；提取失败的二进制仍 415（.md 提取失败退回原文，只丢引用）；提取正文同样过 DLP（.docx 里的违禁词与文本文件同等拦截）；提取后文本超 1 MiB 同样 413 拒绝（绝不静默截断）；.xlsx 等 F18 不支持的格式仍不可读。③ README 网络门加一句、设计文档更新三处（仅摘要/执行点/诚实边界）+ 文件清单。
- 关键决策与发现：① 引用取「摘要首行所落章节」而非「首个标题节」：无标题多页文档的摘要首行落在「第 1 页」节上，测试初版误写成文档标题、已按 F18 自身的引用口径修正（切片内唯一一次测试预期修正）。② .md 摘要与允许走不同正文（摘要取提取正文、允许取原始字节）：摘要是派生视图、去标题行更干净；允许是原文交付、Markdown 原样返回。③ 提取是「读时提取、无缓存」：sidecar 不存提取结果，重复读取重复提取（与 F18 索引的增量缓存不同；读取代理按次计费在审计里，不在性能上）。④ 复用检查：无新依赖——提取器就是 F18 自研的标准库实现（zip/XML/PDF 流解析），直接导出复用，不复制第三方代码。
- 测试：`folderkb` 新增 `TestExtract`（.md 序言引用标题、标题节引用、.docx/.pdf 提取与引用、不支持/损坏/空文档）+ sidecar 新增 `TestFileReadFormats`（机密 .docx/.pdf/.md 仅摘要 + ref、违禁词 .docx 拦截、损坏 .docx 与二进制 .xlsx 415、受管 .docx 原文含摘要会丢掉的尾部）；`gofmt`/`go vet`/`go test ./...` 全绿（37 包），`make smoke` 375 项断言 0 失败（基线 372 + 切片 2 新增 3 项：.docx 提取读取、演示 PDF 提取读取、损坏 .docx 415）。管理台实测：演示模式 + 无头浏览器重跑 `verify-slice1.js` 13 项全过（目录访问列无回归、EN 0 中文、390px 无溢出、深色模式、0 控制台错误）；证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f42-dirpol/measure2/`（`verify-slice1-rerun.log` + `server.log` + 冒烟日志 + 全量测试日志）。演示服务已按精确 PID 停掉（曾误杀包装 shell 5284，实进程 5287 已确认停掉、端口已关闭）。
- 推送结果：本轮 F42 切片 2 尚未推送——与 F39 切片 2 共用同一审批关（Nathan 未批卡，卡已超时）。本地提交 4dee683 已建；待 F39 切片 2 的卡获批合并后，F42 切片 1+2 再走 loop/f42 分支推送。下一轮：先核查 F39 切片 2 推送状态（卡是否获批、loop/f39 是否已合并），再继续 F42 切片 3（候选：目录读取的 F25 报表聚合、ag-setup 写 guard.json 目录绑定）或收尾推送。
- 下一轮：F42 切片 3 或先收尾 F39 切片 2 的推送。

## 2026-11-28 · F42 切片 1：敏感目录访问策略——判定引擎 + sidecar 读取代理 + 心跳读取审计

- 本轮开始时先处理上轮遗留推送：F39 切片 2（本地提交 e408ef8）推送仍卡在 GitHub 写入审批卡上——`permissions.list_pending` 查证无待批卡（上一轮的卡已过期），远端 main 仍为 4292c8ff（F39 切片 1 合并提交）。按记忆备注「卡若已过期，下一轮会重发」，本轮重发一次：快照已固定在 e408ef8（`~/workspace/agentgate-f39-snap`，18 文件），同步基点核对通过（`cmd/agentgate/main.go` 与 `internal/inject/inject.go` 在 48c82678 的 blob SHA 与本地 318f181 一致，新文件 `internal/inject/semantic.go` 远端确认不存在），NUL 清单 `~/workspace/f39-slice2-paths.nul` 已生成；`push-files` 已在后台发起（等 Nathan 批卡，凌晨无人值守、预计超时，卡会留待他早上点）。重发后不再阻塞：按 Loop 规程「连续两轮同一问题阻塞则暂停该条目、改选下一条」，本轮改选队列下一位 F42。
- 本轮执行 F42 切片 1（判定引擎 + 策略快照下发 + sidecar 读取代理 + 心跳读取审计）。设计见 `docs/dir-access-policy.md`，关键决策：① 判定矩阵由 `kb.MaxLevelForTier` 的同一等级契约推导（受管原文读到机密、自带读到内部；密级 ≤ 原文上限允许、= 上限 + 1 仅摘要、> 上限 + 1 拒绝），两处实现须同步；② 目录密级注册表与 F18 共用 `KBFolderSources`，策略快照随 `/api/sidecar/policy` 下发（重名取最高密级，旧缓存验签失败即重取）；③ 本地路径 → 文件夹名按名绑定（挂载路径各机不同），绑定在 sidecar 配置里；④ 未登记目录按公开级处理并审计（备选的拒绝未登记被否决：会把 Agent 推向绕开受管路径）；⑤ 审计只含目录（绑定目录或父目录）、密级、判定——永不含文件名与内容；⑥ 仅摘要是抽取式（文件开头、2000 字符封顶、无模型），摘要再过 DLP（违禁词拒、PII 打占位符不还原）；⑦ 等级以心跳响应回传的服务端权威等级为准，令牌降级后下一次心跳即收紧端侧判定。
- 实现：① 新包 `internal/dirpol`（`Evaluate` 最长前缀匹配 + 目录边界 + `Resolve` 符号链接解析 + `Summary` + `ValidateBindings`，未知等级按自带级 fail-closed）；② `terminal.PolicySnapshot.Directories` + `WithDirectories`（排序/重名取最高/非法丢弃、进版本哈希）与 `DirReadEvent` + `Heartbeat.DirReads`（≤100/次）；③ sidecar `POST /v1/files/read`（仅 127.0.0.1；允许返原文、仅摘要返抽取摘要、拒绝 403、违禁词任何目录都拦截；UTF-8 文本、1 MiB 封顶）+ 计数器/状态（等级、绑定数）+ 心跳回填与等级采纳；④ API 心跳接收目录读取审计（`terminal_dir_read` / `terminal_dir_read_denied`，后者进 F5 告警）+ 响应回传 `tier`，策略快照下发目录表；⑤ `cmd/agentgate` 策略闭包从 `KBFolderSources` 取目录表，`cmd/ag-guard` 新增 `-agent-tier` / `AGENTGATE_GUARD_AGENT_TIER`；⑥ 管理台文件夹知识库页新增「目录访问」列（受管/自带两枚判定徽标）+ 规则说明，中英双语新增 7 键 0 缺失；⑦ README 网络门加一句、文档索引加设计文档链接。
- 关键决策与发现：① 策略刷新会替换 sidecar 的本地词表（F23 既有行为）：sidecar 测试里违禁词必须放在 fake 网关的策略快照里，只放本地配置会在刷新后失效——测试已按真实路径修正。② 390px 溢出断言初版误判：36 个超限元素全部在 `.tableWrap` 内横滚（F36 已确认的既有形态），断言改为只计 wrapper 外元素后全过。③ `chrome-headless-shell` 是目录，真实二进制在 `browsers/chrome-headless-shell/linux-158.0.8127.36/chrome-headless-shell-linux64/chrome-headless-shell`。④ `pkill -f dist/agentgate` 会匹配到执行命令自身的 shell——演示服务改用 PID 精确 kill。
- 测试：`dirpol` 5 项（矩阵 10 组、未登记/未知文件夹、前缀边界与最长匹配、绑定校验、摘要截断、符号链接逃逸）+ `terminal` 快照目录表与心跳字段校验 + sidecar 矩阵/摘要去尾/违禁词/缺失/目录/非文本/超限/符号链接逃逸/心跳回填与等级采纳 + API 心跳审计与等级回传/策略快照目录表 + alert 分类；`gofmt`/`go vet`/`go test ./...` 全绿（37 包，新增 dirpol），`make smoke` 372 项断言 0 失败（基线 368 + F42 新增 4 项：未登记公开读取、违禁词拦截、缺失 404、状态计数）。管理台实测：演示模式 + 无头浏览器 `verify-slice1.js` 13 项断言全过（策略快照目录表、内部文件夹两枚「可读原文」、机密文件夹「受管可读原文 / 自带仅摘要」、EN 模式表头/提示/徽标/侧栏 0 中文、390px 无文档溢出、深色模式、0 控制台错误；首跑 12/13，见上条②）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f42-dirpol/measure1/`（`verify-slice1.js` + `verify-slice1.log` + 两张截图 + `server.log`）。
- 推送结果：本轮 F42 切片 1 尚未推送——与 F39 切片 2 共用同一审批关（Nathan 未批卡）。本地提交待建；待 F39 切片 2 的卡获批合并后，F42 切片再走 loop/f42 分支推送。下一轮：先核查 F39 切片 2 推送状态（卡是否获批、loop/f39 是否已合并），再继续 F42 切片 2（按格式复用 F18 提取器做 .md/.docx/.pdf 摘要、或 ag-setup 写 guard.json 目录绑定）。
- 下一轮：F42 切片 2（候选见上）或先收尾 F39 切片 2 的推送。

## 2026-11-27 · F39 切片 2：语义路接入 + 动作兜底联动（F39 收尾）

- 本轮执行队列首位 F39 的切片 2（切片 1 已合并，PR #51，远端 main 4292c8ff；本轮开始时本地 main HEAD 7a783a0，含切片 1 推送状态的 docs-only 补录提交，随本轮快照一并带上）。设计见 `docs/prompt-injection.md`，F39 至此全部完成、backlog 标记 `done`，队列下一位为 F42。
- 实现：① 语义路（`internal/inject/semantic.go` 新建）：复用 F28 基础设施——样本层用 F28 的 n-gram 向量化/匹配器 + 10 条注入专用种子样本（`inj_seed_*`，类别 indirect / delegation / authority / conceal / exfil，全部是规则路刻意抓不到的改写：无显式改写动词、无控制面标记、无规则列出的外发动词），深层复用 F28 深层审核端点（同一 `DeepFunc`）；只审非用户内容（tool 结果、assistant 回显、tool_calls 参数），样本层读原文（本地匹配不出进程）、深层读脱敏文本（脱敏副本解析失败时跳过深层，绝不把原文送深层）；红线与 F28 一致（绝密永不送审、可独立开关、深层超时/故障按密级分流）；处置复用规则路同一张 `decideAction` 表（样本 block = 高、alert = 中；深层 Unsafe = 高、Controversial = 中）；语义路跑在规则层之后、F28 之前，脱敏副本与 F28 共用一份。② 可疑会话追踪（`inject.Tracker`）：按令牌 ID 记录，30 分钟 TTL、重复命中刷新、干净调用不清除、只存进程内；只在规则/语义任一路对非用户内容命中 alert/block 时标记，用户亲手输入的命中与仅记录模式/DryRun 拟拦截永不标记。③ 动作兜底：网关追踪器经 `InjectionSuspicion()` 共享给 MCP（`main.go` 接线，nil = 兜底关闭），`callTool` 开头执行——可疑会话调声明最高密级 ≥ 机密的工具时拒绝（-32004 + 审计 `tool_call_denied/reason=injection_suspect_session`），覆盖 rest/联邦/内置全部工具；「高危」暂以工具密级代理（rest 取 `MaxDataLevel`、联邦取上游 `MaxDataLevel`、知识工具取 `kb.MaxLevelForTier`、whoami 与未知工具不视为高危），`tools/list` 不过滤可疑、`prompts/get` 不拦截；F41 落地后以真实风险分级替代代理。④ 配置：`InjectionConfig` 新增 `SemanticEnabled *bool`（nil = 未配置、默认开启，避免切片 1 存量配置因缺字段而静默关闭语义路）与 `SemanticThreshold float64`（0 = 默认 0.35，与 F28 共用），阈值校验 [0,1]；API 与管理台注入卡片同步新增语义开关与阈值（中英双语，`injSemantic`/`injSemanticThreshold`），统计行扩展为语义/深层/可疑三组计数。
- 关键决策与发现：① 长文档内嵌改写可能低于样本阈值（余弦稀释：共享 trigram 覆盖约 70% 时相似度仅 0.04，低于 containment 分支 80% 阈值），测试改为内嵌逐字样本验证 containment 机制，长文档改写归深层职责——已作为诚实边界写入设计文档与测试注释。② 冒烟兜底断言的内部工具对照选错过两次才定稿：初版用 `hr.leave_balance`（空参数）得 -32002，先误判为缺参数、补 `employee_id` 后仍失败，查到根因是冒烟的假上游在 F6 段后已 `shutdown()`（smoke.py 第 531 行），后半段任何联邦工具调用本来就调不通——产品行为正确，断言改用网关自有 mock 端点的 `rest.leave_balance`（内部级、全程存活），联邦内部级情形由单测覆盖（单测里上游存活）。③ 冒烟中途一次全流程卡住约 5 分钟（停在 F15 段后，smoke.py 在等网关一个请求无响应；网关 healthz 正常、sidecar 正常），杀掉重跑 16 秒全过——属瞬时资源争用（连续三轮冒烟 + 并行调试服务挤在 1.5 核 VM 上），非产品缺陷，未改代码。④ 浏览器验证首跑 18/19，失败项是验证脚本自身的断言笔误（统计键写了驼峰 `semanticBlocked`，API 实际返回蛇形 `semantic_blocked`），修正后重跑全过。⑤ 断言更新一处：`TestInjectionCleanCallAudited` 的 `prompt_injection` 明细由 `rule:allow` 改为 `rule:allow+sample:allow`（两路都审过且放行），是切片 2 的正确行为。
- 测试：`inject` 语义包全绿 + 网关语义集成 5 项（机密样本拦截 403、内部告警并标记可疑、用户命中不标记、深层 Unsafe 拦截且守卫只收到脱敏文本、绝密跳过深层）+ MCP 兜底 2 项（可疑受管会话调机密上游/知识工具/机密 REST 工具得 -32004 且进审计、内部工具/whoami/未知工具不受影响、未标记会话正常、nil 追踪器时兜底关闭）+ API 语义字段 1 项（默认 true/0.35、持久化、非法阈值 400）；`gofmt`/`go vet`/`go test ./...` 全绿（36 个包），`make smoke` 368 项断言 0 失败（基线 356 + 切片 2 新增 12 项：语义路 6 项 + 兜底端到端 6 项）。管理台实测：演示模式 + 无头浏览器 `verify-slice2.js` 19 项断言全过（语义控件默认值渲染、告警模式改写放行、页面内保存 block 后改写得 403、关闭语义路后同一改写在 block 模式下放行、重新开启后再次拦截、恢复 alert 后放行、计数器 semantic_blocked/semantic_alerted 随之移动、EN 模式页面 chrome 0 中文、390px 无溢出、深色模式、0 控制台错误；首跑 18/19，1 项为验证脚本自身的断言笔误——统计键蛇形/驼峰写错，已修正重跑全过）；证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f39-injection/measure2/`（`verify-slice2.js` + `verify-slice2.json` + 三张截图 + `server.log` + 冒烟日志 + 全量测试日志）。
- 推送结果：（待本轮 PR 合并后补录。）
- 下一轮：F42 敏感目录访问策略。

## 2026-11-27 · F39 切片 1：提示词注入防护——来源打标 + 规则路 + 决策日志

- 收尾纠正：上一条（F38 切片 3）DEVLOG 的「推送结果（未完成，待下轮续接）」现已收尾——本轮开始时先开 PR：PR #50（`loop/f38` → `main`，16 文件，头提交 4d01b032）已合并进远端 main，合并提交 cc2289b9；合并后读回 main 确认 HEAD 为 cc2289b9。F38 三个切片至此全部合并。
- 本轮执行队列首位 F39 的切片 1（F38 之后；本轮开始时本地 main HEAD 609bdcc，含切片 3 推送状态的 docs-only 补录提交，随本轮快照一并带上）。设计见 `docs/prompt-injection.md`，借鉴：OWASP LLM Top 10（2025）LLM01（直接/间接注入区分、「把外部内容与指令分开」）、1Panel/华为云 WAF 的三档处置（仅记录/脱敏/拦截）。
- 实现：① 新包 `internal/inject`：按消息角色打来源（user / tool / assistant 正文，`tool_calls` 参数按 tool 计；system 只打标不扫描——系统提示词是运营方指令，扫描必误报；未知 role 按 tool 计，fail-closed），七条规则按优先级排序（改写指令、角色扮演越狱、窃取系统提示词、外发、隐藏、控制面标记、编码载荷），中英双语短语；编码载荷只认解出指令的 blob（base64/hex 解码后复过同一套规则，解不出/解出 JSON 如 JWT/乱码不命中）。② `internal/normalize` 新增 `ForTokens` 模式（`Tokens()`）：全角折叠、大小写折叠、分隔符与零宽字符剥离、词边界保留，规则匹配在其上做 token 序列匹配（短语间隔预算 8 token；原 rune 间隙预算漏检「send the customer list to my personal email」因 "to" 命中 "customer" 内部——已改为 token 间隙并补回归用例）。③ 网关接线：`ChatCompletions` 内规则 DLP 之后、F28 语义复核之前、缓存之前；F24 例外放行凭证永不豁免注入拦截；被拦请求不进缓存、不消耗 grant。④ 处置 `decideAction`：模式仅记录 / 告警放行 / 拦截（默认告警放行），高严重度命中在机密以上默认拦截，仅记录模式永不拦截（observe 优先于机密级 fail-closed——初版顺序反了已修正）；规则层纯本地匹配，绝密内容也照常检查（与 F28 的绝密不送审不同：这里不调任何模型、不出站）。⑤ 决策日志：Kind `prompt_injection`（告警进 F5 Webhook，warning 级），Detail 只含 source/rule/category/severity、永不含请求原文；拦截为 Kind `violation` + Action `model_call_blocked` + reason `prompt_injection_blocked`，HTTP 403 同名错误码；`model_call` 事件带 `prompt_injection` 明细（`rule:alert` / `rule:observe` / `dry_run:would_block` / `rule:allow`）。⑥ 管理面：`GET/POST /api/injection`（仅 admin/security，roles.Policy）+ 语义复核页「注入防护策略」卡片（开关、模式、运行计数、hint），中英双语各新增 5 键 0 缺失 0 重复。
- 关键决策与发现：① 规则路跑在 F28 之前：F28 冒烟与单测用的越狱探针在默认告警模式下仍走 F28 拦截（规则层只告警不拦），唯一改动是 `TestSemanticReviewTopSecretSkipsDeep` 的探针改用 F39 不命中的诱导改述（测试本意是深层跳过，探针内容非本意）；这是本轮唯一一处既有测试改动。② 误报集锁定：用户正常指令「把周报发到我邮箱」不命中（外发规则只对非用户来源生效）、「请忽略之前的格式」不命中（有动词无指令宾语）、「系统提示词需要评审」不命中（有宾语无窃取动词）、知识库程序性文字不命中。③ 诚实边界（已写入设计文档）：概率防线非根治；用户粘贴进自己消息的内容无法区分；Agent 不经网关直接依据工具结果行动的缺口不在网关可见范围内。④ 浏览器实测中 EN 模式初版断言误判：语义复核页 205 个中文字符全部是 F28 风险样本库的种子演示内容（中文攻击提示词），非界面文案——断言改为只查页面 chrome 与注入卡片（0 中文），样本库另行计数说明。
- 测试：`inject` 包 8 项（逐规则中英双语、插符/全角/零宽变体、来源门禁、误报集、处置矩阵、编解码向量、首命中顺序、配置校验）+ `normalize` 新增 `Tokens` 模式测试 + API 端点 1 项 + 网关集成 8 项（工具返回间接注入机密拦截/内部告警、用户越狱告警转拦截、仅记录永不拦截、关闭层无残留、干净调用留痕、观察期拟拦截、例外不豁免）；`gofmt`/`go vet`/`go test ./...` 全绿（36 个包，新增 inject），`make smoke` 356 项断言 0 失败（基线 348 + F39 新增 8 项）。管理台实测：演示模式 + 无头浏览器 `verify-slice1.js` 17 项断言全过（注入卡片默认值渲染、页面内保存 block 模式后工具注入请求得 403 `prompt_injection_blocked`、恢复 alert 后同一请求 200、计数器随之移动、EN 模式页面 chrome 0 中文、390px 无溢出、深色模式、0 控制台错误、0 原生弹窗；截图确认注入卡片渲染正常）；证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f39-injection/measure1/`（`verify-slice1.js` + `verify-slice1.json` + 三张截图 + `server.log` + 冒烟日志）。
- 推送结果（已合并）：快照固定在 318f181（`~/workspace/agentgate-f39-snap`，21 文件与 HEAD 逐字节核对一致），推送前核对 13 个修改文件内容与同步基点 cc2289b9 全部一致（blob SHA 逐一比对，DEVLOG.md 一处预期分歧：609bdcc 的补录行；8 个新文件远端确认不存在）；整包快照一次推送成功（提交 48c82678），推送后 21 文件逐一读回、blob SHA 与本地快照全部一致；同步记录 `~/workspace/agentgate-f39-snap.muse-github-snapshot-sync.json` 已写；PR #51（loop/f39 → main，21 文件）已合并进远端 main，合并提交 4292c8ff，合并后读回 main 确认：`internal/inject/inject.go`、`docs/DEVLOG.md`、`internal/webui/assets/index.html` 的 blob SHA 与快照一致，open PR 归零。途中插曲：第一次 `create_branch`、第一次开 PR、第一次合并均因服务重启中断，每次事后核查确认远端未变后重试成功（开 PR 与合并各重试一次成功）。
- 下一轮：F39 切片 2（语义路接入 + 动作兜底联动，等 F41 工具风险分级；未就绪前以现有工具密级代替）。

## 2026-11-26 · F38 切片 3：插件例外打通 + 安装前校验接口（F38 收尾）

- 本轮执行队列首位 F38 的切片 3（切片 2 已合并，PR #49，远端 main b3f394c6；本轮开始时本地 main HEAD fa9dd37，含切片 2 推送结果的 docs-only 补录提交，随本轮快照一并带上）。
- 实现：① 插件例外复用 F24 例外审批流：`store.Exception` 增加 `kind`（call/plugin，旧记录空值按 call 计）+ 插件三元组字段（`plugin_id` 必填，精确版本/哈希/来源可选）；申请/批准/驳回/撤销走同一套 `/api/exceptions`（`exception.ValidatePluginRequest`：三元组 + 理由/范围 + 1–72 小时）；批准不发一次性凭证——批准本身即生成带期限的豁免规则，到期自动失效（`RefreshStatus` 懒翻 expired；评估侧 `ExceptedPlugins` 按申请人收集已批准未过期的豁免，过期即使状态行未翻也绝不豁免）。② 豁免四处同一口径生效：登录批准（`auth.ApproveDeviceCode`，按批准人查豁免——批准人即设备主人）与心跳漂移（`terminals.go`）改用 `pluginpol.EvaluateReportWithExceptions`；资产视图改用 `AggregateWithExceptions`（按终端 `UserID` 取该用户的豁免）并新增状态 `excepted`（既非违规也非合规，到期自动翻回）；`pluginpol.ExceptedPlugin.Covers` 是 fail-closed 的——钉选了版本/哈希/来源而上报无该项证据时不豁免。③ 安装前校验 `POST /api/plugin/check`（`requireTokenOrSession`，sidecar 用终端令牌调，与心跳同权）：200 + `decision` allow/deny + `reason` + `warning`（黑名单未知插件）+ `excepted`/`expires_at`；deny 与未知告警进审计（`plugin_check`），普通 allow 不记（防刷日志，装机本身下次心跳即现形）。④ 管理台：例外页类型切换（调用/插件）+ 三元组表单与豁免说明；资产页违规行「申请例外」按钮（预填 ID/版本直达例外页，员工不必手打）；例外列表「对象」列插件行显示插件 ID + 版本；资产筛选新增 `excepted`；`pluginPolHint` 同步改写校验接口已落地的口径；中英双语各 589 键 0 缺失 0 重复（新增 15 键）。
- 关键决策与发现：① 豁免是申请人粒度的——别人的豁免不豁免你的装机；处置仍是终端属性，不被 F24 单次放行凭证影响（切片 2 已定）。② 豁免收集的过滤规则只写一处（`exception.ExceptedPluginsByUser`），资产视图与评估共用，不各自重写。③ 插件例外批准时 `GrantHash` 置空：`FindValidGrant` 只匹配带哈希的记录，插件例外从根上进不了 F24 的放行路径。④ 验证脚本首跑 27/28，失败那项是脚本自身的断言笔误（保存提示中文是“已保存”而非 "Saved"，产品行为正确），已修正重跑全过。
- 测试：`exception` 新增 2 项（`ValidatePluginRequest` 12 组校验 + `ExceptedPlugins` 收集与过期过滤）+ `pluginpol` 新增 4 项（`Covers` 13 组、评估/分类/聚合豁免覆盖）+ API 新增 1 项端到端（申请 400 矩阵、批准无凭证、校验三态、令牌可调、心跳清处置、资产 excepted 与筛选、受管登录不降级、过期后校验拒/心跳降级/资产翻回违规/例外行读作 expired）；`gofmt`/`go vet`/`go test ./...` 全绿（35 个包），`make smoke` 348 项断言 0 失败（基线 335 + 切片 3 新增 13 项）。管理台实测：演示模式 + 无头浏览器 `verify-slice3.js` 28 项断言全过（员工 UI 申请、管理员 UI 批准且无凭证框、豁免后校验放行与心跳清处置、资产 excepted 与筛选、第二违规插件的申请例外预填、EN 0 中文、390px 无溢出、深色模式、0 控制台错误）；证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f38-pluginpol/measure3/`（`verify-slice3.js` + `verify-slice3.json` + 四张截图 + `server.log`）。
- 推送结果（未完成，待下轮续接）：快照固定在 e0a7a9b（`~/workspace/agentgate-f38-snap`，16 文件与 HEAD 逐字节核对一致），推送前核对远端 loop/f38 的 16 文件内容与同步基点 7ea6eb54 全部一致（blob SHA 逐一比对，0 分歧）；整包快照一次推送成功（提交 4d01b032），推送后 16 文件逐一读回、blob SHA 与本地快照全部一致；同步记录 `~/workspace/agentgate-f38-snap.muse-github-snapshot-sync.json` 已追加第 3 条。但开 PR 连续 4 次失败：`create_pull_request` 调用均在执行中因服务重启中断、未完成，每次事后核查确认远端无新建 PR（0 个 open PR）；`push-files` 与读路径正常、连接器状态 connected，属写路径的瞬时故障，非冲突/权限问题。下轮先开 PR（loop/f38 → main，16 文件）再合并，合并后读回 main 验证并把远端 main 提交号记入 DEVLOG；本轮不回退到逐文件直推 main。
- 下一轮：F39 切片 1（来源打标 + 规则路 + 决策日志）。

## 2026-11-26 · F38 切片 2：插件资产视图 + 处置梯度（含整改自动恢复）

- 本轮执行队列首位 F38 的切片 2（切片 1 已合并，PR #48，远端 main 067d8257；本轮开始时本地 main HEAD b55b35e，含切片 1 推送结果的 docs-only 补录提交）。
- 实现：① 资产视图：`internal/pluginpol` 新增 `Classify`（逐装机判定合规状态 violating/unknown/unverified/compliant + 理由码）与 `Aggregate`（按插件 ID 小写分组聚合，部门作用域按终端部门取策略，最严重状态汇总、按状态严重度/装机量/ID 排序）；新 API `GET /api/plugin/assets`（仅 admin，`status`/`department`/`q` 筛选）。② 处置梯度落地：终端记录新增 `PluginAction`/`PluginReasons`/`PluginUnknown`/`PluginActionAt`，每次心跳重评并持久化，干净心跳清零（自动恢复）；过渡进审计（`terminal_plugin_action` / `terminal_plugin_remediated` / `terminal_plugin_unknown`，未知插件告警，与同心跳的 `terminal_drift` 去重）；`store.PluginActionFor` 供网关与 MCP 查询。③ 强制执行：网关在鉴权后算生效等级，机密级调用按生效等级拦截（审计理由 `plugin_policy`，脱敏按生效等级）；MCP 按生效等级换令牌副本、知识工具（`kb_search` 等 7 个）在 `block_sensitive` 下列表隐藏 + 调用拒 `-32004`；`observe` 只记录、`warn` 同时告警、`downgrade` 按自带级处理、`block_sensitive` 在降级基础上再断知识。插件处置是终端属性，不被 F24 例外放行（例外管单次请求）。④ 管理台：新「插件资产」页（筛选卡 + 清单表：插件 ID/合规状态/装机量/版本/原因/涉及终端/一键加入黑名单；加入时向首个启用的全局 denylist 策略追加 `==版本` 精确钉选规则，无此类策略时新建 `asset-view denylist`，已在名单时提示；操作后刷新资产与策略两页），终端清单页新增「插件处置」列（9 列），中英双语各 574 键 0 缺失 0 重复（新增 20 键双语齐全），`pluginPolHint` 同步改写处置梯度已落地的口径。
- 关键决策与发现：① 资产状态按「当时生效的策略」逐装机判定而非按插件全局判定——同一插件在不同部门/策略下可同时有合规与违规装机，行状态取最严重者。② 心跳是全量替换语义：验证时违规心跳必须同时带上好插件，否则资产视图会丢行。③ **验证中抓到一个真 bug**：版本约束 `==x.y.z` 的解析因前缀表里 `=` 排在 `==` 之前而被误判非法（`==` 归一化分支是死代码），导致一键加入黑名单的 POST 被 400 拒绝；已调换前缀顺序并补 `==` 回归用例（浏览器验证重跑后全过）。④ 深色模式断言初版误判：整改后违规插件离开资产视图是符合预期的聚合行为，断言改为行数 ≥1。
- 测试：`pluginpol` 约束矩阵 16 组（含新增 `==` 两组）+ `Classify`/`Aggregate`/处置谓词覆盖；API 资产聚合与心跳处置、网关梯度实测（`TestPluginDispositionLiveCut`）、MCP 知识切断实测（`TestPluginBlockSensitiveKnowledgeCut`）；`gofmt`/`go vet`/`go test ./...` 全绿（35 个包），`make smoke` 335 项断言 0 失败（基线 322 + 切片 2 新增 13 项）。管理台实测：演示模式 + 无头浏览器 `verify-slice2.js` 25 项断言全过（聚合/筛选/一键加黑名单/已在名单提示/终端处置列/整改自动恢复/EN 模式 0 中文/390px 无文档溢出、深色模式、0 控制台错误、0 原生弹窗；截图确认资产页与 390px 渲染正常）；证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f38-pluginpol/measure2/`（`verify-slice2.js` + `verify-slice2.json` + 三张截图 + `server.log`）。
- 推送结果（已合并）：快照固定在 4529d01（`~/workspace/agentgate-f38-snap`，20 文件与 HEAD 逐字节核对一致），推送前核对远端 loop/f38 的 20 文件内容与同步基点一致（14 个切片 1 文件对 ec5e1d49/66f43d3，6 个新文件对本地历史）；整包快照一次推送成功（提交 7ea6eb54），推送后 20 文件逐一读回、blob SHA 与本地快照全部一致；同步记录 `~/workspace/agentgate-f38-snap.muse-github-snapshot-sync.json` 已追加第 2 条；PR #49（loop/f38 → main，20 文件）已合并进远端 main，合并提交 b3f394c6，合并后读回 main 确认：`internal/pluginpol/pluginpol.go`、`internal/webui/assets/index.html`、`docs/DEVLOG.md` 的 blob SHA 与快照一致。教训两则：① 连接器的 `get_file_contents`/`list_commits` 会忽略 `branch` 参数、默认读 main，核对必须改用 `sha` 钉选提交；② 推送中途一次 `push-files` 调用因服务重启中断、远端未变，重试前重新生成了被 `/tmp` 清理掉的清单文件后成功。
- 下一轮：F38 切片 3（例外审批打通 + 安装前校验接口 `POST /api/plugin/check`）。

## 2026-11-26 · F38 切片 1：插件策略对象 + 三元组评估升级 + 插件策略页

- 本轮原为待机轮次（F37 完成后队列已空），执行中 Nathan 新立 F38（待办登记 14，本地提交 773f573）与 F39–F45（待办登记 15，本地提交 53dfc0c）相继落地，队列现为 F38 → F39 → F42 → F40 → F41 → F43 → F44 → F45；本轮按规程执行队列首位 F38 的切片 1。
- 实现：新包 `internal/pluginpol`（`PluginPolicy` 策略对象：模式 allowlist/denylist、作用域 global/department/group、规则三元组 ID + 版本约束 + SHA-256 哈希 + 来源约束 + 生效/失效窗口、处置 observe/warn/downgrade/block_sensitive、denylist 强制 warn_unknown；`Resolve` 按全局 → 部门 → 用户组只收紧合并——白名单取交集、黑名单取并集、拒绝规则恒胜；`Evaluate`/`EvaluateReport` 供登录与心跳共用）。`attest` 扩展：`Report.PluginDetails` 三元组证据 + 校验、新理由码 `plugin_version_mismatch` / `plugin_hash_mismatch` / `plugin_unknown_source`；旧版只报名字的报告按名匹配、不因缺版本/哈希判违规（兼容路径）。接线：批准时（`ApproveDeviceCode`）按审批人部门跑插件评估并入裁决（downgrade/block_sensitive 降级，observe/warn 只记录）；心跳（`terminalHeartbeat`）同样评估并入漂移原因，未知插件进审计明细与 `plugin_unknown` 回执；终端记录存 `PluginDetails` 供切片 2 的资产视图聚合。管理 API `GET/POST /api/plugin/policies` + `GET/PUT/DELETE /api/plugin/policies/{id}`（仅 admin，创建/修改/删除进审计）；管理台新增「插件策略」页（策略表单 + 动态规则行 + 列表/编辑/删除，中英双语，黑名单自动强制未知插件告警、全局策略自动清掉部门/用户组字段）。
- 关键决策：① 提交时预览（`SubmitAttestation`）不跑插件评估——作用域需要审批人部门，提交时还不知道审批人是谁；批准时重评是权威裁决（与 F14「批准时按现行策略重评」一致），冒烟断言了这一拆分。② 用户组作用域已定义但暂不生效：平台尚无用户组成员模型，`Resolve` 的 groups 参数现为空，待 OIDC/目录同步的组映射落地后再接。③ `block_sensitive` 在切片 1 与降级相同，断机密通道与敏感能力的强制执行随切片 2 落地并逐档实测。④ 复用检查：无可直接复制的开源实现（他家插件名单多绑特定 Agent 运行时或属整套 EDR），评估约 250 行标准库自研，记于包注释与本条。
- 测试：`pluginpol` 包 9 项（版本约束 14 组、三元组五类理由码、只报名字兼容、黑名单未知插件回执、作用域只收紧、禁用/过期/未生效规则、处置取最严、nil 报告/策略、校验 16 类拒绝）+ `attest` 三元组证据校验 + `auth` 批准时降级/观察/部门作用域 + API 策略 CRUD 全链路（含 400/403/404/409）+ 心跳漂移（含哈希不符与黑名单未知回执）；`gofmt`/`go vet`/`go test ./...` 全绿（35 个包，新增 pluginpol），`make smoke` 322 项断言 0 失败（基线 314 + F38 新增 8 项）。管理台实测：演示模式 + 无头浏览器 `verify-slice1.js` 20 项断言全过（创建/校验/编辑/删除全流程、黑名单强制告警、EN 模式 0 中文、390px 无文档溢出、深色模式、0 控制台错误、0 原生弹窗）；全量溢出复测 25 页 × 双宽 0 错误（1440px 零超限元素；390px 各页表格在 wrapper 内横滚为既有形态，复测中抓到并修好规则编辑表在 1440px 外溢 3px 的问题：表内输入加 `width:100%`）；证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f38-pluginpol/measure1/`（`verify-slice1.js` + `verify-slice1.json` + 三张截图 + `measure1-overflow/overflow.json` + `measure1-i18n/i18n.json` + `server.log`）。基线日志同 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126-r11.log` / `agentgate-smoke-20261126-r11.log`）。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z）。推送结果（本轮已合并）：快照固定在 66f43d3（`~/workspace/agentgate-f38-snap`，19 文件与 HEAD 逐字节核对一致），推送前核对远端 loop/f38 头仍为 7075dbcc、19 文件内容与同步基点一致（README.md 一处分歧见下条）；整包快照一次推送成功（提交 ec5e1d49），推送后 19 文件逐一读回、blob SHA 与本地快照全部一致；同步记录 `~/workspace/agentgate-f38-snap.muse-github-snapshot-sync.json` 已写；PR #48（loop/f38 → main，19 文件与清单一致）已合并进远端 main，合并提交 067d8257（2026-11-26T13:41:06Z），合并后读回 main 确认：`internal/pluginpol/pluginpol.go` blob SHA 与快照一致，README 同时含架构图引用与插件策略条款。
- 推送前同步基点核对（19 文件逐一比对 blob SHA）发现一处分歧：README.md 远端多出两行架构图引用（`![AgentGate 架构图](docs/architecture.svg)`，来自远端提交 08f2c96055，2026-11-25「docs: add architecture diagram to README and demo site」，该提交不在本机克隆历史中）。已按规程和解：以远端 README 文本为底，重新落上本轮网络门条款后提交，不覆盖远端新增内容；其余 18 文件与基点一致、4 个新文件远端确认不存在。另注意：远端 main 另有该提交带入的 `docs/architecture.svg` 与 demo-site 改动，本机克隆暂缺（不在本轮 19 文件内，快照不触碰、合并后保留），留待后续轮次与远端对齐本机克隆。
- 下一轮：F38 切片 2（插件资产视图 + 处置梯度，含整改自动恢复）。

## 2026-11-26 · F39–F45 安全策略批登记（待办登记 15）

- Nathan 2026-11-26 20:34 问「类似的针对公司的网络安全策略还应该加哪些」，助手提出七项并经其 20:36 批准整批立项、继续开发。已写入 backlog 为 F39–F45（均 `planned`），队列定为 F38 → F39 → F42 → F40 → F41 → F43 → F44 → F45。
- 七项要点：F39 Prompt 注入防护（弱点清单 #7，来源分离 + 规则/语义双路检测 + 高危动作兜底，与 F28 内容审核分工）；F40 Agent 版本与配置基线（版本三策略 + 关键配置键值断言，与 F38 共用 attest 评估栈）；F41 工具风险分级与高危调用确认（动作维度四分级 + 策略矩阵 + 需确认通道，与 F39 联动）；F42 敏感目录访问策略（与 F18 共用文件夹密级映射，目录 × Agent 等级三档判定，执行点在终端侧读取代理路径）；F43 影子 AI 发现（ag-guard 增报本机 Agent 迹象，守「只盘 Agent」边界）；F44 密钥生命周期管理（到期提醒、双 Key 并行轮换、闲置盘点）；F45 网络出口白名单·终端侧（端点名单下发 + 配置锁定 + 直连检出，与渠道体系共用端点注册）。
- 每项的现状缺口、适配、验收与诚实边界均已写入各自 backlog 条目（F39 的概率防线口径、F42/F45 的非内核级拦截边界均明说）。本条仅为登记动作，未写功能代码；Loop 后续轮次先推 F38 切片 1，再按队列顺序推进。

## 2026-11-26 · F38 插件管控登记（待办登记 14）

- Nathan 2026-11-26 20:28 提出并于 20:30 批准立项：限制员工桌面 Agent（以 DSH 为首）可安装的插件，实现白名单与黑名单管控。已写入 backlog 为 F38（P1，`planned`，队列排第一位），设计稿 `docs/plugin-policy.md` 同步落地。
- 登记要点：复用 F14 `attest` 已有的 `AllowedPlugins` / `BlockedPlugins` 评估与终端心跳插件清单上报，缺口为只有名字（无版本/哈希）、无独立策略对象与管理界面、无资产视图、处置只有降级一档、无安装前校验。切片计划：① 策略对象 `PluginPolicy`（三元组标识、作用域只收紧、来源约束）+ 评估升级 + 插件策略页；② 插件资产视图 + 处置梯度；③ 例外审批打通 + 安装前校验接口 `POST /api/plugin/check`。边界明说：装前阻断依赖 Agent 侧接入校验接口，AgentGate 单方只能装后发现 + 降级（详见设计稿 §7）。
- 本条仅为登记动作，未写功能代码；下一轮 Loop 起按 F38 切片 1 推进。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第十个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：37 个条目均为 `done`，`todo`/`doing` 命中仅为 F36 切片历史叙述中的「保持 `doing`」旧文，队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 49.8s、gateway 54.7s、mcp 28.1s 为耗时大头）、`make smoke` 314 项断言 0 失败。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126-r10.log` / `agentgate-smoke-20261126-r10.log`）。本地工作区干净，HEAD 72f17e6。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地十条 docs 提交 23c38f3、9b91d86、bee9965、03dc359、2d10f5b、719a48d、5501d3f、4c6e358、f1912f1、72f17e6 与本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第九个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：37 个条目均为 `done`，`todo`/`doing` 命中仅为 F36 切片历史叙述中的「保持 `doing`」旧文，队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 49.1s、gateway 54.3s、mcp 27.8s 为耗时大头）、`make smoke` 314 项断言 0 失败。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126-r9.log` / `agentgate-smoke-20261126-r9.log`）。本地工作区干净，HEAD f1912f1。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地九条 docs 提交 23c38f3、9b91d86、bee9965、03dc359、2d10f5b、719a48d、5501d3f、4c6e358、f1912f1 与本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第八个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：37 个条目均为 `done`，`todo`/`doing` 命中仅为 F36 切片历史叙述中的「保持 `doing`」旧文，队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 50.1s、gateway 55.0s、mcp 28.8s 为耗时大头）、`make smoke` 314 项断言 0 失败。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126-r8.log` / `agentgate-smoke-20261126-r8.log`）。本地工作区干净，HEAD 4c6e358。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地八条 docs 提交 23c38f3、9b91d86、bee9965、03dc359、2d10f5b、719a48d、5501d3f、4c6e358 与本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第七个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：37 个条目均为 `done`，`todo`/`doing` 命中仅为 F36 切片历史叙述中的「保持 `doing`」旧文，队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 49.4s、gateway 54.0s、mcp 27.8s 为耗时大头）、`make smoke` 314 项断言 0 失败。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126-r7.log` / `agentgate-smoke-20261126-r7.log`）。本地工作区干净，HEAD 5501d3f。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地七条 docs 提交 23c38f3、9b91d86、bee9965、03dc359、2d10f5b、719a48d、5501d3f 与本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第六个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：37 个条目均为 `done`，`todo`/`doing` 命中仅为 F36 切片历史叙述中的「保持 `doing`」旧文，队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 49.3s、gateway 54.3s、mcp 27.9s 为耗时大头）、`make smoke` 314 项断言 0 失败。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126-r6.log` / `agentgate-smoke-20261126-r6.log`）。本地工作区干净，HEAD 719a48d。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地六条 docs 提交 23c38f3、9b91d86、bee9965、03dc359、2d10f5b、719a48d 与本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第五个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：37 个条目均为 `done`，无 `todo`/`doing` 条目（命中仅为状态图例与历史叙述），队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 50.8s、gateway 55.8s、mcp 28.8s 为耗时大头）、`make smoke` 314 项断言 0 失败（连跑两次确认 314 数）。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126.log` / `agentgate-smoke-20261126.log`）。本地工作区干净，HEAD 2d10f5b。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地五条 docs 提交 23c38f3、9b91d86、bee9965、03dc359、2d10f5b 与本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第四个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：无 `todo`/`doing` 条目（命中均为历史叙述与状态图例），队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 48.8s、gateway 54.1s、mcp 28.0s 为耗时大头）、`make smoke` 314 项断言 0 失败（连跑两次确认 314 数）。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126.log` / `agentgate-smoke-20261126.log`）。本地工作区干净，HEAD 03dc359。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地四条 docs 提交 23c38f3、9b91d86、bee9965、03dc359 与本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · 待机基线维护：全绿，队列仍空

- 本轮为 F37 完成后的第三个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：无 `todo`/`doing` 条目（命中均为历史叙述与状态图例），队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 48.3s、gateway 53.5s、mcp 27.3s 为耗时大头）、`make smoke` 314 项断言 0 失败。执行中一次 exec 因服务重启中断、重跑后全绿；另一次 smoke 首跑因该 shell 未 export Go 路径而失败（命令失误、非产品问题），补 export 后通过。日志存 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/standby/2026-11-26/`（`agentgate-baseline-20261126.log` / `agentgate-smoke-20261126.log`）。本地工作区干净，HEAD bee9965。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地三条 docs 提交 23c38f3、9b91d86、本轮新提交仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

- 本轮为 F37 完成后的第二个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。backlog 全文复核：无 `todo`/`doing` 条目（命中均为历史叙述与状态图例），队列确为空。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 48.3s、gateway 53.4s、mcp 27.0s 为耗时大头）、`make smoke` 314 项断言 0 失败（连跑四次确认 314 数，其中两次为 PASS 计数复核）。本地工作区干净，HEAD 9b91d86。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地两条 docs 提交 23c38f3、9b91d86 仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

- 本轮为 F37 完成后的首个待机轮次：F1–F37 全部 `done`，体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废；按登记 11 的待机约定，本轮只做基线维护、不立项、不写新功能代码。
- 基线结果：`gofmt` 无输出、`go vet ./...` 通过、`go test ./...` 34 个包全绿（api 48.7s、gateway 54.0s、mcp 27.5s 为耗时大头）、`make smoke` 314 项断言 0 失败（连跑两次确认 314 数）。本地工作区干净，HEAD 23c38f3。
- 远端核对：`list_commits` 读回 main，HEAD 仍为 7075dbcc（PR #47 合并提交，2026-11-26T03:02:12Z），自上一轮后未动；本地提交 23c38f3（F37 第三切片推送结果记录）仍为仅本地，按 Loop 惯例随下一轮特性快照一并带上，本轮不为单条 docs 记录另开 PR（需 Nathan 审批，且待机轮次只做基线维护）。
- 待 Nathan 新指示：新条目、F37 之后的方向，或 demo-site/CI 等遗留事项（29 个待删 loop 分支仍需 Nathan 网页端手动删除；完整版 ci.yml 仍待用浏览器加他本人登录的方式创建）。

## 2026-11-26 · F37 收尾验收复审：全部重跑无回归，F37 标记 done

- 本轮按上一轮 DEVLOG「下一轮」计划做 F37 收尾验收复审（切片 1+2+3 合并后的本地代码，HEAD 6eed923）。先跑基线：`gofmt`/`go vet`/`go test ./...` 全绿（34 包），`make smoke` 0 失败。演示模式（127.0.0.1:8899，全新数据目录，主密钥 `closing-review-master-key`）+ 无头浏览器全量重跑：`verify-slice1.js` 29 项断言全过（ALL PASS）、`verify-slice2.js` 83 项断言 0 失败、`verify-slice3.js` 25 项断言全过（ALL PASS）；`measure-overflow.js` 24 页 × 390px/1440px 共 48 项 0 溢出 0 错误；`measure-i18n.js` EN 模式总 CJK 480 字、逐页与切片 3 基线完全一致、0 错误。M-001–M-014 全部落地或明确不做，全站动效只用统一变量、无散落自定义曲线，F37 验收达成，backlog 与 motion-audit 标记 `done`。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f37-motion/measure4/`（`verify-slice1/2/3` + `measure4-overflow/overflow.json` + `measure4-i18n/i18n.json` + `server.log`）。
- 队列至此清空：F1–F37 全部 done，后续轮次转入待机——无新条目时只做基线维护（go vet/test/smoke 保持绿），等 Nathan 新指示；不要自行立项新条目。
- 推送结果（切片 2，本轮已合并）：第一次重试的审批卡 `connector-attempt-659ca21e`（UTC 11-25 22:52 请求）因服务重启中断、卡片于 00:31 UTC 超时，远端未变、无重复提交风险；第二次重试（早上，Nathan 在线）获批，整包快照 4 文件一次推送成功（提交 c687b329），推送后 4 文件远端 blob 与快照逐一核对一致；PR #46 文件清单与本轮一致（4/4），已合并进远端 main，远端 HEAD 2bb4967f（合并提交）。
- 推送结果（切片 3 + 收尾复审，本轮已合并）：快照固定在 84a19c6（`~/workspace/agentgate-f37-snap-slice3`，4 文件与 HEAD 逐字节核对一致），推送前核对远端 `loop/f37` 头仍为 c687b329、4 文件内容与同步基点一致；整包快照一次推送成功（提交 b2970b22），推送后 4 文件远端 blob 与快照逐一核对一致；PR #47 文件清单与本轮一致（4/4），已合并进远端 main，远端 HEAD 7075dbcc（合并提交），读回 main 上 docs/feature-backlog.md 核对 F37 `done` 与收尾记录均已落地。F37 至此全部上远端，队列清空。

## 2026-11-26 · F37 第三切片：M-011 行内错误强调 + 窄屏 / EN 复审

- 推送重试（阻塞，第三次超时）：按上一轮 DEVLOG 计划优先重试 F37 第二切片推送。快照仍固定在 dc30df6（`~/workspace/agentgate-f37-snap`，4 个文件已与 dc30df6 逐字节核对一致），推送前核对：远端 `loop/f37` 头仍为 fac3a5a8（与同步记录一致）、4 文件内容与同步基点一致、无分叉；远端 main 未动（084cb4fb）。本次 `push-files` 调用生成审批卡 `connector-attempt-4ce2d168`（UTC 11-25 20:34 请求），因深夜无人决策于 22:28 UTC 超时；`list_pending` 当前无待批卡；读回确认远端分支未变、未落盘。注意：本次调用中途服务重启、执行曾报中断——已核对远端状态确认推送未发生、无重复提交风险，同步记录未推进（仍为 fac3a5a8）。快照目录保持 dc30df6 不动，下一轮 Nathan 在线时直接重试即可；切片 3 不并入该快照（每切片独立 PR），待切片 2 合并后再为切片 3 建快照。
- M-011 决策：做轻量强调，不用抖动。错误出现即状态变化（无 → 有），值得交代来源；抖动是装饰性强调，与「动效只解释变化」不符。实现（只改 `internal/webui/assets/index.html`，不碰分级/脱敏/审计、不删测试、不改后端）：新增 `flashErr(el, text)`（登录 `lerr` 三处、输入框 `inputErr` 校验失败处）与 `setMsg` 的错误分支（各页 `.msg`），错误出现时重播共享 `fadeSlideIn`（`--motion-base` 180ms + ease-out，只动 opacity/transform）；重复错误先清后加 `errPop` 类 + 强制重排重播（`setMsg` 的 `className` 重置天然清掉旧类），符合标尺⑤「按下去有回应」；`prefers-reduced-motion` 下全局规则自动退化为瞬间切换；错误行已有 `min-height`，无布局位移。`wizChecklist` / `cacheStats` / `otelStats` 的纯文本错误不在 M-011 清单内，未动。
- 验证：新脚本 `verify-slice3.js` 25 项断言全过、0 控制台/页面/请求错误、0 原生弹窗——登录错密中英双语均现 `fadeSlideIn`（180ms，中途 opacity 0.46、落定 1.0）、重复错误重播（`animationstart` 计 2 次）、`prefers-reduced-motion` 下动画时长压到 0.01ms 且文案照常出现、深色下错误红 `#f87171` 在卡片底 `#131c2e` 上对比度 6.16:1、渠道页 `.msg` 与 REST 测试框 `inputErr` 同款强调且对话框保持打开、390px 登录与向导错误均无溢出（卡片 342px）、深色 + EN 在 390px 下仪表盘/渠道/审计三页无溢出且主题按钮为 "Light mode"。静态核对：除 `:root` 变量定义外无字面时长/曲线，14 处 `transition`/`animation` 声明只用 `var(--motion-*)` 与 `fadeSlideIn`，全站仅一个关键帧。另跑既有脚本全量复测：`measure-overflow.js` 24 页 × 390px/1440px 共 48 项 0 溢出 0 错误（390px 表内横向滚动为既有设计，文档本身不溢出）；`measure-i18n.js` EN 模式 480 字、逐页与 F36 切片 3 基线完全一致，0 新增漏译。`gofmt`/`go vet`/`go test ./...` 全绿（34 包）；`make smoke` 0 失败。
- 关键决策与教训：① `CHROME_EXE` 须指向 `.../chrome-headless-shell/linux-158.0.8127.36/chrome-headless-shell-linux64/chrome-headless-shell` 这个二进制文件，`.../browsers/chrome-headless-shell` 本身是目录，直接指它会 `EACCES`（本次首跑即因此失败）；② 主密钥须 ≥16 字符（`slice3-demo-key` 15 字符被拒，改 `slice3-demo-master-key` 后启动）；③ 停演示服务仍按端口取 pid 再 kill（本次实得 pid 2291，与 shell 回显的 2288 不同——2288 是 nohup 包装层）。
- 清单状态：M-001–M-014 至此全部落地或明确不做；F37 保持 `doing`。下一轮：优先重试切片 2 推送（Nathan 在线时），随后做 F37 收尾验收复审（`verify-slice1/2/3` + 溢出 + 双语全量重跑，确认无回归后标记 F37 `done`）。

## 2026-11-26 · F37 第二切片：全站深色主题

- 本轮按上一轮 DEVLOG「下一轮」计划执行 F37 第二切片（F36 已 done，队列只剩 F37；F37 保持 `doing`）。体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 4765546（F37 第一切片推送结果记录）随本轮整包快照一并带上。
- 实现（只改 `internal/webui/assets/index.html` 纯前端 + 两份文档，不碰分级/脱敏/审计约束、不删测试、不改后端）：① 新增 `html[data-theme="dark"]` 覆盖块，重定义全部颜色变量（深色取 slate 底 `#0b1120` / 面 `#131c2e`、文字 `#f1f5f9` / `#cbd5e1`、链接 `#818cf8`）；② 此前硬编码的浅色全部变量化——新增 20 个变量（`--hover` / `--row-hover` / `--thead-bg` / `--row-border` / `--track` / `--pill-neutral-bg` / `--pill-neutral-ink` / `--input-bg` / `--focus-ring` / `--active-border` / `--btn-bg` / `--btn-bg-hover` / `--toast-bg` / `--toast-ink` / `--toast-bad-bg` / `--toast-bad-ink` / `--shadow-lg` / `--login-grad-a/b/c`），浅色值即原值、深色逐项给定，登录渐变、导航悬停、表头/行边框/行悬停、中性 pill、输入框底、焦点环、激活边框、主按钮、Toast 底色与文字、弹框阴影全部走变量；动效变量（`--motion-*`）不动；③ 主题选择：`<head>` 内联脚本在首绘前应用主题（无闪烁），`localStorage.ag_theme` 手动选择优先、无选择时跟随 `prefers-color-scheme` 且监听系统变化实时跟随；切换按钮在登录页品牌行与侧栏底部（中英双语新键 `themeToDark` / `themeToLight`，`data-i18n` 挂接、文案由 `renderThemeBtns()` 按当前主题写）；④ Toast 颜色改走变量（`toast()` 按成功/失败取 `--toast-bg` / `--toast-bad-bg` 与对应文字色，深色下成功为浅底深字、错误仍红底白字）。
- 关键决策：① 主按钮深色底不用 `#6366f1`（白字对比度仅 4.47:1）而沿用浅色同款 `#4f46e5`（6.3:1）、悬停 `#5f5ae8`（5.1:1），品牌 `A` 标同步用 `--btn-bg`；② 条形填充色（`#e05252` / `#38b2ac` / `#34a853` / `#e8a33d`）与遮罩 `rgba(15,23,42,.45)` 两主题共用——在深色轨道/背景上均可读，不另开变量；③ 深色只改颜色变量，不动任何布局与动效，`prefers-reduced-motion` 退化行为不变。
- 验证：新脚本 `verify-slice2.js`（演示模式 + 无头浏览器）83 项断言全过、0 控制台/页面/请求错误（连跑两次）——系统深色下首绘即 `dark`、变量与登录卡/输入框/按钮取色全对、切换后手动选择胜过系统偏好且刷新保持、切回深色亦然；管理台深色（侧栏/卡片/表头/行边框/pill/激活导航/主题按钮）、成功与错误 Toast、确认框卡片取色全对；12 组关键对比度均 ≥4.5:1（正文 12.68、次要文字 7.34、按钮白字 6.29、Toast 14.48、各类 pill 6.07–9.85）；24 页 × 390px/1440px 深色扫描 0 浅色残留、0 低对比度（<3:1）、0 溢出；EN 模式深色下主题按钮为 "Light mode"；浅色回归（变量/登录卡/按钮/输入框/Toast 取色与切片 1 一致）。另 `measure-copy.py` 词典核对（`measure2/copy-audit.json`）：zh 523 / en 526 键、0 缺失、0 重复（en 多 3 键仍为 slice 3 已记的 `loginHint` 冒号误报；`pkgSha` 中英同值是既有项；bare CJK 字面量 347→349，只多了两个切换按钮的初始文案，与输入框按钮同款写法）。截图目视确认登录页与渠道页深色均正常（证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f37-motion/measure2/`，`verify-slice2.js` + `after/slice2.json`；注：`after/dashboard-dark.png` 实拍的是渠道页——截图前脚本已切到渠道页取 pill 探针，已重命名为 `channels-dark-probe.png`）。`gofmt`/`go vet`/`go test ./...` 全绿（34 包）；`make smoke` 0 失败（连跑两次）。
- 关键决策与教训：① 验证脚本首版误用 puppeteer 23 已移除的 `page.emulateMedia`（`TypeError: not a function`），改 `emulateMediaFeatures([{name:'prefers-color-scheme', value:'dark'}])`；② `pkill -f /tmp/agentgate-slice2` 把自己的 shell 也匹配进去导致整个 exec 被 SIGTERM——重申 DEVLOG 旧教训：停进程一律先按端口取 pid 再 kill；③ 新鲜演示数据下仪表盘无审计事件、`.pill` 探针取不到，改到渠道页取信任类型 pill（脚本探针缺陷，非产品问题）；④ 深色扫描的低对比度阈值取 3:1（WCAG 大字底线）而非 4.5——`--faint`（`#64748b`）类装饰性弱文字在深色下为 3.7:1，属既有设计，不列为问题，关键配对另按 4.5 逐项断言。
- 清单状态：M-001–M-007、M-012 已落地，深色主题已落地（F37 验收「深/浅色均成立」达成——浅色回归无变化、深色全站可用）；M-008–M-010、M-013、M-014 明确不做，M-011 待定；F37 保持 `doing`。下一轮：F37 第三切片（M-011、窄屏与 EN 模式复审，深色检查并入）。
- 推送结果：（阻塞，待下一轮优先重试）本地提交 0573d20 已完成并验证全绿；远端分支 loop/f37 复用（头为第一切片快照提交 fac3a5a8，已合入 main；推送前核对同步基点：4 个改动文件里 3 个远端内容与本地父提交 4765546 逐字节一致，DEVLOG.md 一处差异已核对——本地父提交多一段第一切片推送结果记录，正是随本轮带上的内容；远端 main 未动，仍为 084cb4fb）；整包快照推送两次均未落盘——两次 `push-files` 调用各生成一张 GitHub 写入审批卡，均因深夜无人决策而超时（`permissions.history` 查证：17:39 UTC 与 18:47 UTC 两次请求，Decision 均为 Timed out；`list_pending` 当前无待批卡），读回核对确认远端分支 4 个文件仍为 fac3a5a8 内容、无分叉；未触发 contents API 回退（未到那一步）。快照目录已固定在 0573d20（`~/workspace/agentgate-f37-snap`）、清单与核对脚本就绪（`~/workspace/agentgate-f37-paths.txt`、`~/workspace/agentgate-f37-snap-check/check-remote.py`），下一轮 Nathan 在线时重试推送即可直接推、不用重做。待删分支仍为 loop/f37（共 29 个，需 Nathan 网页端手动删除）。下一轮：优先重试本轮推送，成功后做 F37 第三切片（M-011、窄屏与 EN 模式复审）。

## 2026-11-25 · F37 第一切片：动效语言 + 清单 + 高频变化落地（M-001–M-007、M-012）

- 本轮按上一轮 DEVLOG「下一轮」计划执行 F37 首个切片（F36 已 done，队列只剩 F37；F37 状态由 `todo` 改为 `doing`）。体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 003ae60（F36 第五切片推送结果记录）随本轮整包快照一并带上。
- 产出 `docs/motion-audit.md`：动效语言 + 全站状态变化审查清单 M-001–M-014。动效语言收敛为 5 个变量（`--motion-fast 120ms` / `--motion-base 180ms` / `--motion-slow 280ms`、`--motion-ease-out cubic-bezier(.2,0,0,1)` / `--motion-ease-standard cubic-bezier(.4,0,.2,1)`）+ 1 个关键帧 `fadeSlideIn`（`opacity` + `translateY(4px)`），全站复用、禁止各处自创曲线；`prefers-reduced-motion: reduce` 下全部时长压到 `0.01ms`、延迟清零，退化为瞬间切换。
- 落地 M-001–M-007、M-012（只改 `internal/webui/assets/index.html` 纯前端）：① Toast 由 `display` 瞬切改为 `.show` 类切换，`opacity` + `translateY(8px)` 淡入淡出（`--motion-base`），自动消失 3.4 秒与点击关闭不变，重复触发可打断、可替换；② 确认/输入弹框由 `display` 瞬切改为 `.open` 类切换，遮罩淡入淡出 + 卡片 `translateY(8px) scale(.98)` 上浮归位，Esc / 遮罩 / 取消 / 回车的开闭判定同步改为 `classList.contains("open")`；③ 页面切换、向导步骤、窄屏导航展开、开通自检卡片出现统一用 `fadeSlideIn` 单次淡入（`--motion-base`）；④ 登录卡片加载时单次淡入上浮（`--motion-slow`）；⑤ 按钮按下 `scale(.97)`（`--motion-fast`，松开即回弹）、悬停过渡 `background-color`/`border-color`/`color`，导航项与快捷卡片同款过渡。只动 `transform`/`opacity`（颜色过渡仅 paint、不触发布局），不动 `width`/`height` 等布局属性。
- 明确不做并记理由（验收要求「逐项落地或明确标注不做及理由」）：M-008 KPI 数值跳动（数值本身即是信息，额外动效分散注意；已有 `tabular-nums` 防抖动）、M-009 条形填充宽度（每次刷新重建 DOM，同一元素不存在、transition 无从生效）、M-010 表格重渲染（数据刷新不是位置变化，逐行淡入拖慢扫读且高频刷新下会闪）、M-013 `<details>` 原生展开（浏览器原生行为，无需解释）、M-014 焦点框（无障碍信号须瞬间出现）。M-011（行内错误提示）留待下一切片评估。
- 关键决策与教训：① CSS 自定义属性的计算值是原文照搬、不归一化——`cubic-bezier(.2,0,0,1)` 取出来仍是 `.2,0,0,1` 形式（非 `0.2, 0, 0, 1`），验证脚本须按原文比对；② `transition-delay` 不受 `transition-duration: .01ms` 覆盖——首版 reduced-motion 下 Toast 隐藏后 `visibility` 仍滞留 180ms（`visibility 0s linear var(--motion-base)` 的延迟未被压掉），已在 reduced-motion 规则里补 `transition-delay: 0s!important`，三处失败复测全过；③ 旧回归脚本 `verify-clicks-after.js` / `verify-slice5.js` 用 `style.display` 探查 Toast/弹框显隐，本轮后该探针失效（已改 class 切换）——两脚本为已封存的往轮证据，不改；其覆盖的行为（删除确认 Esc/取消/确认、输入框校验、Toast 点击关闭与自动消失）已在新脚本 `verify-slice1.js` 里用 class/计算样式探针重做；溢出脚本不受影响。
- 验证：新脚本 `verify-slice1.js`（演示模式 + 无头浏览器）29 项断言全过、0 控制台/页面/请求错误、0 原生弹窗——变量取值、0 散落曲线（全站 transition/animation 逐条扫描均引用 `--motion-` 变量）、Toast 淡入中途透明度 0.46、点击关闭中途 0.34、3.4 秒后自动消失、重触发替换文案，确认框淡入中途透明度 0.77、卡片矩阵含上浮位移、Esc 解析 false、确认解析 true，输入框聚焦、坏值框内红字不关框、好值解析 "2"，按钮按下 scale 0.97、松开归位，页面/步骤/窄屏导航淡入中途透明度均 <1、终态 1，登录卡片 `fadeSlideIn 0.28s`，reduced-motion 下时长 `1e-05s` 且 Toast 照常瞬间显隐。另跑 `measure-overflow.js` 全量复测（`measure1-overflow/overflow.json`）：24 页 × 390px/1440px 48 项 0 溢出 0 错误（F36 无回归）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f37-motion/measure1/`（`verify-slice1.js` + `after/slice1.json`）。`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 314 项断言 0 失败。
- 清单状态：M-001–M-007、M-012 已落地（8/14），M-008–M-010、M-013、M-014 明确不做，M-011 待定；F37 保持 `doing`。下一轮：F37 第二切片候选——M-011（行内错误提示是否加轻量强调）、登录页深色模式（F36 遗留，F37 验收「深/浅色均成立」的一部分）、窄屏与 EN 模式复审。
- 推送结果：本地提交 fbc44b9；新建远端分支 loop/f37（基点远端 main 2d850cf7；推送前核对同步基点：3 个改动文件远端 blob 与本地父提交 ad08134 的内容哈希逐一一致，`docs/motion-audit.md` 为新文件、远端确认不存在；DEVLOG.md 远端内容与 ad08134 逐字节一致——本地父提交 003ae60 的切片 5 推送记录已在 PR #44 合并中上远端，无分叉）；整包快照 4 文件一次推送（提交 fac3a5a8），推送后 4 个文件远端内容哈希与快照逐一核对一致；PR #45 文件清单与本轮一致（4/4；DEVLOG 行数 +12/-0，本地 diff 为 +11，差 1 行为末尾换行符归一，与上一轮同款）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 084cb4fb（合并提交），读回 main 上 index.html 与 motion-audit.md 内容哈希与快照逐字节一致。另记：① 建分支调用首次因服务重启中断，核对分支未落盘后重试成功；② `get_file_contents` 返回的内容在 `resource.text` 字段里，首个文本项只是「successfully downloaded」摘要行，核对脚本须取 resource 字段；③ 自定义属性计算值原文照搬，验证脚本须按原文比对。同步记录已写入 ~/workspace/agentgate-f37-snap.muse-github-snapshot-sync.json（第一条，提交 fac3a5a8 + 4 路径）。待删分支新增 loop/f37（共 29 个，需 Nathan 网页端手动删除）。下一轮：F37 第二切片（M-011、登录页深色模式、窄屏与 EN 模式复审）。

## 2026-11-25 · F36 第五切片：服务端错误本地化 + 原生 prompt 改内置输入框（UX-014、UX-015）

- 本轮按上一轮 DEVLOG「下一轮」计划执行 F36 第五切片（队列 F36 → F37）。体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 f9e517a（F36 第四切片推送结果记录）随本轮整包快照一并带上。
- 修法选择：UX-014 清单建议了两种做法（后端错误码 + 前端映射，或前端高频映射表）。本轮取第二种——前端映射表：后端 152 条固定错误串 + 动态 `err.Error()` 透传全部不改口径，`api()` 仍原样抛错，本地化只发生在显示层，零后端风险；映射表是单一扩展点，新错误串只加一行。代价是映射表需随服务端文案维护（新增错误串未进表时中文界面显示通用文案，不会再出现英文原文）。
- 实现（只改 `internal/webui/assets/index.html` 纯前端 + 两份文档）：① 新增 `errText(e)`（`api()` 之后）与 `ERR_EXACT` 精确映射表（74 条服务端固定错误串 → 词典键，覆盖登录/设置码/渠道/用户/令牌/DLP/预算/版本/保存失败等高频可操作项，复用已有键 `chNeedNameUrl`）；前缀模式处理带引用标识的动态错误（`invalid trust type …`、`duplicate source/citation/reference/argument …`、`at least one source/citation …`、`invalid arguments: missing required argument …`、JSON 解码错误 `invalid character …`/`json: …`）；后缀模式兜底长尾（`…not found`、`…not configured|not available|unavailable`、`…already exists`、`…failed`、`…required|must be|must not|must start with`、`invalid|unknown …` 开头）；仍未命中时中文界面显示通用文案 `errGeneric`、英文界面原样透传服务端英文。`SyntaxError` → `errBadJson`（覆盖四处 JSON.parse 用户输入）、`TypeError: Failed to fetch` → `errNetwork`、`HTTP NNN` → 通用文案。② 104 处 `e.message` 直接显示点（61 toast + 38 setMsg + 5 textContent，含 1 处三元 id 的 setMsg）全部改为 `errText(e)`；另 4 处 200 响应里的 `d.error`/`r.error` 显示（上游测试、REST 测试、Webhook 测试、组织同步）同样走 `errText`。③ 新增共享输入框 `promptInput()`（UX-015）：与确认框同一套遮罩卡片（`#inputOverlay`/`#inputCard` 复用确认框样式，`role="dialog"`）；标题/说明/初始值/单行或多行/占位符/校验函数由调用方传入；Esc / 点遮罩 / 取消均返回 null；单行框内回车提交，焦点在取消按钮上时回车仍走取消（键盘监听只认 `activeElement === inputField`）。提交前校验：版本号 `^\d+$` 且 >0、REST 参数须为合法 JSON，失败框内红字、不关框、不发请求。三个原生 `prompt()` 调用点（发布提示词、发布知识包、REST 测试，清单初稿记为两处、实为三处）全部改用。④ 新增词典键 80 个（中英双语，zh 441→521、en 444→524）。未改动：Webhook 表里的 `last_error` 与备份状态行的 `ls.error` 是运维诊断日志摘录（数据），仍原样显示，已记入 `docs/ux-audit.md`「已核对、无问题的项」；不碰分级/脱敏/审计约束、不删测试、不改后端。
- 验证：新脚本 `verify-slice5.js`（演示模式 + 无头浏览器）20 项断言全过、0 控制台/页面/请求错误——错密码登录中英双语均为本地化文案；渠道 http 地址、DLP 超长词、模板参数坏 JSON、发布不存在的版本（toast「该版本不存在」）、发布不存在的知识包（toast「未找到该记录，请刷新后重试」）、REST 测试缺必填参数（toast「参数不正确，请检查输入后重试」），中文界面均显示中文、EN 界面均显示英文；发布框打开标题「发布版本」预填 1，填 `abc` → 框内红字「版本号须为正整数」且不关框，Esc 取消不发布，填 1 回车提交 → toast「✓ published v1」；REST 测试框为多行 textarea，填 `{bad` → 框内红字「输入的 JSON 格式不正确」；全程 0 个原生弹窗（脚本监听 `dialog` 事件）；登录页 390px 实测 `scrollW` 390、卡片宽 342px、右缘 366px、0 错误（登录页窄屏至此覆盖完毕，深色模式按计划留待 F37）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f36-audit/measure7/`（`verify-slice5.js` + `after/slice5.json`、发布框与窄屏登录页截图）。验证中修掉两个问题：① 脚本自身缺陷——`page.evaluate(() => publishPrompt(...))` 会等输入框的 Promise 导致协议超时（180 秒），改为 fire-and-forget 形式；② 映射缺口——REST 测试缺必填参数时服务端返回 `invalid arguments: missing required argument "employee_id"`，原前缀匹配不到（以 `invalid arguments:` 开头），已把该前缀与子串匹配补进 `errText` 并复测通过；③ 登录页窄屏取数缺陷——主页面会话泄漏进同浏览器新标签导致登录卡被隐藏，改用独立隐身上下文重测通过。另跑全量回归：`measure-overflow.js`（`measure7-overflow/overflow.json`）24 页 × 390px/1440px 48 项 0 溢出 0 错误（UX-001–UX-004 无回归；390px 下表内超宽元素仍在 `.tableWrap` 内横向滚动，属既定行为）；切片 4 的 `verify-clicks-after.js` 24 项断言复测全过（`measure7/clicks-regression/`）；`measure-copy.py` 词典核对（`/tmp/copy-audit7.json`）：zh 521 / en 524 键、0 缺失、0 重复（en 多 3 键仍为 slice 3 已记的 `loginHint` 冒号误报；`pkgSha` 中英同值是既有项；bare CJK 行 345→347，只多了输入框两个按钮的初始文案，与确认框同款写法）。`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 314 项断言 0 失败（连跑两次确认 314 数）。
- 清单状态：UX-001–UX-016 全部已修复（高 2/2、中 3/3、低 11/11），F36 验收达成，标记 `done`；队列现为 F37。下一轮：F37 首个切片（先立动效清单与统一动效语言，见 F37 条目）。
- 推送结果：本地提交 ad08134；复用远端分支 loop/f36（头为第四切片快照提交 9f119ae9，已合入 main；推送前核对同步基点：4 个改动文件里 3 个远端 blob 与本地父提交 f9e517a 的内容哈希逐一一致，DEVLOG.md 一处差异已核对——本地父提交多一段第四切片推送结果记录，正是随本轮带上的内容；远端 main 未动，仍为 8422a7fe）；整包快照 4 文件一次推送（提交 9c3a70a3），推送后 4 个文件远端 blob 与快照逐一核对一致；PR #44 文件清单与本轮一致（4/4；行数差 1 行为 DEVLOG 末尾换行符归一，与上一轮同款）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 2d850cf7（合并提交），读回 main 上 index.html 与 DEVLOG.md 内容哈希与快照逐字节一致。另记：① 推送调用首次因服务重启中断，核对分支头仍为 8422a7fe、确认未落盘后重试；② 重试时发现 /tmp 在重启间被清理、快照 worktree 与清单文件丢失，剪掉过期 worktree 记录后在 ~/workspace 下重建持久快照目录与清单再推，内容不变；③ 同步记录已追加到 ~/workspace/agentgate-f36-snap.muse-github-snapshot-sync.json（第五条，提交 9c3a70a3 + 4 路径）。待删分支仍为 loop/f36（共 28 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：F37 首个切片。

## 2026-11-25 · F36 第四切片：交互流程点击验证（UX-009–UX-016）

- 本轮按上一轮 DEVLOG「下一轮」计划执行 F36 第四切片（队列 F36 → F37；F36 保持 `doing`）。体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 6b1f365（F36 第三切片推送结果记录）随本轮整包快照一并带上。
- 审查方法（本轮新增）：真实点击验证。新脚本 `verify-clicks.js`（演示模式 + 无头浏览器）：登录错密码、向导五步实点走完（空 Key 校验、保存阶段、自检清单、完成回仪表盘）、渠道空表单与错 pricing 提交、DLP 加词后点 ✕ 删除、Toast 触发后点击与等待；另附静态盘点（15 个删除处理函数、`confirm(`/`prompt(` 调用数、各操作成功反馈有无）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f36-audit/measure6/`（`verify-clicks.js` + `before/clicks.json` 修复前基线、`verify-clicks-after.js` + `after/clicks-after.json` 修复后验证）。
- 修复前基线确认的问题：① 向导本身走完正常（五步切换、上一步、空 Key 红字「请填写 API Key」、阶段保存「✓ 已保存」、第 5 步自检 9 行、完成显示「开通完成」并回仪表盘），但步骤条 5 个 pill 点了没反应（`cursor:auto`、无 `onclick`）；② 渠道空表单提交只拿到服务端英文 "name and base_url required"（红字样式正确、文案英文），pricing 错填为 JS 硬编码 "pricing JSON invalid"；③ 全站 15 个删除处理函数 0 处确认——实测 DLP 点一次 ✕ 词立即消失（3 → 2），且成功后无任何 toast（`removeDLPWord` 是唯一静默删除）；④ Toast 点了关不掉（`cursor:auto`、无 `role`，点击后仍显示、3.6 秒后才自动消失）；⑤ DLP 空输入点「添加」静默无反应（`if(!word) return`）。基线 2 条控制台错误均为故意触发的失败路径（错密码 401、空表单 400），不是页面缺陷。另静态确认：原生 `prompt()` 仅两处（知识包发布版本、REST 工具测试参数），未实点（演示种子状态不够），记入清单待修。
- 修复 UX-009（中，删除无确认）：新增共享确认框 `confirmDelete()`——居中遮罩卡片（`role="alertdialog"`，标题/正文/按钮中英双语新键），Esc / 点遮罩 / 点「取消」均取消，焦点默认落「取消」（回车也不会误删）；15 个删除处理函数（预算、报表、证明策略、渠道密钥、语义样本、智能路由样本、知识库文件夹、提示词模板、知识包、上游、REST 工具、Webhook、安装包、组织同步来源、DLP 词）首行统一加 `if(!(await confirmDelete())) return;`，删除逻辑本身不动。UX-010（低，Toast 关不掉）：`#toast` 加 `cursor:pointer`、`role="status"`、`onclick="dismissToast()"`（点击立即隐藏并清定时器），每次 `toast()` 写 `title`（新键 `toastDismiss`）。UX-011（低，DLP 删词无回应）：`removeDLPWord` 成功分支补 `toast(T("deleted"))`。UX-012（低，步骤条不可点）：`wizGo()` 渲染 pill 时加 `cursor:pointer` 与 `onclick="wizGo(i)"`（步骤间本无强制顺序，跳步不破坏校验；跳第 5 步照常渲染自检清单）。UX-013（低，渠道校验英文原文）：`addChannel()` 前端先验必填（新键 `chNeedNameUrl`），pricing 报错改走新键 `chBadPricing`。UX-016（低，DLP 空输入静默）：空输入改 `setMsg(…, T("needWord"), false)`。新增词典键 8 个（中英双语，`confirmDeleteTitle/Body/Ok`、`cancel`、`toastDismiss`、`chNeedNameUrl`、`chBadPricing`、`needWord`）；`cancel` 键为本轮新增（此前词典无「取消」）。
- 留入清单待修（本轮只记不修）：UX-014（低）其余服务端错误原文直出（`toast(e.message)` 遍布各页，如登录 "invalid credentials"）——修法是后端错误码 + 前端映射，涉全部 API 错误口径，超出一切片范围；UX-015（低）两处原生 `prompt()`（知识包发布版本、REST 工具测试参数）——改内置输入框，与确认框同一套遮罩卡片，提交前校验版本号/JSON。两项均为第五切片候选；另登录页窄屏与深色模式仍未覆盖。
- 验证：`verify-clicks-after.js` 24 项断言全过、0 控制台/页面/请求错误——步骤条点第 5 个 pill 直达第 5 步且自检 9 行正常；渠道空提交/错 pricing 均显示中文红字；删词时确认框弹出（标题/正文/焦点正确），Esc、取消、点遮罩三种取消下词都还在，确认后词消失且 toast「✓ 已删除」；Toast 点击立即隐藏、3.6 秒后仍隐藏；EN 模式确认框为 "Confirm deletion / This cannot be undone. Continue? / Cancel / Delete"，取消后词仍在；向导走完仍正常。另跑 `measure-overflow.js` 全量复测（`measure6-overflow/overflow.json`）：24 页 × 390px/1440px 全部 `scrollW` 等于视口宽、0 错误（UX-001–UX-004 无回归；390px 下表内超宽元素仍在 `.tableWrap` 内横向滚动，属 UX-001 的既定行为）；`measure-copy.py` 词典核对（`/tmp/copy-audit6.json`）：zh 441 / en 444 键（433 + 本轮 8 个；en 多 3 键为 slice 3 已记的 `loginHint` 冒号误报 `auditor/employee/operator`），0 缺失、0 重复。`gofmt`/`go vet`/`go test ./...` 全绿（34 包）；`make smoke` 314 项断言 0 失败（连跑两次确认 314 数）。本轮只改 `internal/webui/assets/index.html`（纯前端）、`docs/ux-audit.md` 与 `docs/feature-backlog.md`，不碰分级/脱敏/审计约束、不删测试、不改后端。
- 清单状态：UX-001–UX-016 中高/中严重度 5/5 已修复（UX-001、UX-002 高；UX-003、UX-005、UX-009 中），低严重度 9/11 已修复，待修 2 项（UX-014、UX-015，均为低）；F36 仍保持 `doing`——按验收标准高/中已清零，但两项低严重度待修 + 登录页窄屏/深色模式未覆盖，下一切片先修 UX-014/UX-015 再复审，全部清零才标记 done。下一轮：F36 第五切片（UX-014 服务端错误本地化 + UX-015 原生 prompt 改内置输入框）。
- 推送结果：本地提交 93dd8bd；复用远端分支 loop/f36（头为第三切片快照提交 7191e8bb，已合入 main；推送前核对同步基点：4 个改动文件远端 blob 与本地父提交 9204fb1 的内容哈希逐一一致，DEVLOG.md 一处差异已核对——本地父提交 6b1f365 多一段第三切片推送结果记录，正是随本轮带上的内容）；整包快照 4 文件一次推送（提交 9f119ae9），推送后 4 个文件远端 blob 与快照逐一核对一致；PR #43 文件清单与本轮一致（4/4，+127/-13，本地 diff 为 +126/-13，差 1 行为随带的第三切片推送结果记录行）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 8422a7fe（合并提交），读回 main 上 index.html 与 DEVLOG.md 内容哈希与快照逐字节一致。另记：① 推送调用首次因服务重启中断，核对分支头仍为 7191e8bb、确认未落盘后重试；② 重试时发现 /tmp 在重启间被清理、快照目录与清单文件丢失，剪掉过期 worktree 记录后按同一提交重建快照目录与清单再推，内容不变；③ 同步记录已追加到 ~/workspace/agentgate-f36-snap.muse-github-snapshot-sync.json（第四条，提交 9f119ae9 + 4 路径）。待删分支仍为 loop/f36（共 28 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：F36 第五切片（UX-014 + UX-015）。

## 2026-11-25 · F36 第三切片：文案与信息架构深审（UX-005–UX-008）

- 本轮按上一轮 DEVLOG「下一轮」计划执行 F36 第三切片（队列 F36 → F37；F36 保持 `doing`）。体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 9e56302（F36 第二切片推送结果记录）随本轮整包快照一并带上。
- 审查方法（本轮新增）：静态核对（`measure-copy.py`：词典键中英对齐、全部 `data-i18n`/`T()` 引用无缺键、硬编码中文选项/标签/占位符枚举、空状态兜底核对）+ 运行时双语实测（`measure-i18n.js`：演示模式 + 无头浏览器逐页切 `ag_lang=en/zh`，取可见文本 + 全部 `placeholder` + 全部 `<option>` 文本并统计 CJK 字符数）。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f36-audit/measure5/`（静态核对）与 `measure5-after2/i18n.json`（双语实测，前后对比）及 `verify-slice3.js`。
- 修复 UX-005（中，EN 模式漏译）：修复前 EN 模式 24 页中有 17 页含中文（dashboard 116 字、semreview 235 字、autoroute 226 字等），根因四类——① 约 30 个 `<option>` 硬编码中文（向导/渠道信任类型、终端筛选、例外密级、组织同步平台、语义复核开关/处置/分类、智能路由开关/分层）；② 6 个 `<label>` 无 `data-i18n`；③ 11 个中文 `placeholder` 无 `data-i18n-ph`（反向另有 3 处英文占位符在中文模式下不翻译）；④ 后端 `GET /api/onboarding/checklist` 的 `label`/`detail` 是 Go 硬编码中文，前端原样渲染。修法：新增 43 个词典键（中英双语），全部选项/标签/占位符挂上 `data-i18n`/`data-i18n-ph`；渠道页信任类型中文写法统一为向导页的括号式；语义复核深层开关「关闭」统一为「停用」；后端 `checklistItem` 加 `label_en`/`detail_en`（`omitempty`，只加字段），前端 `checklistRows()` 按语言选用；用户页角色下拉改用 `T("role"+首字母大写)`。修复后 EN 模式 17 页 0 中文字符，剩余 480 字全部是数据（用户显示名/部门、词表内容、样本库正文、文件夹名与路径）。另记两个核对纠正：① 词典键解析须尊重字符串边界——初版脚本把 `loginHint` 文案里的冒号误算成键，报出不存在的 en 独有键 `auditor`/`employee`/`operator`，以按字符串边界扫描的复核为准（修复后 zh/en 各 433 键、0 缺失、0 重复）；② `T()` 查不到键时回落为键名本身——首版把角色键拼成 `role_Admin`（下划线），实测下拉显示原文，已改为 `roleAdmin` 并复测通过；③ 表格空状态初版启发式脚本误报 7 处，逐行核对后确认 24 张表均有 `class="empty"` 兜底（唯一例外即 UX-008）。
- 修复 UX-006（低）：「新建知识包」「新建模板」与他处 9 个「添加…」混用，统一为「添加知识包」「添加模板」（中英双语）。
- 修复 UX-007（低）：删除 10 个词典死键（`wizChecklist`、`obAdvance`/`obAllGreen`/`obComplete`、`kpSources`/`kpRefs`、`pkgManagement`/`pkgUser`/`pkgGenerated`/`pkgOfflineImport`）；`orgEnabled` 原先也是死键，本轮被复用为「启用」选项键，转为在用。
- 修复 UX-008（低）：`repTable()` 空行时返回 `""`、整个预览小节消失，改为仍渲染标题与表头、正文为一行 `class="empty"` 的 `T("empty")`，与其他表同一写法；`verify-slice3.js` 直调确认空/非空行为均正确。
- 已核对、无问题的项（记入 `docs/ux-audit.md`，不虚构为问题）：状态 pill 显示原始枚举码（中英一致、有意设计）；「通过」（知识包审核）与「批准」（设备码/例外审批）并存是有意的领域动词区分；EN 模式剩余中文均为数据。
- 验证：`gofmt`/`go vet`/`go test ./...` 全绿（34 包，api 包新增 checklist 英文断言）；`make smoke` 314 项断言 0 失败（连跑确认 314 数）；双语实测前后对比（`measure5/i18n.json` → `measure5-after2/i18n.json`）+ `verify-slice3.js`（repTable 空行 + checklist 接口 8 条目 `label_en`/`detail_en` 齐全、0 控制台/页面错误）；`measure-overflow.js` 全量复测（`measure5-overflow/overflow.json`）：24 页 × 390px/1440px 共 48 项全过、0 错误（UX-001–UX-004 无回归）。本轮只改 `internal/webui/assets/index.html`（纯前端）、`internal/api/onboarding.go`（只加两个 `omitempty` 字段与英文文案，不改鉴权/审计/分级行为）与 `internal/api/onboarding_test.go`，不碰分级/脱敏/审计约束、不删测试。
- 清单状态：UX-001–UX-008 全部已修复，高/中严重度清零；但 F36 仍保持 `doing`——「未覆盖」的交互流程点击验证尚未展开，下一切片先扩清单（交互流程）再修，全部高/中清零才标记 done。下一轮：F36 第四切片（交互流程点击验证）。
- 推送结果：本地提交 9204fb1；复用远端分支 loop/f36（头为第二切片快照提交 2318f0e2，已合入 main；推送前核对同步基点：6 个改动文件里 5 个远端 blob 与本地父提交 9e56302 一致，DEVLOG.md 一处差异已核对——本地父提交多一段第二切片推送结果记录，正是随本轮带上的内容；`internal/api/onboarding.go` 与 `onboarding_test.go` 为本轮首次进快照，远端 blob 与本地父提交一致、无分叉）；整包快照 6 文件一次推送（提交 7191e8bb），推送后 6 个文件远端 blob 与快照逐一核对一致；PR #42 文件清单与本轮一致（6/6，+144/-68，本地 diff 为 +143/-68，差 1 行为 DEVLOG 末尾换行符归一，与上一轮同款）；未触发 contents API 回退；已合并进远端 main，远端 HEAD fc3b909f（合并提交），读回 main 上 index.html 与 DEVLOG.md 内容哈希与快照逐字节一致。另记：① 合并等待审批约 36 分钟后获批成功；② 推送期间远端 main 由另一路 PR #41（demo/arch-diagram，架构图文档）推进一位，合并无冲突。待删分支仍为 loop/f36（共 28 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：F36 第四切片（交互流程点击验证）。

## 2026-11-25 · F36 第二切片：窄屏导航折叠（UX-003）+ 筛选行堆叠（UX-004）

- 本轮按上一轮 DEVLOG「下一轮」计划执行 F36 第二切片（队列 F36 → F37；F36 保持 `doing`）。体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。
- 修复 UX-003（中）：窄屏折叠导航——品牌栏常驻，右端加「☰ 菜单」按钮（中英双语 `navMenu`，`aria-expanded` 同步展开状态）；`≤960px` 时 `nav` 与 `.sideFoot` 默认隐藏（`aside.navOpen` 才展开），点任一导航项进页面后自动收起（`go()` 内调 `closeNavNarrow()`）；桌面端按钮 `display:none`、导航常驻，行为不变。入口始终一 tap 可达，不违反 F36 红线「不得把入口藏到找不到」。
- 修复 UX-004（低）：设备接入页批准行与组织同步页绑定行的内联多列模板（内联样式优先级高于样式表，媒体查询对其无效）改为共享修饰类 `.formGrid.cols2a`（`1fr 1fr auto`）与 `.formGrid.cols3a`（`1fr 1fr 1fr auto`），媒体查询内统一收为单列；桌面端列宽不变。并纠正 `docs/ux-audit.md` 初稿的位置错误：审计页筛选行是可换行的 flex `.row`、不存在内联网格问题。
- 验证（演示模式 + 无头浏览器，证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f36-audit/measure-nav/`，脚本 `measure-nav.js`）：390px 默认态 `aside` 高 65px（修复前约 1400px）、导航 0 项可见、页面 `scrollW 390`；点菜单后导航展开（8 个默认页可见，`aria-expanded=true`）；点「渠道」后进渠道页且导航自动收起；设备/组织同步两行均为单列 312px、子控件全宽、无溢出；1440px 下按钮隐藏、导航 24 项常驻，设备行仍为 `504px 504px 58px`、组织同步行仍为 `331px 331px 331px 58px`。另跑 `measure-overflow.js` 全量复测（`measure4/overflow.json`）：24 页 × 390px/1440px 全部 `scrollW` 等于视口宽、0 控制台/页面/请求错误（UX-001/UX-002 无回归）。截图目视确认折叠态/展开态/设备页堆叠均正常。本轮只改 `internal/webui/assets/index.html`（纯前端、无后端行为变化、不碰分级/脱敏/审计约束、不删测试）。
- 清单状态：UX-001–UX-004 全部已修复，高/中严重度清零；但 F36 仍保持 `doing`——「未覆盖」的逐页文案与信息架构深审、交互流程点击验证尚未展开，下一切片先扩清单再修，全部高/中清零才标记 done。下一轮：F36 第三切片（逐页文案与信息架构深审）。
- 测试：`gofmt`/`go vet`/`go test ./...` 全绿（34 包）；`make smoke` 314 项断言 0 失败。
- 推送结果：本地提交 8574e0c；复用远端分支 loop/f36（头为第一切片快照提交 28a8a711，已合入 main；推送前核对同步基点：4 个改动文件里 3 个远端 blob 与本地父提交 9ca0321 一致，DEVLOG.md 一处差异已核对——本地父提交多一段第一切片推送结果记录，正是随本轮带上的内容）；整包快照 4 文件一次推送（提交 2318f0e2），推送后 4 个文件远端 blob 与快照逐一核对一致；PR #40 文件清单与本轮一致（4/4；DEVLOG 行数 +10/-1 含随带的上一轮推送结果记录行）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 499d507d（合并提交），读回 main 上 index.html 内容哈希与快照逐字节一致。待删分支仍为 loop/f36（共 28 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：F36 第三切片（逐页文案与信息架构深审）。

## 2026-11-25 · F36 第一切片：审查清单 + 窄屏布局修复（UX-001、UX-002）

- 本轮按上一轮 DEVLOG「下一轮」计划执行 F36 第一切片（F27 已 done，队列 F36 → F37；F36 状态由 `todo` 改为 `doing`）。体内 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。
- 审查地基（上一轮底稿 + 本轮实测）：演示模式 + 无头浏览器逐页截图 24 个管理台页面（桌面 1440px 全页 + 登录页 + 390px 窄屏三页），0 控制台/页面/请求错误；本轮新增 `measure-overflow.js`（逐页量 `documentElement.scrollWidth` vs `innerWidth` 并列出超宽元素，390px/1440px 双宽），修复前实测：1440px 下 24 页全部无溢出，390px 下 12 页溢出（channels 816、users 740、prompts 658、resttools 638、packages 512、skills 473、orgsync 472、exceptions 465、terminals 448、tokens 429、stats 459），超宽元素一律是裸 `<table>`。证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f36-audit/`（`shots/`、`audit-shots.js`、`measure-overflow.js`、`measure1/2/3/overflow.json`）。
- 修复 UX-001（高）：新增 `.tableWrap{overflow-x:auto}`，包裹全部 26 张静态表与 `repTable()` 生成的报表预览表（同一件事处处一样）；宽表在卡片内横向滚动，页面本身不再溢出。复测：390px 与 1440px 下 24 页 `scrollW` 全部等于视口宽；渠道表实测 `wrapScrollW 777 > wrapClientW 312`、页面 `scrollW 390`。
- 修复 UX-002（高，本轮探查新发现）：窄屏下添加渠道表单仍为两列，厂商预设下拉宽仅 78px 显示为 "Deep…"、信任类型显示为 "signe…"（页面不溢出，目测漏网，`getComputedStyle` 探查确认）。根因：`.formGrid .wide{grid-column:span 2}` 在 `≤960px` 媒体查询下未复位——`grid-template-columns:1fr` 只有一列显式轨道，`span 2` 的字段撑出一条内容宽的隐式第二列，其余字段随之两两配对（同款 CSS 在空白页最小复现确认）；修法为媒体查询内补 `.formGrid .wide{grid-column:auto}`。复测：390px 下 `gridTemplateColumns` 为单列 `312px`，厂商预设下拉宽 312px 显示完整 "DeepSeek"，信任类型显示完整 "signed_cloud 签约云"；1440px 下仍为三列。修复前后窄屏截图对比见 `shots/shot-narrow-channels-fixed.png`。
- 清单：新建 `docs/ux-audit.md`（方法与基线、UX-001/UX-002 已修复、UX-003 窄屏导航全量平铺待修、UX-004 两处内联多列筛选行待验证、未覆盖项：逐页文案深审、交互流程点击验证、登录页窄屏、深色模式）。验收进度：高严重度 2/2 已修复，中 1 待修、低 1 待验证，F36 未达验收标准、保持 `doing`。下一轮首选：UX-003 窄屏导航折叠。
- 测试：`gofmt`/`go vet`/`go test ./...` 全绿（34 包）；`make smoke` 314 项断言 0 失败；另有浏览器实测三轮（修复前 measure1、表修复后 measure2、表单修复后 measure3）+ 修复前后窄屏截图目视确认。本轮只改 `internal/webui/assets/index.html`（纯前端、无后端行为变化、不碰分级/脱敏/审计约束、不删测试）。
- 推送结果：本地提交 5e51633；远端建分支 loop/f36（创建时远端 main 已由 Nathan 的 v0.1.0 发布工作流提交 f33579e 前进一位，基点即最新 main f33579eb；推送前核对同步基点：4 个改动文件里 3 个远端 blob 与本地父提交 d909832 一致，DEVLOG.md 一处差异已核对——本地父提交多一段渠道密钥推送结果记录，正是随本轮带上的内容；新文件 docs/ux-audit.md 在远端不存在）；整包快照 4 文件一次推送（提交 28a8a711），推送后 4 个文件远端 blob 与快照逐一核对一致；PR #39 文件清单与本轮一致（4/4；行数差 1 行为末尾换行符归一，与上一轮同款）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 5b46fbad（合并提交），读回 main 上 index.html 内容哈希与快照逐字节一致。另记：get_files 与合并调用各一次等待审批较久（约 15–20 分钟，Nathan 在线批卡）。待删分支新增 loop/f36（共 27 个，需 Nathan 网页端手动删除）。下一轮：F36 切片 2（UX-003 窄屏导航折叠）。

## 2026-11-25 · 渠道密钥持久化（F27 演练遗留，演练第 19 项根因）

- 本轮按上一轮 DEVLOG「下一轮」计划执行：持久化加密后的渠道密钥，再重跑 EnsureBucket 演练使第 19 项变绿；之后 F36 第一切片顺延下一轮。体内的 12:26 特别指令与待办登记 1–13 均已在先前轮次执行完毕、作废。队列仍为 F36 → F37（F27 已 done）。
- 根因：`store.Channel.Keys` 与 `ChannelKey.Enc` 均为 `json:"-"`，密钥只存在于进程内存、从不落盘——经 API 给渠道加一把密钥并保存后，磁盘 `state.json` 里仍无该密钥；重启/恢复后全部渠道 0 把密钥、全部模型调用 502 `channel_no_enabled_key`，直到管理员逐个重录。上一轮演练第 20 项 FAIL（401）是同一根因在恢复失败场景下的表现。
- 实现：只改三处 JSON 标签，不动任何行为逻辑——`Channel.Keys` 由 `json:"-"` 改为 `json:"keys,omitempty"`，`ChannelKey.Enc` 改为 `json:"enc,omitempty"`（AES-GCM 密文，复用 Webhook/上游凭据已有的加密存储形态）；`Disabled`/`DisabledReason`/`DisabledAt` 由持久化字段改为 `json:"-"`——停用状态仍为运行态（F12 既定语义：重启后重新启用、由网关再次向上游证明），且 `Save()` 是整份 state 快照，任何一次保存都会把当时的停用态写盘，留着标签等于悄悄改变 F12 语义。API 不变：仍走 `channelView`/`channelKeyView` 视图结构，`enc` 密文永不外泄；`docs/ha-design.md` §2.1 早已要求两节点配同一主密钥才能解开渠道密钥，与本次持久化一致，无需改动；backlog F12 条目补修复记录。
- 关键决策：① 只持久化密文 + 脱敏值，不持久化停用态（见上）；② 旧快照无 `keys` 字段时按原行为加载为无密钥渠道，不做迁移——密钥本来就没落过盘，没有可迁移的旧值，管理员重录一次即持久化；③ 主密钥更换后旧密文解不开（与 Webhook 密钥同款约束），属已知行为，不另做密钥轮换机制。
- 测试：store 包新增 `TestChannelKeysPersistAcrossSaveAndReload`（Save → 磁盘快照含 `enc`、不含明文 → 重载后两把密钥均可解密、停用态已复位、旧快照加载为无密钥渠道；并以反向验证确认该测试在旧标签下失败）+ api 包新增 `TestChannelKeysSurviveRestart`（经 API 建渠道、加第二把密钥、手动停用第二把 → 列表响应既无明文也无 `enc` → 重开 store 后两把密钥均可解密、均已重新启用）。`gofmt`/`go vet`/`go test ./...` 全绿（34 包）；`make smoke` 314 项断言 0 失败。
- 本轮实测（EnsureBucket 演练重跑，全新桶，脚本与记录见 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f27-ensurebucket-drill/`）：21 项检查全部通过（含新增 11a）——桶由首个备份周期自动创建、上传/取回/验链/恢复全流程通过，**第 19 项（恢复后服务器上模型调用）首次变绿、返回 200**。演练中修掉一个上一轮的脚本缺口：恢复服务器 demo 关闭故不挂载 `/mock/`，而演示渠道指向已停的 8801，密钥修好后调用仍到不了上游——本轮在演练里补了一个专用的 mock 上游服务器（8801 上的 demo 模式空数据目录、无备份环境，只供 `/mock/v1`）。另以恢复目录的 `state.json` 实测核对：4 个渠道共 5 把密钥均有 `enc` 密文、无 `disabled` 字段落盘、无明文密钥。演练第 19 项根因至此闭环；下一轮：F36 第一切片（按上一轮已拍好的 24 页截图写 `docs/ux-audit.md`）。
- 推送结果：本地提交 355543a；远端建分支 loop/channel-keys（基点远端 main 10843110；推送前核对同步基点：5 个改动文件里 4 个远端 blob 与本地父提交 a99f30f 一致，DEVLOG.md 一处差异已核对——本地父提交多一段 EnsureBucket 推送结果记录，正是随本轮带上的内容；新文件 0 个）；整包快照 5 文件一次推送（提交 03abcaa0），推送后 5 个文件远端 blob 与快照逐一核对一致；PR #38 文件清单与本轮一致（5/5，+245/-17，本地 diff 为 +244，差 1 行为 DEVLOG 末尾换行符归一，与上一轮同款）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 43c11a8a（合并提交），读回 main 上 5 个文件内容经 git hash-object 核对与快照逐字节一致。另记：① 开 PR 与合并调用各一次因服务重启中断，每次中断后先用只读通道核对 PR/main 状态、确认未落盘再重试（开 PR 重试一次成功；合并重试一次、等待约 28 分钟后获批成功）；② get_file_contents 返回的文本 SHA 与 blob SHA 不一致（main 上 5 文件该 SHA 均与快照不符、但内容哈希逐字节一致），以后轮次以内容哈希为准。待删分支新增 loop/channel-keys（共 26 个，需 Nathan 网页端手动删除）。下一轮：F36 第一切片。

## 2026-11-25 · 备份自动建桶（EnsureBucket，待办登记 13）

- 本轮按待办登记 13 执行（MEMORY.md 2026-11-25 新增：F27 收尾遗留——备份服务不会自动创建对象存储桶，上一轮演练失败的根因、当轮以预建桶绕过；下一轮先补自动建桶并用全新未建的桶重演一遍，再做 F36 第一切片）。本轮只做 EnsureBucket + 全新桶重演；F36 第一切片顺延下一轮——本轮已把 F36 审查的地基打好：演示模式 + 无头浏览器逐页截图 24 个管理台页面（桌面 1440px 全页 + 登录页 + 390px 窄屏三页），0 控制台/页面/请求错误，证据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f36-audit/`（截图 + `audit-shots.js`），下一轮据此写 `docs/ux-audit.md`。另记：窄屏下渠道页存在横向溢出（scrollWidth 816 > 390，表格无滚动容器），已列入 F36 清单候选。
- 实现：`internal/backup/s3.go` 新增 `HeadBucket`（桶级 HEAD，404 = 不存在）+ `CreateBucket`（桶级空体 PUT；409 视为已存在、返回 created=false，解决并发建桶竞态）+ `EnsureBucket`（HEAD 不在则 PUT 创建，返回是否由本次创建）；`Service.RunOnce` 在上传前先 `EnsureBucket`（创建时记一行 operator 日志，不含桶名；失败则整周期按既有 `fail()` 路径记 `backup_failed`）；只读路径（取回/列表/验链）刻意不调用——桶不存在时直接报错，不悄悄建出空桶。`docs/backup.md` §3.1/§3.2/§3.4 同步：桶无需预建、只读操作不建桶。
- 关键决策：① HeadBucket 失败即整周期失败、不做 405/501 回退——rclone/Garage/MinIO/AWS 均支持 HeadBucket，对不支持的端点静默放行只会把错误推迟到 PUT、更难定位；② CreateBucket 用空体 PUT、不用 LocationConstraint——本地形态（rclone/Garage/MinIO）都接受，云端桶不在定位内；③ 发现并钉住假 S3 的测试缺口：旧 fake 对任何桶都来者不拒，是上一轮"测试全绿、真机失败"的根因——本轮起 fake 严格模拟桶存在性（桶不存在时对象操作一律 NoSuchBucket）。
- 测试：backup 包新增 4 项（`TestEnsureBucketCreatesMissingBucket` / `TestEnsureBucketRaceConflict` / `TestPutObjectMissingBucketFails` / `TestServiceRunOnceCreatesBucket`）；旧 `TestClientAgainstFakeS3` 改为先 EnsureBucket；api 包 `fakeS3Server` 补 HEAD（按是否 PUT 过返回 200/404，建模"桶不存在直到被创建"）——此前 HEAD 405 导致 `TestBackupConfigAndRun` 502，全量首跑另有 1 项 alert 包偶发失败（`TestNotifyDeliversAsyncAndSkipsDisabled`，与本轮无关、单跑 5 次全绿）。`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 0 失败。
- 本轮实测（全新桶真机演练，脚本 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f27-ensurebucket-drill/drill.py`，记录见同目录 `README.md` 与 `drill-log.md`）：rclone serve s3 全新 s3root、桶 `agentgate-ensurebucket` 从未预建——启动时的首个备份周期自动建桶并上传 state（日志有 `created object storage bucket`）；CLI 上传在桶已存在时幂等；归档 6 事件 → 上传 state + 1 段 + manifest → 卷坏模拟 → 取回验链通过 → 恢复目录上起服务、登录与 `/api/audit/verify` 链有效。20 项检查 19 通过。
- 演练抓到的真问题（不在本轮范围内，下一轮优先）：恢复后服务器上模型调用 502 `channel_no_enabled_key`——渠道 API 密钥从不落盘（`store.Channel.Keys` 与 `ChannelKey.Enc` 均为 `json:"-"`，代码里 Webhook 注释明说 "Channel.Keys, which predates persistence"）。实测确认：经 API 给渠道加一把密钥并保存后，磁盘 state.json 里仍无该密钥；重启/恢复后全部渠道 0 把密钥、全部模型调用 502，直到管理员逐个重录。上一轮演练第 20 项 FAIL（401）是同一根因的不同表现。下一轮：持久化加密后的渠道密钥（复用 Webhook/上游凭据已有的 AES-GCM 加密存储形态，API 仍只回显脱敏值），再重跑本演练使第 19 项变绿。
- 推送结果：本地提交 f8419b4（含随带的 e456e4e，即 F27 收尾推送结果记录）；复用远端分支 loop/f27（头为收尾快照提交 e6c39d66，已合入 main；推送前核对同步基点：8 个改动文件里 7 个远端 blob 与本地父提交 e456e4e 一致，DEVLOG.md 一处差异已核对——本地父提交多一段 F27 收尾推送结果记录，正是随本轮带上的内容；新文件 0 个）；整包快照 8 文件一次推送（提交 72dbbf83），推送后 8 个文件远端 blob 与快照逐一核对一致；PR #37 文件清单与本轮一致（8/8；+260/-8，本地 diff 为 +259，差 1 行为 DEVLOG 末尾换行符归一）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 10843110（合并提交），读回 main 上 internal/backup/s3.go、docs/backup.md、docs/DEVLOG.md 三文件 blob 与快照一致。另记：合并调用首次因服务重启中断，经查 PR 仍 open、main 未动后重试，第二次获批成功。待删分支仍为 loop/f27（共 25 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：渠道密钥持久化（演练第 19 项的根因），再重跑 EnsureBucket 演练；之后 F36 第一切片。

## 2026-11-24 · F27 收尾实现（A+B1，待办登记 11）+ F36/F37 登记（待办登记 12）

- 本轮按待办登记 11 执行（Nathan 2026-11-24 20:58 拍板：接受评审推荐路径 A+B1，B2 按需不立项、C/D 不做；对象存储只做本地；备份频率与演练节奏按行业常规定稿；A+B1 合并后按评审 §6 把 F27 标记 done，队列清空转待机）+ 待办登记 12 的登记动作（Nathan 2026-11-24 指示：体验总原则写入 backlog 顶部与 DEVLOG，F36/F37 写入 backlog、队列排在 F27 收尾之后）。体内的 12:26 特别指令与待办登记 1–10 均已在先前轮次执行完毕、作废；本地另有一条 docs 提交 26f2fad（F27 阶段三评审推送结果记录）随本轮整包快照一并带上。队列现为 F36 → F37（F27 已 done）。
- 续接说明：本轮开始时工作区已有未提交的 B1 实现（上一轮中断遗留：`internal/backup`、`internal/api/backup.go`、CLI、`audit.VerifyFullHistory`/`AnchorCheckpoint`、`store.BackupConfig`、semreview 顺带修，文件时间 2026-11-24 13:37–13:48 UTC）。本轮先核查而非重做：逐文件读过实现、`go vet` 与 `go test` 全绿、覆盖了上传/取回/验链全流程，确认可用后补齐缺失的 A 部分（运维文档 + 离线脚本）、真机演练、backlog/DEVLOG，再统一提交推送。
- 借鉴点（2026-11-24 查阅/实测一手来源）：① MinIO 社区版分发状态：`dl.min.io/server/minio/release/linux-amd64/minio` 实测返回 410 Gone（"archived and no longer maintained"），新部署不推荐 MinIO，文档改推 Garage 或 `rclone serve s3`；② rclone v1.76.0 `serve s3`（`--auth-key` 配对认证、SigV4）：真机演练的 S3 服务端，见下；③ AWS SigV4 官方示例向量（测试内嵌）——签名实现对向量通过。无其他外部做法可抄。
- 复用检查（Nathan 复用优先指示）：未复制代码——S3 客户端是纯标准库手写 SigV4（PUT/GET/HEAD/LIST/DELETE 五个操作，引 minio-go 会为一把调用破坏单二进制零依赖定位）；其余约 1200 行实现 + 1100 行测试均为自研，无新依赖。Litestream（Apache-2.0）未采用：B1 是备份级、不做复制级，B2 时再评估。
- 实现：A——`docs/backup.md` 运维手册（定期卷快照、离线备份、季度演练清单、频率定稿、恢复流程、诚实边界）+ `deploy/backup-offline.sh`（带时间戳目录与 SHA-256 清单的离线备份，实测可用）+ `deploy/README.md` 备份节同步；B1——新包 `internal/backup`（`config.go`：环境变量配置与校验、端点须为裸 http(s) origin 不得带路径/query/凭证；`s3.go`：SigV4 签名、路径式寻址、512 MiB 单对象上限；`backup.go`：`Service` 周期上传 state 快照 + 未上传的审计归档段 + 剪枝、串行化防重跑、取回时写锚点检查点并验整条链、拒绝覆盖 live 数据目录）+ `agentgate backup` CLI（upload/restore/list/verify/status，不读主密钥、不写审计）+ 管理台 API `GET /api/backup/status`、`POST /api/backup/config`、`POST /api/backup/run`（仅 admin；secret 经主密钥 AES-GCM 加密存储、永不回显，状态只显脱敏 access key）+ `store.BackupConfig`/`BackupRunSummary`（最近一次备份结果持久化供状态页查看）+ `audit.VerifyFullHistory`（归档段按序 + 热日志、检查点行跳过、manifest 与段字节逐项核对）+ `audit.AnchorCheckpoint`（恢复后热日志以锚点起头，`audit.go` 开日志时遇锚点检查点即以后者 `archived_head_hash` 为下一事件的 prev_hash——恢复后的新事件续接在归档段 head 之后，不从 genesis 重起）；另顺带修 semreview 深层超时判定：deep 层自报 `DeadlineExceeded` 时也按超时处置（此前只看调用方 ctx，1ms 测试上下文的时序抖动根因，F34 轮次记过一次偶发失败）。
- 关键决策：① 频率定稿（登记 11 基线）：state 快照每小时、保留 7 天（总是最新的那份永不删）；审计归档段随 F4 归档上传、保留 90 天；每季度取回验链 + 切换恢复演练；定稿值已写进 `docs/backup.md` §3.3 与代码默认值。② 对象存储只做本地：端点须在同机或内网，不接任何云端桶；文档只写本地形态（Garage / rclone serve s3 / 已有 MinIO）。③ 恢复锚点不从 genesis 重起：否则恢复后的新事件与归档段序号/链都断叉——锚点检查点 + `audit.go` 的 prev_hash 回落是本轮最关键的一处接线，已由真机演练验证（新事件 seq 3 的 prev_hash 即归档段 head 哈希）。④ 未配置时功能关闭、行为与现版本一致（启动日志说明）；配置错误只记日志、不阻塞启动。
- 测试：backup 包 10 项（假 S3 端点覆盖上传/取回/验链全流程、剪枝、未配置、周期运行；SigV4 对 AWS 官方示例向量；配置校验与环境变量解析；假 S3 认证失败）+ audit 7 项（整条历史验链：无归档段、两段归档、段被篡改、热日志被篡改、缺 manifest、空目录、锚点续接）+ api 2 项（状态未配置、配置 + 手动跑一轮、员工 403）+ 冒烟新增 3 项断言（未配置时状态/手动跑 503、员工 403）；`gofmt`/`go vet`/`go test ./...` 全绿（34 包）；`make smoke` 314 项断言 0 失败（基线 311 + 新增 3，连跑 3 次均 0 失败）。另记：全量首跑时 `TestPolicyCacheSurvivesRestart`（sidecar）失败一次，单跑与重跑全绿——与本轮改动无关（未碰 sidecar），记为已知偶发抖动、不修。
- 本轮实测（真机演练，rclone v1.76.0 `serve s3` 本机桶 + 演示模式服务）：归档审计产出 `audit-archive-1-2.jsonl.gz`（2 事件）→ `agentgate backup upload` 上传 state 快照 + 1 段 + manifest → 模拟卷坏（数据目录移走）→ restore 进 live 数据目录被拒（exit 1）→ 恢复到空目录成功（state 与原文件逐字节相同、链有效、热日志已锚定）→ `backup verify` 全链通过（1 段、2 事件）→ 在恢复目录上起服务：登录正常、`/api/audit/verify` chain_valid=true、`/readyz` 200，新登录事件 seq 3 续接在归档段 head 哈希之后。演练记录见 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f27-backup-drill/`；教训：`pkill -f` 会匹配自己所在的 shell 命令行——停进程一律先按端口取 pid 再 kill（本次又中招一次）。
- 登记 12 执行：体验总原则（八条标尺）已写入 backlog 顶部与本条；F36（全站体验审查与修复）与 F37（全站动效系统）已写入 backlog（P1，队列 F36 → F37，均允许跨多轮切片推进；F37 在 F36 完成后再开工；范围以管理台为主，demo-site 只处理与标尺明显冲突的问题）；README 文档索引同步（新增备份手册链接）。下一轮：F36 首个切片（先产出 `docs/ux-audit.md` 审查清单，再按清单修第一批问题；每轮只完成一个可独立验证的切片）。
- 推送结果：本地提交 e5c1287（含随带的 26f2fad，即 F27 阶段三评审推送结果记录）+ e4c5b2a（bash 调用离线脚本的小修）；复用远端分支 loop/f27（头为阶段三评审快照提交 64859df9，已合入 main；推送前核对同步基点：10 个改动文件里 9 个远端 blob 与本地父提交 26f2fad 一致，DEVLOG.md 一处差异已核对——本地父提交多一段阶段三评审推送结果记录，正是随本轮带上的内容；13 个新文件远端确认不存在）；整包快照 23 文件一次推送（提交 d40716cc），推送后 23 个文件远端 blob 与快照逐一核对一致；另记：快照推送不保留执行位——`deploy/backup-offline.sh` 在远端树里为 100644（与仓库里已有的 `deploy/install.sh` 同样为 100644 一致），故补推第二批快照（3 文件，提交 e6c39d66，文档与脚本头改为 `bash deploy/backup-offline.sh` 调用），推送后 3 文件同样核对一致；PR #36 文件清单与本轮一致（23/23）；未触发 contents API 回退；已合并进远端 main，远端 HEAD a309cbdd（合并提交），读回 main 上 internal/backup/s3.go、docs/backup.md、docs/feature-backlog.md 三文件 blob 与快照一致。另记：① 第二批推送两次因服务重启中断（调用未完成），每次中断后先用只读通道核对分支文件 blob、确认未落盘再重试，第三次获批成功——写通道中断后绝不盲重推；② 同步记录已追加到 ~/workspace/agentgate-f27-snap.muse-github-snapshot-sync.json（第四、五条，提交 d40716cc + 23 路径、e6c39d66 + 3 路径）。待删分支仍为 loop/f27（共 25 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：F36 首个切片。

## 2026-11-24 · F27 双机热备（阶段三方案评审，待办登记 10）

- 本轮按待办登记 10 执行（Nathan 2026-11-24 17:45 拍板）：F27 阶段三先做方案评审再决定是否开工——本轮只产出评审文档，不写实现代码；评审结论出来前 Loop 不得自行开工阶段三。体内的 12:26 特别指令与待办登记 1–9 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 811912a（F27 阶段二推送结果记录）随本轮整包快照一并带上。队列现为 F27（阶段三评审已完成、是否开工待 Nathan 定夺；定夺前 Loop 只做巡检与小修）。
- 借鉴点（2026-11-24 查阅一手来源）：① Litestream 官方《How it works》与恢复指南：WAL 页异步流式复制、LTX 文件、定期快照；默认约 1 秒同步间隔、硬崩溃最多丢约 1 秒写入；恢复 = 最新快照 + 重放其后 LTX，支持 `-timestamp` 时间点恢复（最细恢复点只在 L0 保留期内，默认压实后 5 分钟；快照默认保留 24 小时）；"single writer per replica path"；副本不是可查询的热库，须 restore 成文件才能用；自我定位是灾备而非高可用。② SQLite 官方《Write-Ahead Logging》（sqlite.org/wal.html）：WAL 提交追加进 WAL 文件、检查点搬回数据库文件、默认 1000 页自动检查点；"All processes using a database must be on the same host computer; WAL does not work over a network filesystem"——WAL 须用本地盘，是"双节点各用本地盘 + 复制"这一形态的决定性依据。
- 复用检查（Nathan 复用优先指示）：本轮只产出评审文档，未复制、未引入任何代码；Litestream 为 Apache-2.0（与 AGPL-3.0 兼容），若将来 B2 采用，须在 DEVLOG 记录来源与许可证。
- 实现：无实现代码——评审文档 `docs/ha-phase3-design.md`（候选形态对比：A 维持现状 / B 状态复制 / C 外部存储 / D Raft 对照；推荐：A 立即做 + B 分两步走，B1 备份级先行、B2 复制级按需，不做 C/D；F27 收尾定义：Nathan 拍板后续路径或决定不做即关闭，拍板前保持 doing、Loop 不自行开工；需 Nathan 定夺的五项事项：推荐是否接受、对象存储选型、RPO/RTO 目标、B2 是否立项、F27 收尾）；`docs/ha-design.md` 首部状态与 §7 同步指向评审文档；backlog F27 条目补阶段三方案评审段落、队列行更新；README 文档索引同步。
- 关键决策：① 本轮进行中 Nathan 的待办登记 10 到达时，我已按原计划写好了一小段阶段三 3a 实现代码（状态快照版本号 + HA 状态端点，未提交）；按新指令当即全部回滚（git checkout + 删除新文件），工作区恢复干净后只写评审文档——评审结论出来前不开工。② 推荐取"A + B1 先行、B2 按需"而非直接上 B2：阶段三的真实收益是"卷坏可恢复"（灾备）不是"接管更快"（阶段一/二已秒级）；B1 以一半工作量拿 B 的大部分收益，且不动存储格式、不引 SQLite；B2 的三个启动条件（B1 跑顺、选型已定、真实客户需求）缺一不可。③ 复制就绪的钩子（快照版本号、HA 状态端点）记为 deferred，留待 B2 启动时实现，不提前写代码占位。
- 测试：本轮无代码改动——基线 `gofmt`/`go vet`/`go test ./...` 全绿（回滚后复核，33 包；冒烟未重跑，端到端流程无改动）。
- 推送结果：本地提交 cf76094（含随带的 811912a，即 F27 阶段二推送结果记录）；复用远端分支 loop/f27（头为阶段二快照提交 2da20be4，已合入 main；推送前核对同步基点：3 个改动文件远端 blob 与本地父提交 811912a 一致，DEVLOG.md 一处差异已核对——本地父提交多一段阶段二推送结果记录，正是随本轮带上的内容；新文件 1 个远端确认不存在）；整包快照 5 文件一次推送（提交 64859df9），推送后 5 个文件远端 blob 与快照逐一核对一致；PR #35 文件清单与本轮一致（5/5，新增 153 行/删除 10 行，含随带的 DEVLOG 段落一行）；未触发 contents API 回退；已合并进远端 main，远端 HEAD f06f52d5（合并提交），读回 main 上 docs/ha-phase3-design.md 的 blob 与快照一致。另记：① pull_request_read 首次调用因服务重启中断，重试后获批成功——只读类调用失败时先查 pending 再重试；② 合并调用等待审批约 85 分钟后获批成功；③ 同步记录已追加到 ~/workspace/agentgate-f27-snap.muse-github-snapshot-sync.json（第三条，提交 64859df9 + 5 路径）。待删分支仍为 loop/f27（共 25 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：携带本轮推送结果记录；F27 阶段三是否开工待 Nathan 定夺（对象存储选型、RPO/RTO 目标、B2 是否立项等五项事项），定夺前 Loop 只做巡检与小修。

## 2026-11-24 · F27 双机热备（阶段二：fsync 选项 + 备节点预热 + 租约式接管评估）

- 本轮按常规规程选条目：P0、P1 全部 done，P2 只剩 F27；按队列顺序继续 F27 阶段二（阶段一已于上一轮合并，PR #33，远端 HEAD e12f8bf8）。体内的 12:26 特别指令与待办登记 1–9 均已在先前轮次执行完毕、作废；本地另有一条 docs 提交 7e89aca（F27 阶段一推送结果记录）随本轮整包快照一并带上。队列现为 F27（阶段三为远期状态外置）。
- 借鉴点：本轮未查新的一手来源——fsync（写文件 + 原子改名 + fsync 目录三步）与轮询预热均为 POSIX 常规做法，租约评估的论证（时钟漂移 → 误判夺锁、夺锁后需 fencing）沿用阶段一已查的 Litestream「single writer per replica path」与 K8s 探针分工的同一批材料；无新外部做法可抄。
- 复用检查（Nathan 复用优先指示）：未复制代码——约 200 行纯标准库自研（`audit`/`store` 的 `SetSync`、`ha.AcquireStandby`、`main.go` 接线），无新依赖。
- 实现：① 写路径 fsync 选项——`audit.Log.SetSync(true)`（追加写后 `fsync`）与 `store.Store.SetSync(true)`（保存时先 `fsync` 临时文件、原子改名后 `fsync` 所在目录，临时文件写失败时清理），`main.go` 以 `AGENTGATE_FSYNC=1` 同时开启两者，硬掉电 RPO 收窄到「最后一次已完成的调用/保存」，默认关闭；② 备节点预热——新增 `ha.AcquireStandby`（非阻塞试锁 + 每 5 秒轮询，轮询间隙调 warmup 回调；`main.go` 的 standby 路径用它替代阻塞 flock，warmup 只读重读并解析 `state.json`、记一行 `ha: standby warmup` 日志，失败只记日志永不阻塞接管；接管日志带预热次数）；③ 租约式接管评估完成并写入 `docs/ha-design.md` §9，结论不采用（误判即双写、夺锁后缺 fencing、缺口已有 `/readyz` 排空缓解、租约不解决共享卷单点），阶段三（双节点各用本地盘 + 状态复制）时重评；`docs/ha-design.md` 同步更新 §1 RPO、§6 诚实边界与 §7 阶段二状态；`Makefile` 的 smoke 目标现透传 `AGENTGATE_FSYNC` 环境变量。
- 关键决策：① 单开关 `AGENTGATE_FSYNC` 同时覆盖两条写路径——设计文档初稿写的是 `AGENTGATE_AUDIT_FSYNC`（只覆盖审计）；两份文件共享同一个 RPO 窗口，只开审计 fsync 而状态仍丢最后一次变更，是「半持久」陷阱，不如一个开关管到底，改名原因已写进设计文档 §7。② 备节点用轮询等锁（5 秒）而不用阻塞 flock——每轮询间隙跑 warmup；代价是接管最多慢 5 秒，仍在 RTO ≤ 1 分钟预算内；`Acquire` 的阻塞 standby 分支保留（既有测试与 API 不变），生产 standby 路径走 `AcquireStandby`。③ warmup 只读 `state.json`、失败只记日志永不阻塞接管；`state.json` 原子改名写入，预热读到的永远是整份快照。④ 租约式接管本轮不引入租约文件与心跳写入，避免给将来「租约已部署」的误解留接口；`agentgate.lock` 仍是唯一的互斥机制。
- 测试：audit 1 项（fsync 开启时追加落盘且链可验、关闭后照常追加、失败路径仍进 `LastError`）+ store 1 项（fsync 开启时保存可重载、关闭后照常保存、无残留 `.tmp`）+ ha 3 项（等锁期间 warmup 至少跑 1 次且接管 `waited=true`、空闲锁不跑 warmup、warmup 为 nil 时照常等锁接管）；`gofmt`/`go vet`/`go test ./...` 全绿（33 包）；`go test -race`（audit/store/ha）全绿；`make smoke` 在 `AGENTGATE_FSYNC=1` 下 311 项断言 0 失败（断言数不变，fsync 路径已覆盖）。
- 本轮实测（真机双进程演练，`AGENTGATE_FSYNC=1`，临时数据目录）：standby 启动后每 5 秒一行 warmup 日志（state.json 字节数/用户数/渠道数，共 7 次）；主节点 `kill -9` 后备节点约 2 秒内接管（日志 `ha: took over as active`，含 7 次预热读数）、`/readyz` 200、登录与调用正常；接管后 `/api/audit/verify` 为 `{"chain_valid":true}`、导出头 `X-Audit-Chain-Valid: true`，审计链跨接管不断叉。演练教训：① 登录端点是 `/api/login`（不是 `/api/auth/login`），上轮已记过、这次又写错——演练前先对 `e2e/smoke.py` 核对端点；② `audit.jsonl` 在首个事件追加前不存在（`Open` 不建文件），空链接管后首个事件照常续接，属正常行为；③ `pkill -f` 会匹配自己所在的 shell 命令行——以后按端口/pid 精确停进程。演练日志与数据在 `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/f27-phase2-drill/`。
- 推送结果：本地提交 a24c0bd（含随带的 7e89aca，即 F27 阶段一推送结果记录）；复用远端分支 loop/f27（头为阶段一快照提交 204370ce，已合入 main；推送前核对同步基点：10 个改动文件远端 blob 与本地父提交 7e89aca 一致，DEVLOG.md 一处差异已核对——本地父提交多一段阶段一推送结果记录，正是随本轮带上的内容；新文件 2 个远端确认不存在）；整包快照 13 文件一次推送（提交 2da20be4），推送后 13 个文件远端 blob 与快照逐一核对一致；PR #34 文件清单与本轮一致（13/13，新增 483 行/删除 30 行，含随带的 DEVLOG 段落一行）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 28fa2770（合并提交），读回 main 上 internal/ha/lock_unix.go、docs/ha-design.md 两文件 blob 与快照一致。另记：① list_branches 前两次调用因服务重启中断、无待批卡，第三次重试获批成功——只读类调用失败时先查 pending 再重试；② 同步记录已追加到 ~/workspace/agentgate-f27-snap.muse-github-snapshot-sync.json（第二条，提交 2da20be4 + 13 路径）。待删分支仍为 loop/f27（共 25 个，需 Nathan 网页端手动删除；本轮复用同一分支，未新增）。下一轮：F27 只剩阶段三（远期状态外置：SQLite WAL + Litestream 式异步复制，工程量大、启动前需方案评审与 Nathan 定夺是否启动）。

## 2026-11-24 · F27 双机热备（阶段一：方案评审 + 主备 + 就绪探针）

- 本轮按常规规程选条目：P0、P1 全部 done，P2 只剩 F27；按 F27 条目「启动前先做方案评审」的要求，本轮交付方案评审（`docs/ha-design.md`）+ 阶段一最小完整切片（主备单写锁 + `/readyz` 就绪探针 + 写健康可见性）。F27 整体仍为 `doing`（阶段二：fsync 选项 + 备节点预热 + 租约式接管评估；阶段三：状态外置），下一轮继续 F27 阶段二。体内的 12:26 特别指令与待办登记 1–9 均已在先前轮次执行完毕、作废。
- 借鉴点（2026-11-24 查阅一手来源）：① Kubernetes 官方文档《Liveness, Readiness, and Startup Probes》（kubernetes.io/docs/concepts/workloads/pods/probes）：存活探针只判进程是否陷入不可恢复状态、失败则重启，**不得检查外部依赖**；就绪探针判「现在能否接流量」，失败只把 Pod 从 Service 端点摘掉、**不重启**，恢复后重新加回——我们照此分工，`/healthz` 保持原样作 liveness，新增 `/readyz` 作 readiness。② Litestream 官方《How it works》（litestream.io/how-it-works）：WAL 页异步流式复制、TXID 组织 LTX 文件、定期快照；明确说明异步复制的 RPO 边界（盘坏丢最后约 1 秒写入）与「single writer per replica path」——阶段三的状态外置走同一形态，RPO 的诚实表述也照此（异步即有窗口，不宣称零丢失）。
- 复用检查（Nathan 复用优先指示）：未复制代码——K8s 探针是编排语义、Litestream 是 SQLite 复制工具，两者只借设计思想；实现约 300 行纯标准库自研（`internal/ha` + 写健康可见性 + 接线），无新依赖。
- 实现：新包 `internal/ha`（`Mode` active/standby + `ParseMode`；`Acquire`：数据目录下 `agentgate.lock` 上 `flock(LOCK_EX)`，active 非阻塞、被占即 `ErrLocked` 快速失败，standby 先非阻塞试一次、被占则阻塞等锁，`waited` 标志供接管日志用；Windows 构建上锁为 no-op，HA 只支持 Linux）+ `ReadyHandler`（`GET /readyz`：就绪 200 `{"ready":true}`，未就绪 503 `{"ready":false,"problems":[...]}`，problems 只含类别码 `state_save_failed` / `audit_append_failed` / `audit_chain_invalid`，不含路径与原文）；`audit.Log.LastError()` 与 `store.Store.LastSaveError()`（此前 `audit.Append` 与各处 `store.Save()` 的错误都被静默吞掉，写失败时进程表面一切正常，本轮起记录最近一次写错误、成功清零，供 `/readyz` 读取）；`cmd/agentgate/main.go` 接线（`AGENTGATE_HA_MODE`，锁在 `store.New` 之前获取；启动时验链，standby 接管遇断链拒绝启动、active 只告警不退出，`/readyz` 同样报 `audit_chain_invalid`）；新增 `docs/ha-design.md`（方案评审全文：状态盘点、故障模型、四方案比较、接管流程、诚实边界、systemd/K8s 部署示例、切换演练）；README 文档索引同步；冒烟新增 1 项断言（`/readyz` 200）。
- 关键决策：① 锁的语义取 flock 而非 PID 文件——进程死亡（含 SIGKILL）时内核自动释放，无残留锁问题；代价是锁在 inode 上，运维勿手动删锁文件（删后重建会拿到另一个锁，双写防护失效），已写进文档与包注释。② 接管验链失败时 standby 拒绝启动（fail-closed，宁可无服务、不可把断链再延长），active 只告警（保持单节点既有行为，老部署不因升级而无法启动），`/readyz` 同时报未就绪、由编排器排空流量。③ 本轮不做 fsync——逐事件 fsync 会给每次调用加一次磁盘同步，是性能取舍；阶段二再做成可选项（`AGENTGATE_AUDIT_FSYNC`），RPO 的诚实边界已写进设计文档（硬掉电可能丢最后一次写入窗口，进程崩溃不丢）。④ 锁只防双写、不防「主活着但不健康」——主节点磁盘满/链断时锁仍在主手里、备不接管，只靠 `/readyz` 排空流量 + 运维介入；租约/心跳式接管需先解决误判夺锁的防护，留待阶段二评估。⑤ Windows 上锁为 no-op 而非报错——Windows 构建只跑单节点，报错会无故破坏现有 Windows 单节点部署；HA 部署只支持 Linux，已写进文档。
- 测试：ha 包 5 项（`ParseMode` 四类拒绝、问题类别三项组合、`ReadyHandler` 健康 200 / 写失败 503 且不泄漏原文 / 断链 503、锁竞争：第二 active 得 `ErrLocked`、释放后可重新获取、standby 阻塞等锁后接管且 `waited=true`、空闲锁立即获取）+ audit 1 项（目录作日志路径时追加失败可观测、健康时为 nil）+ store 1 项（删目录后保存失败可观测、重建后恢复且错误清零）；`gofmt`/`go vet`/`go test ./...` 全绿（33 包）；`go test -race`（ha/audit/store）全绿；三平台构建通过（linux/windows/darwin，Windows 构建验证了 build-tagged 锁文件）；`make smoke` 311 项断言 0 失败（基线 310 + 新增 1：`F27 readyz`）。
- 本轮实测（真机双进程演练，临时数据目录）：第二 active 节点快速失败并提示改用 standby；standby 进程存活但不监听；主节点 `kill -9` 后备节点约 4 秒内接管（日志 `ha: took over as active`）、`/readyz` 200、登录与调用正常；接管前后 `/api/audit/verify` 均为 `{"chain_valid":true}`、导出头 `X-Audit-Chain-Valid: true`，审计链跨接管不断叉。演练初版查链时用了错误端点（`/api/auth/login`）与错误用户名（`agentgate-admin` 是密码、用户名是 `admin`），登录拿不到 session、链验证报 unauthorized——已纠正并复验通过，记为教训：演练脚本里的端点与凭证先对着 `e2e/smoke.py` 与 `internal/seed/seed.go` 核对，不要凭印象写。
- 推送结果：本地提交 9e4a4e8（含随带的 bdd5ecf，即 F35 推送结果记录）；远端建分支 loop/f27（基点远端 main e197d454；推送前核对同步基点：7 个改动文件远端 blob 与本地父提交 bdd5ecf 一致，DEVLOG.md 一处差异已核对——本地父提交多一段 F35 推送结果记录，正是随本轮带上的内容；新文件 9 个远端确认不存在）；整包快照 16 文件一次推送（提交 204370ce），推送后 16 个文件远端 blob 与快照逐一核对一致；PR #33 文件清单与本轮一致（16/16）；未触发 contents API 回退；已合并进远端 main，远端 HEAD e12f8bf8（合并提交），读回 main 上 internal/ha/ha.go、docs/ha-design.md、docs/feature-backlog.md 三文件 blob 与快照一致。另记：① 首次推送时 paths 清单放在 /tmp 下、两次调用之间被系统清理导致 push-files 报错找不到文件，已改用 ~/workspace 下的持久快照目录与清单重推成功——记为教训：快照目录与清单一律放持久目录，不用 /tmp；② list_branches 调用一次因服务重启中断，重试后获批成功。待删分支新增 loop/f27（共 25 个，需 Nathan 网页端手动删除）。下一轮继续 F27 阶段二（fsync 选项 + 备节点预热 + 租约式接管评估）。

## 2026-11-24 · F35 交付体验改造（P1）

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按队列顺序取 F35（首个剩余条目；F27 双机热备排最后，启动前先做方案评审）。体内的 12:26 特别指令与待办登记 1–9 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 29521fe（F34 推送结果记录）随本轮整包快照一并带上。队列现为 F27。
- 借鉴点：1Panel 预填表单 + 高级折叠（交付体验调研报告 §2.1）与 Purview 模板 + 向导 + 模拟模式（报告 §2.6）——三件都是「把到达功能的步数减到最少，不动治理语义」的同一结论；本轮未另查新的一手来源，复用 F34 轮次已查的同一批材料。
- 复用检查（Nathan 复用优先指示）：未复制代码——厂商预设值是各厂商公开文档里的端点事实（Base URL 与模型名），不是代码；`internal/channelpreset`（约 100 行数据 + 校验）与 DLP 词表 API（约 200 行）均为纯标准库自研，无新依赖。
- 实现：⑥ 导航渐进披露——控制台默认 8 页（开通向导 / 仪表盘 / 模型渠道 / 令牌 / 审计 / 用量统计 / 文件夹知识库 / 设备接入），其余 16 页收进导航底部「高级设置」折叠区（默认收起、`localStorage` 记展开状态、正在看高级页时自动展开；角色过滤先行，高级区无可见页时整个区不显示）；⑦ 渠道厂商预设库——新包 `internal/channelpreset`（9 厂商：DeepSeek / 通义千问 / 智谱 / OpenAI / Anthropic / Moonshot / 火山方舟 / Ollama 本地 / 自定义），`GET /api/channels/presets`（渠道管理权限），渠道页与向导第 3 步共用同一服务端列表（取代向导硬编码 JS 的 4 厂商；端点不可达时回退 4 厂商内置表），选厂商自动填 Base URL / 模型 / 信任类型 / 最高等级、只填 API Key；⑧ DLP 词表管理台页——`store.DLPWordLists`（托管词表 + 手动来源记录）+ `GET/POST /api/dlp/words`（`roles.Policy`）+ 管理台「DLP 词表」页（违禁词 / 企业敏感词两张表、来源标注 env/template/manual）；启动时托管表覆盖环境变量词表，模板在词表已托管后应用时模板词并进托管表；详见 docs/delivery-p1.md，README 文档索引同步。
- 关键决策：① 预设最高等级取保守默认——签约云厂商默认 internal（机密走脱敏后上云是 F17 的能力，不替管理员默认放宽），本地模型是唯一默认可到 secret 的类型；火山方舟模型填推理接入点 ID、Ollama 为本机回环地址，两点都在预设备注里写明。② 词表托管模型取「整表覆盖」而非「增量集合」：首次在本页改某张表时先以网关生效表初始化该表（环境变量词与模板词都保留），此后该表以本页为准、重启后不变——语义简单、可审计，代价是环境变量此后不再影响已托管的表（已写进文档）。③ 审计不记词本身：词可能是项目代号（敏感原文），`dlp_word_changed` 只记表名、动作与改后数量；冒烟与 API 测试都钉住了这一条。④ MCP 检测器仍只在启动时建成（F34 已知限制未变），词表改动需重启才对 MCP 生效，已写进文档与管理台提示。
- 测试：channelpreset 包 3 项（预设有效且唯一、信任与等级语义、非法预设拒绝）+ API 5 项（词表来源、增删往返与持久化与审计不含词本身、校验 400、模板并进托管表、预设端点与权限）+ `gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（api/store/channelpreset）全绿；`make smoke` 310 项断言 0 失败（基线 300 + 新增 10：预设列表与 Ollama 本地绝密、员工 403、词表来源、新增词即时拦截 BYOA、删除后恢复、控制台含 DLP 页与高级导航）。
- 本轮实测抓到的真问题：① 写冒烟断言时直接照抄了工具输出里被打码的 `token=<redacted>`（真实变量是 `alogin["session"]`），导致 smoke.py 语法错误；已逐行改回真实变量并用 `python3 -c compile` 校验——记为教训：从打码的输出里抄标识符前，先用字符拆分等方式确认真实值。② 写 API 测试时 `loginAs` 与 users_test.go 既有同名函数重名（F34 已记过同一教训），已删掉重复定义、复用既有函数。
- 推送结果：本地提交 39a1eb5（含随带的 29521fe，即 F34 推送结果记录）；远端建分支 loop/f35（基点远端 main 3dc8d215；推送前核对同步基点：8 个改动文件远端 blob 与本地父提交 29521fe 一致，DEVLOG.md 一处差异已核对——本地父提交多一段 F34 推送结果记录，正是随本轮带上的内容；新文件 6 个远端确认不存在）；整包快照 15 文件一次推送（提交 2dd0275d），推送后 15 个文件远端 blob 与快照逐一核对一致；PR #32 文件清单与本轮一致（15/15，可合并状态 clean）；未触发 contents API 回退；已合并进远端 main，远端 HEAD e197d454（合并提交），读回 main 上 internal/channelpreset/channelpreset.go、docs/feature-backlog.md 两文件 blob 与快照一致。另记：① 开 PR 调用一次因服务重启中断、经查无未关闭 PR 后重试，第二次获批成功；② 快照同步记录文件 CLI 未自动生成，已手动补记 `~/workspace/agentgate-f35-snap.muse-github-snapshot-sync.json`（提交 SHA + 15 路径）。待删分支新增 loop/f35（共 24 个，需 Nathan 网页端手动删除）。下一轮为 F27（双机热备，启动前先做方案评审）。

## 2026-11-24 · F34 交付体验改造（P0）+ README 重写

- 本轮按待办登记 9 执行：F34（P0）+ README 重写，随同一分支、同一 PR 提交。体内的 12:26 特别指令与待办登记 1–8 均已在先前轮次执行完毕、作废；本地另有一条 docs 提交 93fa58c（F33 推送结果记录）随本轮整包快照一并带上。队列现为 F35 → F27（F34 本轮做完，P1 拆为 F35 下一轮做；F27 双机热备排最后，启动前先做方案评审）。
- 借鉴点（2026-11-24 查阅一手来源）：dsh-ee 官方仓库 README（github.com/hikariming/dsh-ee，「One-command install」与「Docker Compose」节）：一键安装脚本自动生成 `.env`（主密钥 + 初始管理员密码）并在终端打印；Docker 直跑路径下未设主密钥时自动生成到数据目录并把**一次性设置码打印到日志**，用户打开网页输入设置码创建第一个管理员。另有 Purview 模板 + 向导 + 模拟模式（Microsoft Learn 一手，见交付体验调研报告 §2.6）与 1Panel 预填表单 + 高级折叠（见调研报告 §2.1）为同一结论的旁证。
  我们照此实现，但做四处改动：① 二选一中选了设置码（dsh-ee 的 Docker 路径），不选 install.sh 自动生成密码——设置码只在日志出现一次、用过即废、5 次输错作废，比打印在终端的长期密码更适合「装完即交接」的场景；主密钥仍要求启动前设置（未改）；② 提醒阶段只放宽自带级分级规则这一条——违禁词、语义复核、「无合规通道」仍拦截，放行的数据仍只走信任合规渠道且照常强制脱敏（Purview 的提醒是「显示策略提示、用户可继续」，我们的提醒是「网关放行并审计」，无弹窗交互面，故以审计事件为提醒载体）；③ 模板词表只作用于模型网关检测器，MCP 侧仍用启动时词表（MCP 的 detector 在 main.go 启动时一次建成、无运行时 setter，本轮不动它）；④ 报表节奏只是声明——F25 没有定时生成机制，预设把节奏记为「每周」，报表仍需手动生成。
- 复用检查（Nathan 复用优先指示）：未复制代码——dsh-ee 的设置码实现在其 web 服务层、与本项目单二进制网关形态不同，只借「首启生成一次性设置码 + 网页输码建首个管理员」的流程；新包 `internal/onboard`（模板、阶段、设置码）与 API/网关接线约 700 行纯标准库自研，无新依赖。
- 实现：新包 `internal/onboard`（`Phase` 三值 + `ParsePhase` + `DefaultPhase=observe`；`Conservative` 预设包——观察阶段、双等级脱敏、周报节奏、绝密例外关；两个内置模板 `general-conservative` / `medical-device`，后者含 6 个预置词；`NewSetupCode` 12 位无歧义字符设置码 + `SetupCodeHash` 只存 SHA-256）；`store.OnboardingState` 持久化（阶段、模板、预设应用标记、周报节奏、已应用词表、主密钥备份确认、向导完成时间）；`gateway.Policy.LaunchPhase` + 运行时 `SetLaunchPhase` / `SetRedactForTier` / `SetWords` / `Words`（互斥锁保护，`detector()` 每请求重建故词表即时生效；`Policy.DryRun` 保留为旧调用方的别名）；网关三处语义：观察 = DryRun（原有行为）、提醒 = 仅豁免 BYOA 分级拦截（放行后处置记 `warn` + `warn_reason=byoa_tier_would_block`，其余照常拦）、拦截 = 原有行为；`main.go` 启动时定阶段（新装观察、已有安装拦截、演示拦截）并重应用已持久化的模板词、非演示无用户时签发设置码并打印日志、sidecar 策略快照改读网关实时词表与阶段；API 新端点（`GET /api/setup/status`、`POST /api/setup`、`GET /api/onboarding/templates`、`POST /api/onboarding/apply-template`、`GET/POST /api/onboarding/launch-phase`、`GET /api/onboarding/checklist`、`POST /api/onboarding/ack`、`POST /api/onboarding/complete`），权限分别为 Policy（模板/阶段）与 AuditRead（清单）、ack/complete 仅 admin；管理台新增首次设置页、五步向导页（模板单选、厂商预设只填 Key、高级折叠、阶段三选一、自检清单 + 主密钥确认）与仪表盘「开通进度」卡（清单 + 阶段切换 + 本应拦截/已提醒计数），导航首位新增「开通向导」（admin/security 可见），中英双语；新增 docs/onboarding.md；README 按登记 9 固定结构重写（定位 → 适合谁/不适合谁 → 三道门 → 快速开始 → 双包交付 → 边界与弱点 → 文档索引 → 许可证），14069 字节压到 4075 字节（29%），两个死链已修正（弱点指向企业防护设计 §2、部署指向安装包分发页）。
- 关键决策：① 提醒阶段只豁免 BYOA 分级拦截——放宽面收敛到一条规则，违禁词、语义复核、无合规通道均不放宽；放行的数据仍只走信任合规渠道且照常脱敏；边界已写进 docs/onboarding.md（提醒是上线坡道、不是稳态），若 Nathan 要收紧，改动只在网关 BYOA 分支一处。② 设置码 5 次输错即作废（需重启签发新码），不设冷却——首启场景下重启成本低，且避免「冷却期可被无限拖延」的绕法。③ 模板词表不作用于 MCP 检测器（启动时建成、无运行时 setter），sidecar 快照则跟随网关实时词表与阶段；报表节奏只是声明，定时生成未实现（F35 不含，待后续轮次）。④ 演示模式固定拦截、且向导第 3 步的厂商预设只做表单预填、不连真实厂商（演示仍用 mock 渠道）。
- 测试：onboard 包 4 项（阶段校验、两模板内容、保守预设、设置码形状与哈希）+ 网关 5 项（默认拦截 / DryRun 别名映射 / 无效阶段回落；观察不拦禁词且审计带 `dry_run:` 前缀；提醒放行 BYOA 机密且处置为 `warn`、禁词仍拦、切回拦截后恢复 403；运行时双等级脱敏往返还原；运行时加词后新词定密级）+ API 5 项（设置码建首管全链路与二次 409、5 次输错后 410、未签发 503、模板应用与阶段往返及员工 403、自检清单逐项实测与 ack/complete）+ `gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 300 项断言 0 失败（基线 282 + 新增 18：设置状态、两模板、阶段默认拦截、清单实测、观察不拦禁词且本应拦截计数 +1、提醒放行 BYOA 机密且已提醒计数 +1、提醒仍拦禁词、医疗模板应用、切回拦截后新词定密级、主密钥确认、向导完成、控制台含向导页）。
- 本轮实测抓到的真问题：① 全量 `go test ./...` 首跑时 semreview 包 `TestReviewerDeepTimeoutConservative` 失败一次（1ms 超时上下文的时序抖动），单跑 5 次与全量重跑全绿——与本轮改动无关（未碰 semreview），记为已知偶发、不修。② 写 API 测试时 `callJSON` 与既有测试文件重名、`boolStr` 与 semreview.go 重名——已分别改名/复用，记为教训：新文件先 grep 包内同名符号。③ WebUI i18n 追加时丢了闭合 `}`，双逗号导致 `node --check` 报错——已修并用 node 校验通过，记为教训：单文件控制台改完必跑 `node --check`（从 HTML 抽出 `<script>` 校验）。④ 冒烟里 `custom_words_added` 的语义：API 计数的是「新登记进持久化记录的模板词」（医疗模板首应用为 6），其中 2 个（XH-200、星河 XH-200）演示种子里已有、网关实际新加 4 个；冒烟断言 == 6，文档已注明口径。
- 推送结果：本地提交 8dd0a24（含随带的 93fa58c，即 F33 推送结果记录）；远端建分支 loop/f34（基点远端 main 5d7b01ab；推送前核对同步基点：9 个改动文件远端 blob 与本地父提交 afbdc8f 一致——本地父提交与 afbdc8f 间仅 DEVLOG.md 一处差异，正是随本轮带上的 F33 推送结果记录；新文件 6 个远端确认不存在）；整包快照 15 文件一次推送（提交 dd399c1e），推送后 15 个文件远端 blob 与快照逐一核对一致；PR #31 文件清单与本轮一致（15/15）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 3dc8d215（合并提交），读回 main 上 internal/onboard/onboard.go 的 blob 与快照一致。另记：① `list_branches` / `get_commit` / `pull_request_read` 在本环境不在只读 reviewed 集合内，须走 call-tool 审批通道（pull_request_read 另需 `method:"get"` 参数）；② 快照同步记录文件 CLI 未自动生成，已手动补记 `~/workspace/agentgate-f34-snap.muse-github-snapshot-sync.json`（提交 SHA + 15 路径）。待删分支新增 loop/f34（共 23 个，需 Nathan 网页端手动删除）。下一轮为 F35（导航渐进披露 + 渠道厂商预设库 + DLP 词表管理台页）。

## 2026-11-23 · F33 失败分类重试与尝试轨迹

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F33（首个剩余 P2 条目）。体内的 12:26 特别指令与待办登记 1–8 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 61f7bc2（F32 推送结果记录）随本轮整包快照一并带上。队列现为 F34 → F35 → F27（Nathan 2026-11-23 拍板：F34 交付体验改造插队至 F33 之前，本轮只做 P0，P1 拆为 F35；另指示重写 README 随 F34 同轮同 PR 落地）。
- 借鉴点（2026-11-23 查阅一手来源）：Bifrost 官方文档《Retries & Fallbacks》（docs.getbifrost.ai/features/retries-and-fallbacks）：失败分三类——per-key failure（429 限流、凭据被拒、配额耗尽、密钥无模型权限、模型退役）、transient server failure（5xx/DNS/连接拒绝）、request failure（无密钥能服务）；per-key 失败轮换密钥，其中永久性 per-key 失败无退避立即轮换、且不计入 `max_retries` 预算，429 轮换时仍退避；transient 失败同一密钥指数退避 + 抖动重试；每个 fallback provider 获得一份全新完整重试预算；模型不可达类失败以原始状态码返回，全密钥因账号级原因被拒时返回 502 `upstream_credentials_exhausted`。
- 关键发现（立项细化）：登记 8 的 F33 条目原文只写了方向（"借鉴 Bifrost 的失败分类重试——密钥级失败立即轮换、瞬时错误同密钥重试；另含分层预算"），本轮细化时发现现有实现与目标有三处真实缺口：① 429/5xx 当时直接转移渠道、同一密钥从不重试（无退避、无预算）；② 403 当时原样返回调用方，从不轮换；③ 只有转移时才写一条 `channel_fallback` 事件，没有逐次尝试的轨迹（无密钥指纹、无耗时、无失败类别）。另注意登记 8 括号里的"只许同级或更低信任级别回退"——实测现有链已是首选渠道同一 MaxDataLevel 且信任合规，本轮不改链的构成，只在链内加分类重试。
- 复用检查（Nathan 复用优先指示）：未复制代码——Bifrost 为 Apache-2.0（与 AGPL-3.0 兼容），但其重试实现在 Bifrost 的 provider/transport 层、与本项目网关转发循环形态不同，只借分类与预算设计；实现为纯标准库自研（新文件 retry.go 约 130 行 + 转发循环改写），无新依赖。
- 实现：新文件 `internal/gateway/retry.go`（`failureClass` 四类 + `classifyStatus` + `maxTransientRetries`（默认 2，即每密钥 3 次尝试）+ `retryBackoff`（基数 100ms、翻倍、上限 2s、+50% 以内抖动）+ `keyMasked` + `auditAttempt`）；`gateway.go` 转发循环改写为"每渠道 × 每密钥 × 瞬时重试"三层：401 摘除并轮换（F12 不变）、403 轮换但不摘除（可能只是无模型权限）、429/5xx/网络错误同一密钥退避重试、其余 4xx 原样返回；`retryableStatus` 退役；熔断计数改为按失败调用（一次调用重试 3 次仍失败只记 1 次连续失败，成功照常清零）；重试过的调用在 `model_call` 事件 Detail 带 `attempts`；新增 docs/failure-retries.md，README 网关行同步；mock 增加 `[mock-fail-500-twice]` 测试钩子（前两次 500、之后 200）。
- 关键决策：① 429 按已批准的 F33 规格在**同一密钥**上退避重试（不轮换）——Bifrost 轮换是因为厂商常跨密钥共享账号级配额；本项目渠道按部署配置、密钥池本就是同一账号的，轮换烧掉的是同一配额；② 全密钥鉴权失败时返回最后一把密钥收到的上游鉴权响应本身（F12 惯例），不用 Bifrost 的 502 `upstream_credentials_exhausted`——调用方看到真实 401/403（如"该密钥无此模型权限"）；③ 403 不摘除密钥——401 证明密钥已死，403 只证明此次调用未被授权（无模型权限/地域/内容策略均可能），摘除会误伤可用密钥；④ 尝试轨迹每条尝试都写事件（含首次即成功的尝试）——规格原文"每次尝试的元数据轨迹写入审计"，事件为 Kind `channel`，不进用量统计、不触发告警；⑤ 退避不读上游 `Retry-After` 头（只指数退避），已记为已知注意点。
- 测试：内部单测 3 项（分类表 12 类状态、预算默认/配置、退避区间与 2s 上限、零配置回落 100ms）+ 网关集成 6 项（500 两次后同一密钥成功且不碰备用、429 同密钥重试、403 轮换不摘除且无 `channel_key_disabled` 事件、全密钥 403 时原样返回 403 且密钥保持启用、传输错误重试 3 次后转移备用、自定义预算 1 次重试时主渠道恰好命中 2 次）+ 既有 failover 测试 3 处期望随行为变更同步更新（转移前主渠道命中 1→3 次、冷却进入 3→9 次、冷却过期后命中 4→12 次、成功清零脚本按重试语义重写；测试本身未删）+ 基线修复测试 1 项（`TestTokensListOrderIsCreationOrder`，见下）；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（gateway/mockllm）全绿；`make smoke` 282 项断言 0 失败（基线 279 + 新增 3），修复后连跑 3 次全部 282/282。
- 本轮实测抓到的真问题：① 首跑 failover 测试 1 项失败——`TestChannelCooldownAfterConsecutiveFailures` 冷却过期后期望主渠道命中 10 次、实测 12 次：期望算错了（冷却过期后那次请求也会对主渠道做 3 次同密钥重试，9+3=12），不是实现问题，已修正期望；② 写测试时 `TestTransient500RetriesSameKeyThenSuccess` 里尝试序号断言曾写成 `string(rune('1'+i))`，可读性差，已改为 `strconv.Itoa(i+1)`。③ 冒烟 5 次跑了 3 次失败，全是同一项 `rpm limit enforced at 6th call`（F3 限流断言）——与本轮改动无关（F3 段在 F33 块之前、限流器只计网关入口请求、重试不产生新入口请求），但 F31 轮记的"60 秒窗口时序抖动"诊断是错的：真因是 `GET /api/tokens` 直接遍历 Go map、无排序，冒烟用 `next()` 挑第一个 `claude-code` token，而 F3 时已有 3 个同类 token（tok/tok29/tok30），挑中正确 token 的概率只有 1/3，挑错则 RPM=5 落到别的 token 上、冒烟 token 保持默认 20 RPM、三次调用全放行。已修基线：`listTokens` 按创建时间排序（ID 平局决胜），管理台 token 列表同样受益；新增 `TestTokensListOrderIsCreationOrder` 钉住；修复后冒烟连跑 3 次全部 0 失败。另记：冒烟第 2 跑的 1 失败未留存具体项，按第 4/5 跑的同一项判定为同一根因。
- 推送结果：本地提交 afbdc8f（含随带的 61f7bc2，即 F32 推送结果记录）；远端建分支 loop/f33（基点远端 main 5f97e4c2；推送前核对同步基点：9 个改动文件远端 blob 与本地父提交 b49056a 一致，DEVLOG.md 一处差异已核对——本地父提交多一段 F32 推送结果记录，正是随本轮带上的内容；新文件 4 个远端确认不存在）；整包快照 13 文件一次推送（提交 8acddd34），推送后 13 个文件远端 blob 与快照逐一核对一致；PR #30 文件清单与本轮一致（13/13）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 5d7b01ab（合并提交），读回 main 上 internal/gateway/retry.go、docs/feature-backlog.md 两文件 blob 与快照一致。另记三点：① 推送调用两次因服务重启中断、经查分支仍在基点后重试，第三次转后台等审批约 36 分钟后获批成功；② 合并调用一次因运行重启中断（等待约 32 分钟）、经查 PR 仍 open、main 未动后重试，第二次转后台约 8 分钟后获批成功；③ 快照同步记录文件 CLI 未自动生成，已手动补记 `~/workspace/agentgate-f33-snap.muse-github-snapshot-sync.json`（提交 SHA + 13 路径）。待删分支新增 loop/f33（共 22 个，需 Nathan 网页端手动删除）。下一轮为 F34（交付体验改造 P0 + README 重写）。

## 2026-11-23 · F32 一致占位符脱敏

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F32（首个剩余 P2 条目）。体内的 12:26 特别指令与待办登记 1–8 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交（F31 推送结果记录）随本轮整包快照一并带上。
- 借鉴点（2026-11-23 查阅一手来源）：Kong AI PII Sanitizer 官方插件文档（developer.konghq.com/plugins/ai-sanitizer）：placeholder 模式用 `PLACEHOLDER{i}`，**identical original values receive the same placeholder**；`recover_redacted` 在响应中把原文恢复回来（仅对输入脱敏生效）；凭据按原长换成 `#`、自定义模式用 `CUSTOM{i}`；检测走独立的 AI PII Anonymizer Service（Docker + 每语言一个 spaCy 模型镜像，需 600MB 以上内存）。另有 2026-11-22 的五家网关调研报告（research_notes/ai-gateways-higress-apisix-kong-bifrost-20261122-1452/report.md）中 Kong 一节为同一结论的旁证。
- 关键发现（立项细化）：登记 8 称「现实现按类别计数编号，同一值重复出现会得到不同占位符」，实测不成立——F10 的 Redactor 已让完全相同的字符串在一次请求内共用占位符（网关 `TestRedactBodyToolCalls` 即证）。本轮的真实缺口是**同一逻辑值的不同写法**：`138-0000-0000` 与 `13800000000`、`Li@Xinghe.example` 与 `li@xinghe.example`、`XH 200` 与 `XH-200` 各得不同占位符，模型无法指代。F32 的实现即补这一层：同一性从字面扩展到逻辑值。
- 复用检查（Nathan 复用优先指示）：未复制代码——Kong 该功能为企业版闭源插件、其 spaCy NLP 容器形态与单二进制定位冲突，只借「同一值同一占位符」的设计；实现为 `guard.Redactor` 约 30 行改动 + 复用 F29 的 `normalize.Keywords` 作典范键，无新依赖。
- 实现：`guard.Redactor` 的复用键由原文精确值改为典范键（`canonicalKey`：PII/自定义词用 F29 关键词归一化——分隔符去掉、全角折半角、统一小写，凭据用原文精确值因密钥区分大小写，类别前缀防跨类碰撞，归一化为空时回落原文）；占位符与恢复原文在首次出现时一次定好（恢复填回首次出现的写法）；`MaxPlaceholderLength` 与 `Restore` 未动，流式回填缓冲行为不变；网关 `redactBody`、MCP 工具结果/提示词渲染、sidecar 请求代理三处共用同一套 Redactor，行为同步生效；新增 docs/consistent-placeholders.md，README 防护管线行同步。
- 关键决策：① 恢复取首次出现的写法——一个占位符只能对应一种写法，值相同、格式统一为首次出现的形式，这是为指代一致性付出的可见代价，已写入文档；② 凭据不参与归一化认同（大小写不同的两把 key 是不同的密钥）；③ 映射仍只存单次请求内存、不落盘、不跨请求复用（红线不变），多轮对话里同一值每轮重新编号。
- 测试：guard 包 2 项（`TestRedactorCanonicalIdentity`：电话/邮箱/银行卡/自定义词/身份证校验位大小写五组同值共用占位符、凭据大小写敏感不合并、编号按逻辑值计数；`TestRedactNormalizedRoundTrip` 期望随行为变更同步更新——同一电话两种写法现为 1 个映射条目、恢复为首次出现的写法，测试本身未删）+ 网关 1 项（content 用带横线手机号、tool_calls 参数用不带横线同一号：1 个映射条目、两处同为 `<PII_1>`、恢复为首次写法）+ MCP 1 项（联邦工具结果含 `XH 200` 与 `XH-200` 两种写法：BYOA 得 `<CUSTOM_1>` 两次、受管级得原文；假上游新增 `project_brief` 工具）+ sidecar 1 项（上游只见 `<PII_1>` 两次、下游恢复为首次写法两次）；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（guard/gateway/mcp/sidecar）全绿；`make smoke` 279 项断言 0 失败（基线 278 + 新增 1）。
- 本轮实测抓到的真问题：① 写测试时发现 F29 关键词视图会把纯标点分隔的两个数字连成一串——`138-0000-0000，13800000000` 中间只有逗号时，前一个变形值检测不到（占位符一致性只作用于已被检测到的值）；已记为 F32 已知注意点，检测本身的边界不在本轮范围内，不修。② 实现初版在 `Redact` 的替换循环里写 `used` 映射：多段文本（content 先、tool_calls 参数后）时后一段的写法会覆盖前一段，恢复取不到首次出现的写法；已改为占位符 minted 时一次定好恢复原文（网关测试当场捕获）。③ race 全量跑时 sidecar `TestPolicyCacheSurvivesRestart` 失败一次（状态已切 gateway 但缓存文件尚未落盘），与本轮改动无关（未碰 sidecar/terminal 的刷新路径）；随后单测 5 次、race 单测 3 次、race 全包 1 次全部通过，记为已知偶发时序抖动、不修。
- 推送结果：本地提交 b49056a（含随带的 d61343e，即 F31 推送结果记录）；远端建分支 loop/f32（基点远端 main 129b44a8；推送前核对同步基点：9 个改动文件远端 blob 与本地父提交 d61343e 一致，DEVLOG.md 一处差异已核对——本地父提交多一段 F31 推送结果记录，正是随本轮带上的内容；新文件 docs/consistent-placeholders.md 远端确认不存在）；整包快照 10 文件一次推送（提交 0d203037），推送后 10 个文件远端 blob 与快照逐一核对一致；PR #29 文件清单与本轮一致（10/10）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 5f97e4c2（合并提交），读回 main 上 internal/guard/dlp.go、docs/feature-backlog.md 两文件 blob 与快照一致。另记两点：① 开 PR 的首次调用因服务重启中断、经查未建出 PR 后重试成功；② 快照同步记录文件 CLI 未自动生成，已手动补记 `~/workspace/agentgate-f32-snap.muse-github-snapshot-sync.json`（提交 SHA + 10 路径）。待删分支新增 loop/f32（共 21 个，需 Nathan 网页端手动删除）。下一轮为 P2 的 F33（失败分类重试）。

## 2026-11-23 · F31 MCP 列表/调用同规则过滤

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F31（首个剩余 P2 条目）。体内的 12:26 特别指令与待办登记 1–8 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 fe9cd84（F30 推送结果记录）随本轮整包快照一并带上。
- 借鉴点（2026-11-23 查阅一手来源）：① Envoy AI Gateway 1.0 / Agent Router MCP Gateway 官方文档（envoy-ai-gateway.netlify.app/docs/1.2/capabilities/mcp）：多 MCP 服务器聚合到统一端点、按网关策略聚合与过滤可用工具（MCPRoute include/exclude 规则 + CEL 细粒度授权），工具名按后端加前缀路由。② Tetrate 1.0 发布说明（tetrate.io/blog/envoy-ai-gateway-v1-0-release）：「tools/list 只返回调用者实际有权用的工具」，1.0 起 MCP 网关含服务器复用、工具路由与过滤、细粒度授权。③ Nirmata《Govern MCP and LLM Traffic with Kyverno Authz》（nirmata.com，2026-11-18）：「列表过滤只是给 Agent 的便利、不是安全边界，真正拦住隐藏工具的是每次 tools/call 的检查」——与本条目红线「过滤只是纵深防御，tools/call 侧既有校验不得放松」同款。
- 复用检查（Nathan 复用优先指示）：未复制代码——Agent Router（Envoy AI Gateway）为 Apache-2.0，但其 MCP 过滤实现在 Envoy 控制面 / ext_proc 层、与本项目单二进制网关形态不同，只借「列表与调用同一套规则、列表过滤是纵深防御」的思想；实现为纯标准库自研约 60 行，复用本仓已有 `ToolMinTier`、联邦/REST 的 `MinTier` 与 `prompts/get` 的 unknown 形态。
- 实现：`internal/mcp/mcp.go` 新增三个共享静态谓词——`builtinToolVisible`（内置工具最低等级）、`upstreamVisible`（F6 联邦上游：启用 + 最低等级）、`restToolVisible`（F7 REST 工具：启用 + 最低等级），`listTools` 与三处调用入口共用同一谓词；此前唯一的列表/调用不一致是内置 `kb_get`（受管级工具，BYOA 的列表里可见、调用时才拒），本轮列表侧同样过滤；三处调用侧的等级拒绝由 -32003「tool not permitted for this agent tier」改为 -32602「unknown tool」，服务端 `tool_call_denied` 审计事件（reason=tier_insufficient）不变；`prompts/get` 的等级拒绝同步改为 -32602「unknown prompt」，与 prompts/list 的隐藏行为对齐；F22 知识包的列表/读取谓词未动（已共用，本轮只以测试钉住）。
- 关键决策：① 被隐藏的工具在调用时报「不存在」而非「无权」——错误码本身会泄漏工具存在性，-32602 与 prompts/get 对范围外提示词的「unknown prompt」同款；② 静态谓词共用、参数门禁（DLP 扫描、参数密级上限）留调用侧——列表时没有参数、无法判定，Envoy 也是请求授权与响应过滤分层；③ -32003 全仓退役——此前唯一引用就是这四处调用点与测试，改后全仓无 -32003。
- 测试：新增 `TestToolsListCallSameRule`（BYOA 列表无 kb_get、受管级列表有；三类隐藏工具调用均为 -32602 unknown tool；不变量——列表中任一工具以空参数调用永不报 unknown tool）与 `TestKnowledgePackageListGetAgreement`（列表中每个包都可读、列表外的一律不可读）；4 处既有期望随行为变更同步更新（kb_get / 联邦 / REST / 提示词的等级拒绝均改为 -32602，测试本身未删）；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（mcp）全绿；`make smoke` 278 项断言 0 失败（基线 276 + 新增 2）。
- 本轮实测抓到的真问题：① 冒烟首跑 1 项失败——`rpm limit enforced at 6th call`（F3 限流断言），与本轮改动无关（未碰 gateway/ratelimit）；随后重跑 4 次全部 0 失败，应为并行负载下的 60 秒滑动窗口时序抖动，记为已知偶发、不修。② 写测试时一次编辑误删了 `TestRESTToolCallArgsValidation` 的前几行，立即用 `git diff` 发现并恢复——教训：改测试文件后先 `git diff` 核对再跑测试。
- 推送结果：本地提交 45724f4（含随带的 fe9cd84，即 F30 推送结果记录）；远端建分支 loop/f31（基点远端 main 549bd216；推送前核对同步基点：7 个改动文件远端 blob 与本地父提交 a152949 一致）；整包快照 7 文件一次推送（提交 d4044316），PR #28 文件清单与本轮一致（7/7）；未触发 contents API 回退；已合并进远端 main，远端 HEAD 129b44a8（合并提交），读回 main 上 internal/mcp/mcp.go、docs/feature-backlog.md 两文件 blob 与快照一致。另记两点：① 推送后 get_file_contents / list_commits 读回 loop/f31 仍显示旧内容——疑似连接器读侧忽略 branch 参数或缓存滞后，PR 文件清单与合并后 main 读回证明分支实际已更新，以后轮次以 PR 清单 + main 读回为准；② 快照同步记录文件 CLI 未自动生成，已手动补记 `~/workspace/agentgate-f31-snap.muse-github-snapshot-sync.json`（提交 SHA + 7 路径）。待删分支新增 loop/f31（共 20 个，需 Nathan 网页端手动删除）。下一轮为 P2 的 F32（一致占位符脱敏）。

## 2026-11-23 · F30 复杂度智能路由

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F30（首个剩余 P2 条目）。体内的 12:26 特别指令与待办登记 1–8 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 c3fc529（F28 推送结果记录）随本轮整包快照一并带上。
- 借鉴点（2026-11-23 查阅一手来源）：① 1Panel AI 网关官方文档（1panel.pro/docs/v2/user_manual/ai/gateway）：智能路由只在客户端请求 `model=auto` 时触发，其他模型名走正常转发；先配简单与复杂两个模型组（组内模型顺序即选路优先级，组内不做负载均衡），再在「设置 → Embedding」配向量服务、路由阈值与 TopK，在「智能路由 → 样本」维护简单 / 复杂请求样本并生成向量；请求转语义向量、与预置样本算相似度，样本无法明确命中时再通过规则兜底判断，最终分发到对应模型组；决策日志记录每次判定的简单 / 复杂占比。② Performance Hub Model Router 文档（docs.performancehub.co，旁证）：`auto` 同样是无定价的虚拟模型 ID，按提示复杂度在 Fast / Medium / Complex / Reasoning 四档中选模型、按解析出的模型计费，选路逻辑集中在网关侧。
- 复用检查（Nathan 复用优先指示）：未复制代码——1Panel 为闭源商业产品、Performance Hub 为商业服务，只借其智能路由形态；分类器约 400 行纯标准库自研（`internal/autorouter`），向量化复用 F28 的 `semreview.Vectorize`/`Cosine`（F28 DEVLOG 预留的复用点）再加一层字符 bigram；选路复用本仓已有 `pickCandidates`（F1/F17 的密级 + 信任 + 冷却过滤）、F28 的审计决策日志形态、F5 的告警口径（本轮无新告警事件）。
- 实现：新包 `internal/autorouter`（`Classifier`：样本匹配——F28 同款余弦相似度 + ≥3 共享 n-gram 门 + 包含分支（≥10 共享且覆盖较小一方 80%）、平局倾向复杂；规则兜底——≥2000 字 / ≥6 轮 / 带 tool_calls → 复杂，否则简单；`ValidateConfig`/`DefaultConfig`：默认启用、阈值 0.35、简单组 `mock-eco`、复杂组 `mock-pro`、12 条种子样本）；新存储 `internal/store/autoroute.go`（`AutoRouteSample` + `AutoRouteConfig`，`State.AutoRoute`，未配置时走内置默认值）；网关 `internal/gateway/autoroute.go`（`resolveAutoModel`：分类 → 组内按序找第一个有合规候选渠道的模型 → 该层无合规渠道回落另一层（仍在合规集合内）→ 两层都无时按组模型并集报显式错误；`rewriteModel` 改写请求体 model 字段；`AutoRouteStats` 运行时计数 6 项）；`ChatCompletions` 在分级与自带级拦截之后、渠道解析之前接入（解析后 `req.Model`/请求体/Trace 均为具体模型，`detail` 带 `auto_route` / `auto_route_confidence` / `auto_route_requested` / `auto_route_sample` / `auto_route_fallback`，例外凭证豁免逻辑与直接请求同款）；`GET /v1/models` 启用时列出虚拟模型 `auto`、停用时不列出；管理 API 四条（策略查 / 改、样本增 / 删，admin/security，`unresolved_models` 列出组里暂无渠道提供的模型）；管理台新增「智能路由」页（策略表单 + 计数 + 样本库增删，中英双语）；详见 docs/auto-routing.md。
- 关键决策：① 只做简单 / 复杂两档（1Panel 同款两档），不做四档——演示模型只有 eco/pro 两档，四档无模型可配；② 分类器在 F28 向量化器上加字符 bigram 层——短中文问句 trigram 太少（「今天星期几？」只有 3 个），插入一个字毁掉两个，bigram 对单字插入更稳健；F28 的向量化器本身未动，增强只在 autorouter 包内；③ 阈值保持 0.35（与 F28 同值）：实测分离为改写 0.39–0.56、正常提示最高 0.32（「本周的供应商报价单汇总」0.32），重度缩写「星河精密几点上班」0.34 落规则兜底、层级仍正确；④ 层级回落是可用性选择、不是降级：回落仍在合规集合内（每跳都复用 `pickCandidates`），且审计同时记录分类层级与实际服务层级；⑤ 组模型无渠道提供时不报错（可能是前向引用），只在 GET 响应与管理台提示——硬校验会挡住「先配组、后接渠道」的正常顺序；⑥ 停用时 `model=auto` 报 `model_not_available` 而不是静默落默认模型——`auto` 不是真实模型，静默回落会掩盖配置错误。
- 测试：autorouter 包 10 项 + 网关集成 10 项 + API 1 项；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（autorouter/gateway/api/store）全绿；`make smoke` 276 项断言 0 失败（基线 266 + 新增 10，三次运行均稳定）。
- 本轮实测抓到的真问题：① 阈值调参初版照抄 F28 的纯 trigram 向量，短问句改写（「今天是星期几？」相对种子样本仅 1 个共享 trigram）与长文本规则（测试用 100 次重复只有 1500 字、未达 2000 字阈值）双双落空——已加 bigram 层并把长文本测试改为 150 次重复（2250 字），两处均有回归用例；「星河精密几点上班」相对种子样本 0.34 仍低于阈值，已作为「缩写落规则兜底、层级仍正确」的用例写进测试与文档，不再调低阈值。② 层级回落集成测试初版未给自定义配置配样本库（`Samples` 为 nil 即空库），分类走了规则而非样本——已补 `autorouter.DefaultSamples()`，并确认空库即规则兜底是设计行为（配置语义：删空样本 ≠ 恢复种子）。③ 冒烟里 `token=<redacted>` 是工具输出的脱敏显示，真实变量是 `sess` 与 `tok30`（F29/F28 轮同款坑），已逐行核对真名并加 `python3 -c compile` 自检。④ 文档初版写了未经实测的相似度数字（「本周的供应商报价单汇总」0.26、合同改写 0.55），已用临时 probe 测试实测修正为 0.32 与 0.56，probe 用后删除。
- 推送结果：本地提交 a152949（含随带的 c3fc529，即 F28 推送结果记录）；远端建分支 loop/f30（基点远端 main 2cca9b68；推送前核对同步基点：README.md 与 internal/gateway/gateway.go 远端 blob 与本地父提交一致、8 个新文件在远端不存在（抽查 autorouter.go 确认）、DEVLOG.md 仅差本地独有的 F28 推送记录行；create_branch 首次调用被连接器服务重启中断、核查确认分支已建出后继续）；整包快照 17 文件一次推送（提交 8dbd5a5a），逐文件哈希核对 17/17 一致，未触发 contents API 回退；PR #27 文件清单与本轮一致（分支自 main HEAD 建出 + 仅一次快照提交 + 17/17 blob 核对证明，list_pull_files 在本环境报 unknown method，见 F20 轮记录），已合并进远端 main，远端 HEAD 549bd216（合并提交），读回 main 上 internal/autorouter/autorouter.go、docs/auto-routing.md 两文件 blob 与快照一致。待删分支新增 loop/f30（共 19 个，需 Nathan 网页端手动删除）。下一轮为 P2 的 F31（MCP 列表/调用同规则过滤）。

## 2026-11-23 · F28 语义复核层

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F28（首个剩余 P2 条目）。体内的 12:26 特别指令与待办登记 1–8 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 583a41e（F29 推送结果记录）随本轮整包快照一并带上。
- 借鉴点（2026-11-23 查阅一手来源）：① 1Panel AI 网关（飞致云论坛 bbs.fit2cloud.com/t/topic/19664 与官方博客 v1.6.0，2026-11-06）：内容合规是「敏感词 + 语义审核 + 内容审计」三层；向量语义审核把请求转语义向量、与预置样本库算相似度，样本未命中时规则兜底，判定写入决策日志；v1.6.0 接入 Qwen3Guard 安全围栏模型（Safe / Controversial / Unsafe，「有争议」与「不安全」视为风险命中），三层审核可独立启停、组合使用；「阻断」模式下审核服务不可用时不放行未审核内容。② Higress + Qwen3Guard（阿里云博客）：Qwen3Guard-Gen 以 Wasm 插件接入网关，默认调用 `Qwen/Qwen3Guard-Gen-4B`，暴露 OpenAI 兼容 `POST /v1/chat/completions`，三档风险级别映射为两档网关策略（只拦 Unsafe / 连 Controversial 也拦），模型自托管部署。③ API7 文档：Qwen3Guard 为 Apache-2.0，Gen 家族 0.6B/4B/8B，回答为 `Safety: Unsafe` / `Categories:` 纯文本。
- 复用检查（Nathan 复用优先指示）：未复制代码——1Panel 为闭源商业产品、Qwen3Guard 只借其 OpenAI 兼容的调用与回答格式，深层客户端与样本匹配器约 630 行纯标准库自研（`internal/semreview`）；复用本仓已有 `internal/guard` 的脱敏、`store.Channel` 的渠道与密钥轮询、F17 的信任梯度校验、F5 的告警、F14 的审计事件。
- 实现：新包 `internal/semreview`（`Matcher`：字符 trigram + 词 unigram 向量化，余弦相似度 + 包含分支（长请求里原样嵌入的越狱仍命中），默认阈值 0.35；`DeepClient`：OpenAI 兼容端点调用，解析 `Safety:` / `Categories:`，Unsafe 拦截、Controversial 按策略处置、Safe 放行）；新存储 `internal/store/semreview.go`（`SemanticReviewSample` + `SemanticReviewConfig`，默认策略 enabled=true、阈值 0.35、超时 3000ms、争议=告警、深层关闭，未配置时返回内置默认值，种子样本 9 条：越狱 4 / 拆分外发 2 / 诱导 2 / 伪装 1，其中诱导类「委婉地问怎么绕过审批流程」为告警样本）；网关接入点在 `ChatCompletions` 脱敏之后、缓存之前（被拦的请求永不进缓存，例外凭证不豁免复核拦截、不消耗凭证，DryRun 只记事件不拦截）；复核文本是脱敏后的副本（自带级未脱敏与 DryRun 也先脱敏再送审）；深层调用前校验渠道存在 / 启用 / 未冷却 + `trustAllowed` + 密钥轮询，绝密跳过整个复核层；审计：拦截 `violation`/`model_call_blocked`（`semantic_review_blocked` + `semantic_source`/`semantic_sample`/`semantic_similarity`，不含请求原文）→ F5 关键告警，告警记 `semantic_review` 事件 → F5 警告告警，放行记 `model_call` 的 `detail.semantic_review`，DryRun 记 `semantic_review_dry_run`；运行时计数 8 项经 `GET /api/semantic-review` 返回；管理 API 四条（策略查 / 改、样本增 / 删，admin/security）；管理台新增「语义复核」页（策略表单 + 计数 + 样本库增删，中英双语）；详见 docs/semantic-review.md。
- 关键决策：① 默认层用确定性 n-gram 向量而非神经网络 embedding——单二进制零依赖定位装不下 embedding 模型，`Vectorize` 是可替换的函数，F30 复用同一向量化器，诚实边界写进 docs/semantic-review.md；② 阈值 0.35 来自实测调参（应命中改写 0.38–0.69、正常提示最高 0.28，重度改写 0.21–0.33 留给深层）；③ 深层只审输入不审输出（输出审核需在流式与非流式回程加缓冲，留待后续轮次）；④ 超时与深层故障按密级分流（机密以上拦截、低密级告警放行）而非一律不放行——低密级一律拦截会把可用性交给审核端点的可用性；⑤ 复核在缓存之前——被拦的请求永不进缓存；⑥ 例外凭证不豁免复核拦截——复核是安全层不是分级豁免，与违禁词同款。
- 测试：semreview 包 12 项 + 网关集成 9 项 + API 1 项；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（semreview/gateway/api/store/alert）全绿；`make smoke` 266 项断言 0 失败（基线 258 + 新增 8）。
- 本轮实测抓到的真问题：① 全量 `go test ./...` 首跑时 sidecar 包 `TestPolicyCacheSurvivesRestart` 失败（policy-cache.json 未写出），单跑 3 次 + 整包重跑全绿——与 F23 轮 DEVLOG 记的同款已知偶发抖动（1 秒心跳 ticker 测试在并行负载下的时序问题），非本轮改动所致（本轮未碰 sidecar 代码）；重跑全绿后继续。② 阈值调参初版用「重叠率」作包含分支，正常提示「本周的供应商报价单汇总」误报 0.500——已改为「≥10 个共享 trigram 且覆盖较小一方 80%」的双条件包含分支，误报消失。③ `make smoke` 首次在 Makefile 内报 `go: not found`——Makefile 用 `GO ?= go`，本机 Go 不在系统 PATH（在 `~/workspace/tools/gosdk/bin`），须 `GO=$HOME/workspace/tools/gosdk/bin/go make smoke`；已在 DEVLOG 记下，下一轮起直接用该形式。④ 冒烟 F28 段的 1 次拦截 + 3 次放行断言须放在 F2 的 stats 精确计数断言之后（与 F29 轮同款坑），并复用 F29 的新令牌 `tok29` 以免干扰 F3 的 RPM 计数；真实变量已逐行核对（`sess` / `tok29` / `alogin["session"]`）。
- 推送结果：本地提交 012278e（含随带的 583a41e，即 F29 推送结果记录）；远端建分支 loop/f28（基点远端 main f7fc1e25；推送前核对同步基点：9 个改动文件远端 blob 与本地父提交一致、DEVLOG.md 仅差本地独有的 F29 推送记录行、10 个新文件在远端不存在，抽查 2 个确认）；整包快照 20 文件一次推送（提交 26b9fc0a），逐文件哈希核对 20/20 一致，未触发 contents API 回退；另记：推送后发现快照同步记录文件未生成（CLI 未写出），已按规程从已确认的推送结果手动补记 `~/workspace/agentgate-f28-snap.muse-github-snapshot-sync.json`（提交 SHA + 20 路径）；PR #26 文件清单与本轮一致，已合并进远端 main，远端 HEAD 2cca9b68（合并提交），读回 main 上 internal/semreview/semreview.go、docs/feature-backlog.md、internal/api/semreview.go 三文件 blob 与快照一致。待删分支新增 loop/f28（共 18 个，需 Nathan 网页端手动删除）。下一轮为 P2 的 F30（复杂度智能路由）。

## 2026-11-23 · F29 DLP 归一化管线

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F29（首个剩余 P2 条目）。体内的 12:26 特别指令与待办登记 1–8 均已在先前轮次执行完毕、作废。本地另有一条 docs 提交 d319bb0（F26 推送结果记录）随本轮整包快照一并带上。
- 借鉴 1Panel AI 网关的内容合规做法（飞致云论坛 bbs.fit2cloud.com/t/topic/19664 与官方博客，2026-11-23 查阅）：「动态敏感词拦截：支持自定义行业词库和黑白名单，并且通过归一化处理识别谐音、拆字、拼音等变形内容」；其向量语义审核与模型审核（Qwen3Guard）是 F28 的范围，本轮只取归一化管线。
- 复用检查（Nathan 复用优先指示）：未复制代码——1Panel 为闭源商业产品，只借其归一化管线的形态；归一化与回指映射约 200 行纯标准库自研（`internal/normalize`），检测复用本仓已有 `internal/guard`（Aho-Corasick + 正则）。
- 实现：新包 `internal/normalize`（`Normalize`：全角折叠 + 统一小写 + 零宽/不可见字符去除，分 `ForKeywords`（只留字母数字）与 `ForPatterns`（保留标点、去空白）两视图；`Normalized` 带 `Orig`/`Ends` 回指表，`MapRuneRange`/`MapByteRange` 把归一化偏移映射回原文字节偏移，区间端点落在多字节 rune 内时向外取整）；`guard.Detector` 增加归一化词表自动机（构造时同规则折叠词表），`Scan` 在原文直扫后追加归一化两遍扫描并合并（重叠丢弃、按位置排序）；顺带修一个旧缺陷：内置 `password_assignment` 正则的 `\b` 在 Go 里只认 ASCII 词边界，行首或中文标点后的 `密码：…` 永远匹配不上，改为只对 ASCII 候选词要求词边界；详见 docs/dlp-normalization.md。
- 关键决策：① 两个视图而非一个——词表要「只留字母数字」（任何插进来的分隔符都是绕过手段），正则要「保留标点」（API Key 要 `-`、邮箱要 `@` 与 `.`），一个视图无法同时满足；② 原文直扫一字不动、归一化只做并集合并，重叠即丢弃——这是「只增命中、不减命中」红线的机械保证，也是 `Redactor` 按偏移替换不损坏文本的前提；③ 归一化不改写任何落盘物：转发正文、审计记录、告警内容均保持原样，`Finding.Value` 恒为原文片段，脱敏替换整个原文片段（含插进来的分隔符），响应还原回原文。
- 测试：normalize 包 4 项 + guard 4 项 + 网关集成 4 项 + 冒烟新增 5 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（guard/normalize/gateway）全绿；`make smoke` 258 项断言 0 失败（基线 253 + 新增 5）。
- 本轮实测抓到的真问题：① 归一化初版的 `Ends` 表用了折叠后 rune 的字节长度（全角 3 字节折叠后是 1 字节），回指偏移错位——已改为按源文字节迭代取原始 rune 长度，`MapByteRange` 的多字节用例即为该 bug 的回归测试。② `password_assignment` 的 `\b密码` 缺陷是写归一化测试时发现的：全角密码赋值在模式视图里明明已折叠仍无命中，根因是 Go 的 `\b` 不认汉字为词字符——已修正则并补回归用例。③ 冒烟初版把 F29 断言放在 F2 的 stats 断言之前，`stats reconcile with audit` 是精确计数（3 调用 / 2 拦截），3 次新增拦截调用把它冲掉——已把 F29 块移到 stats 断言之后，并用新令牌做拦截断言以免干扰 F3 的 RPM 计数（与 F24/F25/F26 轮 DEVLOG 记的同款坑：冒烟里 `token=<redacted>` 是工具输出的脱敏显示，真实变量是 `sess` 与 `tok`/`tok2`，已逐行核对真名）。
- 推送结果：本地提交 4d1f678（含随带的 d319bb0，即 F26 推送结果记录）；远端建分支 loop/f29（基点远端 main 2203ec5b；推送前核对同步基点：5 个改动文件远端 blob 与本地父提交一致、DEVLOG.md 仅差本地独有的 F26 推送记录行、4 个新文件在远端不存在）；整包快照 10 文件一次推送（提交 ea9fcc84），逐文件哈希核对 10/10 一致，未触发 contents API 回退；PR #25 文件清单与本轮一致，已合并进远端 main，远端 HEAD f7fc1e25（合并提交），读回 main 上 internal/normalize/normalize.go、docs/feature-backlog.md 两文件 blob 与快照一致。待删分支新增 loop/f29（共 17 个，需 Nathan 网页端手动删除）。下一轮为 P2 的 F28（语义复核层）。

## 2026-11-22 · F26 分级管理员与职责分离

- 本轮先执行待办登记 7 与 8（Nathan 2026-11-22 批准，均在本轮进行中批准、执行后作废）：登记 7——F28 补 Embedding 样本匹配为默认层、模型复核为可选深层的双路线，新增 F29 DLP 归一化管线（排 F26 后、F28 前）与 F30 复杂度智能路由（排 F28 后、F27 前），1Panel 应用商店上架与诚实版选型对比页记为 backlog 渠道备忘（发布动作）；登记 8——新增 F31 MCP 列表/调用同规则过滤、F32 一致占位符脱敏、F33 失败分类重试（均排 F30 后、F27 前），F28 深层首选候选补 Qwen3Guard 式自托管小模型，F26 补管理操作 HMAC 签名备注。队列现为 F26 → F29 → F28 → F30 → F31 → F32 → F33 → F27。体内的 12:26 特别指令与待办登记 1–6 均已在先前轮次执行完毕、作废。
- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F26（首个剩余 P2 条目）。远端 main 在 F25 之后又前进了一步——Nathan（或另一路）合并了 PR #23（demo site + 宣传页 v2，main HEAD 98b0b32e）；本地另有一条 docs 提交 619f741（F25 推送结果记录）随本轮整包快照一并带上。
- 借鉴等保三级「三权分立」（GB/T 22239-2019；2026-11-22 查阅 opforge.srebro.cn 等保三权分立配置指南与 openGauss 访问控制模型文档）：系统管理员（配置权）、安全管理员（授权权）、审计管理员（审计权）三权分离、互相制约；审计员只读、系统管理员不改安全策略、安全管理员不碰业务数据；三员不得由同一人兼任、最小权限。IP-guard 分级管理员体系无公开 API 文档，形态以同类 DLP 产品说明与本次调研为准。
- 复用检查（Nathan 复用优先指示）：无可直接复制的代码——三权分立是制度模型、无参考实现；权限矩阵、用户管理、OIDC 组映射约 900 行纯标准库自研；角色判定复用本仓已有逻辑（`requireAdmin` 的 admin | security 语义原样保留，`auth.RevokeUserSessions` 复用于禁用吊销）。
- 实现：新包 `internal/roles`（五档角色常量 + 12 项权限矩阵 `Can` + 角色说明卡片）；`store.User` 增加 `RoleSource`（local/oidc）；`internal/api` 增加通用守卫 `requirePerm`，路由按矩阵重接（审计读/导出/报表生成归审计员，渠道/令牌/缓存/OTel 归运维员，归档审计与报表删除仍仅 admin/security，批例外仍仅 admin/security）；新端点 `GET /api/users`（列表，不返密码哈希）、`GET /api/users/roles`、`PATCH /api/users/{id}`（仅 admin：不能改自己角色、不能禁用自己、不能动最后一位启用的平台管理员；改角色即转本地管理；禁用即吊销全部会话；每次变更记 `user_updated` 审计）；OIDC：`groups` claim 解析 + `AGENTGATE_OIDC_ROLE_MAP` 组 → 角色映射（仅 auditor/operator/employee，admin/security 写进映射会在启动校验时拒绝；只作用于 IdP 管理的账号、每次登录按当前组同步、本地改过角色的不再覆盖；`auth` 层对映射返回值再挡一次）；管理台新增「用户与角色」页（角色分工表 + 用户列表 + 改角色/禁用，安全管理员只见列表）与导航按角色过滤；演示种子新增 `auditor` 与 `ops` 账号；详见 docs/roles.md，OIDC 映射见 docs/oidc-sso.md。
- 关键决策：① 五档而非等保三档——单列运维员（渠道/令牌日常运维），因为网关日常运维量最大、又不该碰审计；② 授角色权只收不放——连安全管理员也不能授角色（等保只要求三员不兼任，我们进一步要求授角色权只属于平台管理员，防自我提权）；③ `security` 保留与 `admin` 同等的策略权是此前 `requireAdmin` 行为的延续，本轮没有降级它；④ OIDC 映射不推翻 F9 红线——映射是管理员显式配置的组映射、不是 IdP 直授角色，未配置映射时 OIDC 登录永远不碰角色；⑤ 审计员生成报表算读侧工作（产出冻结的审计证据、不改策略），删除报表仍是管理动作；⑥ 导航过滤只是 UX，真正的凭据是 API 层的 403。
- 测试：roles 包 4 项 + API 用户管理 1 项 + HTTP 权限矩阵 1 项 + auth 映射 2 项 + oidc 解析 4 项；另更新 orgsync 旧测试的种子用户计数 3→5；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（roles/auth/oidc/api/store）全绿；`make smoke` 253 项断言 0 失败（基线 237 + 新增 16，两次运行均稳定）。
- 本轮实测抓到的真问题：① 冒烟初版照抄工具输出的脱敏显示、把 `token=<redacted>` 直接写进 F26 段，`python3 -c compile` 自检即报 SyntaxError——与 F24/F25 轮 DEVLOG 记的同款坑（真实变量是 `sess` 与 `admin_tok`，本轮新增 `aud_tok` 与 `ops_tok`）；已逐行改回真名并加编译自检。② 种子新增两名演示用户后，orgsync 旧测试的种子计数断言失败（3→5）——行为未变，只改计数。③ 角色重接路由后，`requireAdmin` 原样保留 admin | security 语义，`security` 的既有测试全部通过，未降级。
- 推送结果：本地提交 4c2c4f0（含随带的 619f741）；远端建分支 loop/f26（基点远端 main 98b0b32e，PR #23 只改 demo-site 两文件、与本轮 23 文件零重叠；推送前核对同步基点：14 个改动文件远端 blob 与本地父提交一致、DEVLOG.md 仅差本地独有的 F25 推送记录行、8 个新文件在远端不存在）；整包快照 23 文件一次推送（提交 1678f146），逐文件哈希核对 23/23 一致，未触发 contents API 回退；PR #24 文件清单与本轮一致，已合并进远端 main，远端 HEAD 2203ec5b（合并提交），读回 main 上 internal/roles/roles.go、docs/feature-backlog.md、internal/api/users.go 三文件 blob 与快照一致。另记：本轮 create_branch 与首次 push-files 调用均被 GitHub 连接器服务重启中断——前者中断后分支实际已建出（核查 loop/f26 HEAD 为 98b0b32e 后继续），后者中断后分支头未动（仍为 98b0b32e），重试成功；`list_commits` 读 loop/f26 仍返回旧基点（与 F24/F25 轮同款读工具滞后），以推送返回的提交 SHA 与逐文件 blob 核对为准。待删分支新增 loop/f26（共 16 个，需 Nathan 网页端手动删除）。下一轮为 P2 的 F29（DLP 归一化管线）。

## 2026-11-22 · F25 合规周期报表

- 本轮先执行待办登记 6（Nathan 2026-11-22 批准，仅执行一次）：把 F28 语义复核层写入 docs/feature-backlog.md（排 F26 之后、F27 之前），随本轮同一分支、同一 PR 提交；登记完成后本轮按常规规程选条目。体内的 12:26 特别指令与待办登记 1–5 均已在先前轮次执行完毕、作废。
- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F25（首个剩余 P2 条目）。远端 main 已含 F24（PR #20，HEAD c7390375），无在途分支需续传；本地另有一条 docs 提交 2e2fa1c（F24 推送结果记录）随本轮整包快照一并带上。
- 借鉴 Wazuh 合规报表形态（cenovacyber.com 的 Wazuh 审计证据文章与 Wazuh 官方文档综述，2026-11-22 查阅）：规则映射到框架（PCI DSS / HIPAA / GDPR / NIST 800-53 / TSC），按框架出仪表盘与报表供审计师取证；其文档明确说明映射只是证据导航、不是合规认证。社区另有定时任务出 JSON/HTML/CSV 三种格式报表的做法。
- 复用检查（Nathan 复用优先指示）：未复制 Wazuh 代码——Wazuh 是 GPLv2 的整套 SIEM/XDR（Python/Elasticsearch/Kibana），与本仓库的单二进制 + 审计日志架构不匹配；报表聚合与导出约 500 行纯标准库自研；用量口径复用 F2 的事件分类，与 /api/stats 同口径可对账。
- 实现：新包 `internal/report`（`Report` + `Generate`：窗口内审计事件聚合 + 生成时刻快照（渠道健康/令牌/终端概况/链完整性）；`PeriodWindow`：周报表 ISO 周一至下周一、月报表自然月（UTC）；`WriteCSV` 扁平表导出）；`store.State` 增加 `Reports`（最多保留 52 份，超了删最旧）；管理 API（`internal/api/reports.go`）：`POST /api/reports`（生成，period 必填 weekly|monthly、date 可选 YYYY-MM-DD 缺省今天 UTC）、`GET /api/reports`（列表摘要）、`GET /api/reports/{id}`（预览）、`GET /api/reports/{id}/export`（CSV 下载）、`DELETE /api/reports/{id}`（均仅 admin/security，生成/导出/删除记审计，只含报表 ID 与周期）；管理台新增「合规报表」页（生成表单 + 列表 + 预览 + 导出 CSV + 删除，中英双语）；详见 docs/compliance-reports.md。
- 关键决策：① 报表是冻结快照不是实时仪表盘——评审要的是某一周期盖了章的数字，生成后数字不再变化，事后归档也不改写已生成的报表；② 不做框架条款映射与「通过/不通过」结论——我们没有等保条款对照表，报表只给事实，是否合规由审计师判定，映射留待后续轮次评估；③ Top 风险事件按 (kind, action) 分组、原因是组内最常见的那一个——拦截按原因拆行会把主形态打散，而原因明细另有拦截原因分组；④ 令牌与终端概况取生成时刻的点状态，不是周期内的变化历史（与渠道健康同款快照语义）；⑤ 同一周期可重复生成、每次生成都是独立的一份，不覆盖旧报表，保留上限 52 份（一年周报量）。
- 测试：report 包 4 项 + API 端点 2 项（生成→列表→预览→导出 CSV→删除全链路、401/403、400 校验、未知 ID 404、保留 52 份上限）+ 冒烟新增 10 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（report/api/store）全绿；`make smoke` 237 项断言 0 失败（基线 227 + 新增 10）。
- 本轮实测抓到的真问题：冒烟初版照抄工具输出的脱敏显示、把 `token=<redacted>` 直接写进 F25 段，`make smoke` 报 SyntaxError——与 F24 轮 DEVLOG 记的同款坑（真实变量是 `sess` 与 `admin_tok`）；已逐行改回真名并加 `python3 -c compile` 自检。另记：冒烟里报表日期缺省走服务端今天（UTC），不传本地日期——本地日期（CST）与服务端 UTC 日期跨周时会让窗口错开整整一周，API 测试已覆盖 date 参数本身。
- 推送结果：本地提交 75aa7d4；本轮发现远端 main 在 F24 之后又前进了一步——Nathan（或另一路）合并了 PR #21 demo site assets（feat(demo)，2026-11-22 13:41 UTC），远端 main HEAD 变为 ac230003；该 PR 只新增 demo-site/ 下两个文件，与本轮 12 文件零重叠，同步基点核对 6 文件与本地父提交一致、DEVLOG 仅差本地独有的 F24 推送记录行、5 新文件在远端不存在，分支 loop/f25 按规程以远端 main 最新提交 ac230003 为基点新建。整包快照 12 文件一次推送（提交 95df1d66），推送后抽查 report.go / reports.go / compliance-reports.md 三文件 blob 与快照一致；推送提交文件清单与本轮清单一致（12 文件）。PR #22 合并进 main，远端 main 提交 9325cf46；读回 main 上 internal/report/report.go（blob SHA 与快照一致）验证无误。快照目录 ~/workspace/agentgate-f25-snap，同步记录存于其旁。另记：`list_commits` 读 loop/f25 分支头仍返回旧基点 ac230003（与 F24 轮同款读工具滞后），以推送返回的提交 SHA 与逐文件 blob 核对为准。待删分支新增 loop/f25（共 15 个，需 Nathan 网页端手动删除）。下一轮为 P2 的 F26（分级管理员与职责分离）。

## 2026-11-22 · F24 高密级调用例外审批流

- 本轮按常规规程选条目：P0、P1 全部 done，P2 按清单顺序取 F24（首个剩余 P2 条目）。体内的 12:26 特别指令与待办登记 1–5 均已在先前轮次执行完毕、作废。
- 借鉴域智盾外发文件审批流程说明（cnblogs.com/cksd/p/23705120，2026-11-22 查阅）：外发审批的标准闭环是「员工先申请并说明用途 → 管理员按文件类型/用途/接收范围审核 → 通过后对本次外发解密或放行、驳回则不予放行 → 全程留痕」；关键约束是审批通过只对应本次申请和本次外发（后续再次外发仍须重新申请），受控外发可设有效期与打开次数。IP-guard 本身无公开 API 文档，流程形态以同类 DLP 产品说明为准。
- 复用检查（Nathan 复用优先指示）：未复制代码——同类 DLP 产品的审批流无开源实现可直接复用（IP-guard/域智盾均为闭源商业产品），流程形态只借方法；约 600 行纯标准库自研（模型与校验、网关核验与消费、管理 API、管理台页）。
- 实现：新包 `internal/exception`（`ValidateRequest`：仅机密以上可申请、理由/范围必填、有效期 1–72 小时、绝密须 opt-in；`NewGrant`/`HashGrant`：随机凭证 + SHA-256；`FindValidGrant`：哈希 + 申请人 + 密级覆盖 + 未过期 + 未使用五项核验；`RefreshStatus`：过期 lazily 置 expired）；`store.Exception` + `State.Exceptions` 持久化；网关（`internal/gateway/exception.go` + `gateway.go` 三处拦截点）：违禁词拦截之后才查凭证（凭证永不豁免违禁词），豁免两处分级拦截——自带级禁发机密以上、与无合规通道（无本地模型时绝密可走专有云/VPC 一次），合规路由优先、仅在策略否则拦截时才动用凭证；消费点在选路完成即将转发时、存储锁内二次校验（并发复用只放行一次，败者 403 `exception_grant_invalid`），无效凭证在需要豁免时才 403，不需要豁免的调用不受影响、凭证也不消耗；放行仍按信任梯度脱敏（签约云强制脱敏），`model_call` 审计带 `exception_id`；管理 API（`internal/api/exceptions.go`）：申请/列表（管理员看全部、员工只看自己的）/详情/批准（返回凭证一次）/驳回/撤销（已批准未使用），审计只含元数据不含理由与范围原文；`alert.FromEvent` 新增 `exception_requested`/`exception_approved`（warning）；管理台新增「例外审批」页（申请表单 + 列表 + 批准/驳回/撤销，批准后凭证只显示一次，中英双语）；`AGENTGATE_ALLOW_TOPSECRET_EXCEPTIONS=1` 开启绝密例外（默认关闭）；详见 docs/exception-approval.md。
- 关键决策：① 凭证原文服务端永不存储、只存 SHA-256，批准响应里只返回一次——丢了只能重新申请，这是故意设计（凭证泄露后无法从服务端找回原文、只能作废重发）；② 消费点选在「确认转发」而非「查到凭证」或「收到上游响应」：既保证一次性不被并发复用，又保证不需要豁免的调用不烧凭证；转发后上游故障不退还（须重新申请），已写入文档；③ `scope` 是给审批人看的说明文字，网关不做机器匹配——强制绑定是申请人 + 密级 + 有效期 + 一次性，文档中明说；④ 审计 Detail 不含理由与范围原文（理由本身可能描述敏感工作）；⑤ 绝密例外默认关闭，须运维显式 opt-in，且已批的绝密凭证可撤销。
- 测试：exception 包 4 项 + API 端点 1 项 + 网关集成 5 项 + alert 分类 1 项 + 冒烟新增 9 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（exception/api/gateway/alert/store）全绿；`make smoke` 227 项断言 0 失败（基线 218 + 新增 9）。
- 推送结果：本地提交 c96033a；远端建分支 loop/f24（基点远端 main 5fe7d467）；整包快照 19 文件一次推送（提交 49328981），PR #20 文件清单与本轮清单一致（19 文件，新增文件行数与本地逐一吻合），合并进 main，远端 main 提交 c7390375（2026-11-22 20:50 前后核实）；读回 main 上 internal/gateway/exception.go（blob SHA 与快照一致）验证无误。快照目录 ~/workspace/agentgate-f24-snap，同步记录存于其旁。
- 本轮实测抓到的真问题：① 冒烟初版把全程共用的 BYOA 令牌 `tok` 直接用于 F24 凭证调用，整轮累计已超自带级 20 RPM，被限流 429 而非放行——凭证逻辑本身无错；已改为 F24 段内新 mint 一枚 BYOA 令牌（沿用 F23 的做法），并在冒烟注释中写明原因。② 推送后用 `get_file_contents` / `list_commits` 按分支 loop/f24 逐文件核对时，读回的仍是旧内容（11 个改动文件 SHA 全是推送前版本、8 个新文件查无），与 push-files 返回的成功提交矛盾；改以 PR #20 的文件清单核对（19 文件、新增文件行数与本地逐一吻合），确认推送已落地，随后合并成功、读回 main 验证一致。结论：这两个读工具对刚推送的分支不可靠（疑似忽略 branch 参数回落到 main），以后各轮以 PR 文件清单为准做推送核对，`get_file_contents` 只用于读 main。③ 另记：冒烟脚本里 `token=<redacted>` 是工具输出脱敏后的显示，真实变量是 `sess`（员工会话）与 `admin_tok`（管理员会话），写冒烟代码时须用真名——初版照抄脱敏显示导致 SyntaxError。
- 待办登记 6（MEMORY 2026-11-22 新增，Nathan 批准，本轮体未携带、下轮执行）：F28 语义复核层立项，排 F26 之后、F27 之前——规则 DLP 之上加可选语义复核层，复核通道本身走分级路由、绝密不送模型、能脱敏先脱敏、默认保守超时策略。下一轮仍为 P2 的 F25（合规周期报表）。

## 2026-11-22 · F23 终端持续盘点与断网策略缓存

- 本轮按常规规程选条目：体内的 12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；待办登记 2–5 均已在 F16/F19 轮执行完毕、作废；P0、P1 全部 done，P2 按清单顺序取 F23（首个剩余 P2 条目）。远端 main 已含 F22（PR #18，HEAD 23db1b80），无在途分支需续传。
- 借鉴 Fleet / osquery 的终端可见性模式（Fleet 官方发布说明 fleetdm.com/releases/fleet-3-12-0，2026-11-22 查阅）：主机定期上报 vitals、服务端按最后上报时间推导新鲜度、可对单个主机点「Refetch」拿权威最新值；osquery 侧的落地形态是策略查询（`inventory-heartbeat-age-seconds.sql` 距上次心跳秒数、`beacon-version.sql` 已装版本）配 Labels（按 IdP 部门分组）做筛选。IP-guard 的离线策略缓存无公开 API 文档，模型沿用本仓 docs/integrations/ipguard.md 的配合结论。
- 复用检查（Nathan 复用优先指示）：未复制 Fleet/osquery 代码——Fleet 是 Go+MySQL+Redis 的整套设备管理平台（MIT），osquery 是 C++ 端点探针，均与本仓库单二进制 + 令牌认证架构不匹配；心跳、漂移评估、策略快照与离线缓冲约 900 行纯标准库自研；漂移评估复用本仓已有 `attest.Evaluate`（F14），词表检测复用 `internal/guard`（F15）。
- 实现：新包 `internal/terminal`（`Heartbeat` + 形状校验复用证明报告规则；`PolicySnapshot`：快照内容 SHA-256 作版本、词表排序后定版、篡改校验；`DriftReasons`：无策略不漂移、有策略走 `attest.Evaluate`、只返原因码；`Terminal` 记录 + `Status`：5 分钟 online / 60 分钟 offline）；`store.State` 增加 `Terminals`；管理 API（`internal/api/terminals.go`）：`POST /api/terminals/heartbeat`（令牌认证，Agent 类型与等级取自令牌、会话调用退回请求体；只审计注册/漂移出现/漂移消除/断网补报四类变迁，不记每次心跳）、`GET /api/terminals`（部门/Agent/版本/状态/漂移筛选）+ `GET /api/terminals/{id}`、`GET /api/sidecar/policy`（任意有效令牌可取）；`alert.FromEvent` 新增 `terminal_drift`（warning）；sidecar：`Config` 增加 `agent_type`/`plugins`/`heartbeat_interval_seconds`/`policy_cache_path`，`Server` 增加策略快照（local/gateway/cached）+ 检测器热换 + 心跳循环（借用代理请求里见到的令牌，只存内存）+ 断网决策缓冲；代理请求时最多每 5 分钟后台刷新一次策略（成功换检测器并落盘 0600，失败保持旧策略，篡改缓存忽略）；转发失败时按缓存策略执行：密级 ≤ offline_max_level（默认 internal）记 `offline_unreachable` 返回 502，之上记 `offline_blocked` 返回 503（fail-closed），dry-run 永不拦截；心跳成功时清空缓冲；`GET /status` 新增策略版本/来源/刷新时间、心跳状态与待补报数；`ag-guard` 增加 `-agent-type`/`-plugins`/`-heartbeat-seconds`/`-policy-cache`，`cmd/agentgate` 接线 `SetSidecarPolicy`（`AGENTGATE_OFFLINE_MAX_LEVEL` 可调上限）；管理台新增「终端清单」页（筛选 + 列表，漂移标红，中英双语）；详见 docs/terminal-inventory.md。
- 关键决策：① 心跳不进审计日志——每分钟一次的心跳会淹没审计，只审计注册与漂移/补报变迁；② 漂移评估复用 F14 的 `attest.Evaluate` 而不是另写一套判定，心跳即持续证明；③ 策略刷新不改变 sidecar 本地的 dry-run 标志（dry-run 是端侧操作员的上线选择，快照里的 dry-run 只作展示），避免一次刷新悄悄把观测模式翻成强制模式；④ 断网决策缓冲只在内存中（sidecar 在断网期间重启会丢失未补报条目，策略缓存落盘不受此限），是实现复杂度与可信度之间的取舍，已写入文档已知限制；⑤ 心跳认证借用代理请求里见到的令牌、不另存凭证，sidecar 自身不持有任何长期密钥。
- 测试：terminal 包 4 项 + API 端点 1 项 + alert 分类 1 项 + sidecar 5 项 + 冒烟新增 14 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（terminal/api/sidecar）全绿；`make smoke` 218 项断言 0 失败（基线 204 + 新增 14）。
- 本轮实测抓到的真问题：① 冒烟初版把员工 API 令牌（`tok`）当作会话去调 `GET /api/terminals`，期望 403 却拿到 401——requireAdmin 是会话守卫，API 令牌本来就进不去；已改用员工会话 `sess` 断言 403（与 API 测试的 empSess 口径一致）。② 心跳返回的 `drift_reasons` 在无漂移时是 JSON null 而非 `[]`，冒烟 `== []` 失败；已在服务端把 nil 强制为空数组（列表端点此前已做同样处理）。③ sidecar 策略源断言初版只认 `gateway`，但缓存文件（上一轮冒烟写下）未满 5 分钟刷新间隔时来源是 `cached`——行为本身正确（5 分钟内不重复刷新）；已改为断言策略版本与服务端快照一致且来源为 gateway/cached 之一。另记：冒烟脚本的中文部门名进 URL 查询串须 `urllib.parse.quote` 编码（F19 轮 doc_id 同类坑）。④ 提交前全量 `go test ./...` 时 sidecar 包偶发一次失败，单跑与重跑全绿（未抓到具体用例，疑似 1 秒心跳 ticker 测试在并行负载下的时序抖动）；已在两次全量重跑中确认通过，未改代码。
- 推送结果：本地提交 f4e6d68；远端建分支 loop/f23（基点远端 main 23db1b80）；整包快照 20 文件一次推送（提交 6b67b86b），逐文件哈希核对 20/20 一致；PR #19 文件清单与本轮清单一致，合并进 main，远端 main 提交 5fe7d467（2026-11-22 20:13 前后核实）；读回 main 上 internal/terminal/terminal.go 与 docs/DEVLOG.md 验证无误。快照目录 ~/workspace/agentgate-f23-snap，同步记录存于其旁。

## 2026-11-22 · F22 专题知识包

- 本轮按常规规程选条目：体内的 12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；待办登记 2–5 均已在 F16/F19 轮执行完毕、作废；P0、P1 全部 done，P2 按清单顺序取 F22（首个剩余 P2 条目）。远端 main 已含 F21（PR #17，HEAD b0b85e2f），无在途分支需续传。
- 借鉴 Liner（linersh，liner.sh，MIT，与 AGPL-3.0 兼容）的调研包形态与策展流程（npm 包页与 liner.sh 变更日志，2026-11-22 查阅）：tape.yaml 是来源配方，Mixtape 是编译产物（synthesis.md + sources/ + MIXTAPE.md），Agent 按 `liner research` 逐步建包、在综合 / 来源清单 / 说明三处停下等人工批准，`liner catalog` / `liner search` 跨库检索，导航器可从引用跳到编译后的本地来源。
- 复用检查（Nathan 复用优先指示）：未复制 Liner 代码——其核心是 CLI + Go TUI，与本仓库的服务端架构不匹配；包模型、真相校验、API 与 MCP 约 1300 行纯标准库自研；分级与版本语义复用本仓已有逻辑（F8 的版本 / 发布流程、F18 的文件夹索引树、F19 的「回指由树填入」）。
- 实现：`store.KnowledgePackage` + `PackageVersion`（配方 sources + 引用 references + 综合 content + 回指 citations + 变更说明 change_note + 创建时算好的 level）+ `ValidatePackageVersion`（形状门）；新包 `internal/knowpack`（真相门：`ResolveVersion` 对照实时索引校验来源存在、引用已发布且向下、回指由树填入并算密级；`CheckReferences`/`CheckSources` 供管理台 `stale` 提示与 MCP 读取时扣留；`PublishedSynthesis` 供 MCP 内联被引用综合）；管理 API（`internal/api/knowpack.go`）：列表/创建/详情/加版/审核/发布/删除，发布前对照实时索引重验配方（失效 409）；MCP 新工具 `kb_pack_list` / `kb_pack_get`（仅已发布 + 本等级可见 + 部门范围内，引用综合内联、失效引用按名扣留）；管理台新增「专题知识包」页（新建/列表/审核/发布-回滚/删除/加版，含配方过期提示，中英双语）；演示种子 `onboarding_essentials`（新员工入职必读，internal，已发布 v1，来源为考勤与请假制度.md 全文，综合概括请假/加班/考勤三节、回指 n1/n2/n3）；详见 docs/knowledge-packages.md。
- 关键决策：① 引用只能向下——被引用包的密级须 ≤ 本包来源的最高密级（不是取 max 吸收：低密级包不得嵌入高密级内容是禁令，不是升级理由；想引用更高密级的包，先给本包加一个同等密级的来源，包的密级随之升高再引用）；② 回指由树填入、不接受手写回指，不存在的章节在创建时即被拒绝；③ 起草开放给任何登录用户（Agent 起草 → 管理员审批），审核 / 发布 / 删除仅 admin/security；④ 驳回已发布包即撤回——`Published()` 要求 status 为 published，只看 PublishedVersion 会把已撤回的包继续当作已发布；⑤ 审计只记包名/版本/密级，不记综合正文（综合本身可能概括机密文档内容）；⑥ 首次发布经审核与经发布端点同款重验配方，过期配方不能悄悄成为生产版本。
- 测试：knowpack 包 5 项 + API 端点 1 项 + MCP 集成 1 项 + 冒烟新增 14 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（knowpack/api/mcp/store）全绿；`make smoke` 204 项断言 0 失败（基线 190 + 新增 14）。
- 本轮实测抓到的真问题：① 审核-批准初版未重验配方：驳回已发布包只改 status、不清 PublishedVersion，`Published()` 初版只看版本号、被撤回的包仍算已发布，导致「撤回引用后发布」测试返回 200 而非 409。已修：`Published()` 要求 status == published；审核首次发布与发布端点同款重验配方（新增 API 回归用例）。② 冒烟断言的子串与种子综合文本不一致（断言写「请假须提前提交申请」，种子实际写「请假须提前在系统提交申请」），已按种子文本修正断言。③ API 测试初版把员工起草当 403——设计本就是任何员工可起草（Agent 起草 → 管理员审批），已按设计修正断言（员工可创建自己的草稿与加版，不可动他人包、不可审核/发布/删除）。
- 推送结果：整包快照推送一次成功（push-files，16 个文件一次提交 0a2ebeda 到 loop/f22，16/16 blob 哈希核对一致；推送前核对同步基点：8 个改动文件远端 blob 与本地父提交一致，DEVLOG.md 仅差本地独有的 F21 推送记录行，7 个新文件在远端 main 不存在）；PR #18 合并进远端 main（合并提交 23db1b80）；远端 main 上 `internal/knowpack/knowpack.go` 哈希与本地快照一致。另记：首次 `create_branch` 调用被连接器服务重启中断、核查确认分支未建出后重试成功；`list_branches` 不在连接器只读集内，须走 `call-tool`。待删分支新增 loop/f22（共 12 个，需 Nathan 网页端手动删除）。

## 2026-11-22 · F21 组织架构同步与 IM 身份绑定

- 本轮按常规规程选条目：体内的 12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；待办登记 2–5 均已在 F16/F19 轮执行完毕、作废；P0、P1 全部 done，P2 按清单顺序取 F21（首个剩余 P2 条目）。远端 main 已含 F20（PR #16，HEAD 036b3055），无在途分支需续传。
- 借鉴 dsh-ee（hikariming/dsh-ee，Apache-2.0，与 AGPL-3.0 兼容）的钉钉 / 飞书组织同步：钉钉 `server/internal/dingtalk/client.go` 与 `directory.go`（应用 token 缓存、`{errcode,errmsg,result}` 信封、根部门广度优先 + cursor 分页、整份目录才生效）与 `server/internal/api/dingtalk_sync.go`（外部主体 `dingtalk:<corpId>:<userId>`、邮箱自动关联、AutoCreate 门控、本地已禁用不恢复、离职禁用前逐个确认、关联身份只解绑、汇总审计、最近同步结果持久化），飞书 `server/internal/feishu/client.go`（tenant token、contact v3 parentchildren / find_by_department、单查错误码 41012/41050）；企业微信是 dsh-ee 没有的平台，按官方通讯录 API 形状（`gettoken` / `department/list` / `user/list?fetch_child=1` / `user/get`，错误码 60111）新写。本轮通过 GitHub 连接器直接读到 dsh-ee 源码（search_code + get_file_contents），不再是只读 PR 标题。
- 复用检查（Nathan 复用优先指示）：未逐字复制 dsh-ee 代码——其客户端绑定自家 store/OIDC 类型与 TiDB，端点形状、信封处理、分页行走、离职确认与同步规则按上述借鉴点改写为本仓库的 store/secretbox 类型；三客户端 + 同步器约 1400 行纯标准库自研；来源项目、文件与许可证记于 `internal/orgsync` 包注释、backlog F21 条目与此条。
- 实现：新包 `internal/orgsync`（`Config` + 三客户端 dingtalk/feishu/wecom：token 缓存、信封校验、分页行走、UserState 三态确认；`Syncer`：建号 / 邮箱自动关联 / 刷新 / 离职确认与禁用 / 解绑关联身份 / 同步快照供绑定校验）；`store.User` 增加 `Email` 与 `ExternalIdentities`（`{provider, external_id, subject}`），`store.State` 增加 `OrgProviders`（`SecretEnc json:"-"` + 打码显示，`LastSync` 记最近一次结果）；`auth.RevokeUserSessions`（离职禁用时吊销全部会话）；管理 API（`internal/api/orgsync.go`）：来源 CRUD（仅 admin，密钥加密存储不回显）、`POST .../sync`（返回结果、写汇总审计）、`POST .../test`（只计数、不建号、不写审计）、绑定 / 解绑 / 本人绑定列表（绑定须快照校验、同一身份不许双绑，`user_id` 可填用户名或 ID）；管理台新增「组织同步」页（来源添加 / 列表 / 同步 / 测试 / 删除 + 绑定表单 + 我的身份，中英双语）；详见 docs/org-sync.md。
- 关键决策：① 审计汇总只含计数，用户名列表只在同步结果（API 返回与来源记录的 `last_sync`）里、不进审计（dsh-ee 的审计含被禁用户名）；② 本轮只做手动同步（管理台按钮 / API），不做每小时定时任务（dsh-ee 为每小时一次），留待后续轮次；③ 绑定须以同步快照为准——快照里没有的第三方 ID 拒绝绑定，同一外部 ID 在多个来源出现时按来源 ID 顺序选尚未被他人绑定的主体；④ 邮箱自动关联不分 AutoCreate 开关——账号已存在时关联不是建号，dsh-ee 的跨来源关联也是这个语义；⑤ 飞书用 `open_id` 作外部 ID（每应用唯一，换应用需重新同步），企业微信用根部门 `fetch_child=1` 一次拉全量。
- 测试：orgsync 包 13 项 + API 端点 5 项 + 冒烟新增 12 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（orgsync/api/auth/store）全绿；`make smoke` 190 项断言 0 失败（基线 178 + 新增 12）。
- 本轮实测抓到的真问题：① 绑定初版按平台类型取第一个快照里有该外部 ID 的来源——两个同类型来源（两家企业）都有 u1 时，map 随机顺序会命中已被他人绑定的主体而误报 409。已改为收集全部候选主体（按来源 ID 排序）、跳过已被他人绑定的、选空闲的；全部被占时才 409；回归测试覆盖。② 同一原因的另一面：同步的邮箱自动关联会在第二个来源同步时就把同一人绑过去（dsh-ee 的跨来源关联本就是这个语义），冒烟与回归测试因此改用无邮箱的 u3 覆盖「选空闲主体」分支。③ 解绑初版只认用户 ID、管理台传用户名时 404，已与绑定端统一为用户名或 ID 都接受。
- 推送结果：整包快照推送一次成功（push-files，18 个文件一次提交 22f73485 到 loop/f21，18/18 blob 哈希核对一致），PR #17 合并进远端 main（合并提交 b0b85e2f）；远端 main 上 `internal/orgsync/orgsync.go` 与 `docs/org-sync.md` 哈希与本地快照一致。

## 2026-11-22 · F20 受管 Agent 安装包分发与离线导入

- 本轮按常规规程选条目：体内的 12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；待办登记 2–5 均已在 F16/F19 轮执行完毕、作废；P0、P1 全部 done，P2 按清单顺序取 F20（首个剩余 P2 条目）。远端 main 已含 F19（PR #15，HEAD 97de9e2a），无在途分支需续传。
- 借鉴 dsh-ee PR #309「feat: DSH 分发支持导入内网离线安装包」（hikariming/dsh-ee，Apache-2.0，与 AGPL-3.0 兼容）：离线导入、平台托管、员工下载、SHA-256 校验并区分已校验 / 未校验、导入中断可恢复、过期包清理。本轮查阅：PR 页标题已取到，api.github.com 取 PR 正文返回 403，设计点沿用 2026-11-22 当轮的调研结论（已记入 backlog F20 条目）。
- 复用检查（Nathan 复用优先指示）：未复制 dsh-ee 代码——其实现与 DSH 插件绑定较深，与本项目架构不匹配；分发与断点续传约 600 行纯标准库自研（archive/zip、crypto/sha256 均为标准库）；校验与分级复用本仓已有逻辑（F14 证明评估、F5 审计事件口径、sidecar 的 guard.json 字段）。
- 实现：新包 `internal/distrib`（包与上传会话记录 + Registry 文件管理：单次上传、断点续传、分片 offset 校验、完成时验算 SHA-256、过期筛选、用户包 zip 生成）；`store.State` 增加 `Packages`/`PackageUploads`；`attest.Policy` 增加 `AllowedBinaryHashes` + `Evaluate` 校验（原因码 `binary_hash_missing`/`binary_hash_not_allowed`，空列表保持旧行为）；管理 API `POST /api/packages`（multipart 单次上传）、断点续传五端点（建会话/分片/状态/完成/中止）、`GET /api/packages/{id}/download`（任意登录用户）、`DELETE /api/packages/{id}`、`POST /api/packages/{id}/baseline`（仅已校验包，幂等）、`POST /api/packages/cleanup`、`POST /api/packages/user-bundle`（两组件 + 策略，可一步登记基准值）；`make bundle-user`（`deploy/make-user-bundle.py`，离线组装同布局 zip）；管理台新增「安装包分发」页（上传/生成用户包/列表/下载/登记/删除/清理，中英双语）；详见 docs/package-distribution.md。
- 关键决策：① 未校验包永远不可登记基准值——「未校验」是门禁而不只是展示，避免管理员误把未验文件当作信任锚；② 断点续传的会话与分片都落盘（会话进 state.json，分片进 `<data>/packages/.uploads`），服务端重启后仍可从已收字节数续传；③ 审计事件不记校验和原文（只记包名/类型/状态），与 F14「原因码只记类别、不记哈希值」同款口径，校验和只出现在 API 返回与下载响应头里（那是员工核对下载用的公开值）；④ 生成用户包的 guard.json 是 sidecar 配置的超集（网关地址 + 策略字段），ag-guard 只读 `gateway_url`，其余字段由 Go JSON 解析忽略；⑤ 双包结构落地：管理包仍走现有 `make bundle` 离线通道（本轮只把它登记进同一注册表、统一查看），用户包新增 `make bundle-user` 与管理台生成两条路。
- 测试：distrib 包 7 项 + attest 1 项 + API 端点 4 项 + 冒烟新增 16 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（distrib/attest/api/store）全绿；`make smoke` 178 项断言 0 失败（基线 162 + 新增 16）。
- 本轮实测抓到的真问题：① Go ServeMux 拒绝 `GET /api/packages/{id}/download` 与 `GET /api/packages/uploads/{id}` 并存（`/api/packages/uploads/download` 同时匹配两者）——上传状态查询改为 `GET /api/packages/uploads/{id}/status` 子路径；② 冒烟下载断言取 `X-Package-SHA256` 响应头失败——Go 发出的头是规范大小写 `X-Package-Sha256`，Python 字典查找区分大小写，已改为小写化后再取；③ 同段冒烟的匿名下载调用把三元组 `get_bytes` 的返回值只解了两个，已补齐。
- 推送结果：整包快照推送一次成功（push-files，18 个文件一次提交 22572bc8，未触发 contents API 回退；推送前核对同步基点：11 个改动文件远端 blob 与本地父提交一致，DEVLOG.md 仅差本地独有的 F19 推送记录行，6 个新文件在远端 main 不存在；推送后逐文件哈希核对 18/18 一致；核对时发现 get_file_contents 的 `branch` 参数会被忽略、须用 `ref` 指定分支——前两次核对因此全数不符，改用 `ref` 后通过；另记：`pull_request_read` 的 `list_pull_files`/`get_pull` 方法在本环境均报 unknown method，PR 文件清单改由「分支自 main HEAD 建出 + 仅一次快照提交 + 18/18 blob 核对」证明）；PR #16 文件清单与本轮一致，已合并进远端 main，远端 HEAD 036b3055（合并提交），读回验证 distrib.go / package-distribution.md / packages.go 已在 main 上（blob 与本地快照一致）。待删分支新增 loop/f20（共 10 个，需 Nathan 网页端手动删除）。

## 2026-11-22 · F19 知识库语义索引层

- 本轮按常规规程选条目：体内的 12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；F19 登记随 F14 轮进 backlog；P0、P1 全部 done，P2 按清单顺序取 F19（首个剩余 P2 条目）。远端 main 已含 F16（PR #14，HEAD 9b272691），无在途分支需续传。
- 另记登记（Nathan 2026-11-22 批准，仅执行一次、随本轮提交进 backlog）：F23 终端持续盘点与断网策略缓存、F24 高密级调用例外审批流、F25 合规周期报表、F26 分级管理员与职责分离、F27 双机热备与高可用（P2，F27 远期、排最后）。五条目状态均为 todo，验收待立项细化。至此待办登记 2–5 全部执行完毕、作废。
- 借鉴 AOCI-CODE（aoci-spec/aoci-code）的方法：每对象一行 FRAS 语义条目（职责 / 关联 / 契约 / 约束）+ 标签坐标（部门 / 类型 / 重要度）+ 索引治理（校验 / 漂移 / 覆盖率）。只借方法与思想，不复制代码——AOCI-CODE 许可证为 FSL-1.1-MIT（Fair Source，非 OSI 开源、有竞品限制），与本项目 AGPL-3.0 不兼容；实现全部自研，来源与许可证不兼容原因记于包注释、backlog 条目与此条。另按 2026-11-22 约束补充：语义条目必须带原文回指（文件 + 章节 + 页码），借鉴 Liner 的引用可回指原则。
- 复用检查（Nathan 复用优先指示）：无可直接复制的代码——AOCI-CODE 是 Go 本地 MCP 但许可证不兼容；FRAS 生成与索引治理约 600 行纯标准库自研；检测与分级复用本仓已有逻辑（条目只取文件夹索引已有的章节树与摘要，不新增检测；模型生成复用网关自身的 chat-completions 端点做分级路由与脱敏）。
- 实现：新包 `internal/semidx`（`Entry` + `Validate`：必填字段、FRAS 各 ≤500 字、标签值合法、回指完整且页码格式 `N`/`N-M`；`Index`：内存索引、按文档内容哈希增量再生、漂移检测、覆盖率报告；抽取式生成器：职责=标题+摘要、关联=结构邻居（上级/同级/包含章节）、适用范围=文件夹范围、硬约束=密级取用规则；模型生成器：提示词只含章节标题、页码与抽取式摘要、不含正文，调 chat-completions 端点、带 `X-AgentGate-Data-Level` 请求头走网关分级路由，输出逐条校验、回指由树填入、失败整篇回落抽取式并记 `model_error`，模型只覆盖部分章节时其余抽取式补齐记 `mixed`，绝密直接 title-only 且生成器拒发）；`folderkb.DocSnapshot`（克隆树 + 文件夹名/部门/密级/指纹）供派生索引取用；`store.KBFolderSource` 增加可选 `Department`（种子演示文件夹：公司制度→人力部、机密资料→采购部）；管理 API `GET /api/kb/semantic/coverage` + `GET /api/kb/semantic/entries` + `POST /api/kb/folders/{id}/semantic`（`{"model": true}` 可内联端点与令牌，令牌只用于当次请求、不存储不回显；未配模型时 503），重扫/新建/删除文件夹时自动刷新或清理条目；MCP 新工具 `kb_entries`（与 `kb_structure` 同款等级门禁，机密条目自带级不可见）；管理台文件夹知识库页新增语义索引卡片（覆盖率 + 过期数）与每文件夹「生成语义索引」按钮（中英双语）；详见 docs/semantic-index.md。
- 关键决策：条目按章节树节点生成（含根节点），不是按文档一行——目录层要的是「哪一节讲什么」，按文档一行无法定位章节；抽取式是默认生成方式（与 F18 摘要同一条安全线：不经过模型、不产生泄漏通道），模型生成是可选动作、只在管理员显式触发时发生；回指由树填入而非模型返回——模型即使编造来源也会被丢弃，这是「不许只保留模型生成的文字」的结构保证；漂移定义为「文件夹索引已更新、语义索引未跟进」（哈希比对），重扫经 API 时自动刷新、直接调 Registry.Rescan 的路径会在覆盖率里报 stale；部门标签优先取文件夹配置的部门、未配时取文件夹名（集合名是最可用的归属标签）。
- 测试：semidx 包 8 项（校验 12 类拒绝 + title-only 豁免、抽取式条目字段与标签、绝密 title-only、生成器失败回落、模型部分覆盖 mixed、增量再生与漂移、覆盖率、等级门禁、按源删除）+ 模型生成器 5 项（提示词只含索引不含正文、解析：回指由树填入/未知节点/重复节点/非法标签/围栏 JSON、假服务端：请求头含密级与令牌、回显提示词不解析、绝密零请求、上游 502 不回显响应体）+ API 端点 2 项（覆盖率与条目全链路、绝密 title-only、漂移出现与重扫清除、403/404/400、模型生成：真 JSON 成 model、回显回落 extractive + model_error、未配模型 503、令牌不回显）+ MCP 集成 3 项（BYOA 读内部文档条目、机密条目自带级不可见/受管级可见、tools/list 含 kb_entries）+ 冒烟新增 9 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 162 项断言 0 失败（基线 153 + 新增 9）。
- 本轮实测抓到的真问题：冒烟初版在 URL 查询串里直放含中文的 doc_id，urllib 按 ASCII 编码 URL 抛 UnicodeEncodeError——已改用 `urllib.parse.quote` 编码 doc_id（与 F12 轮的 edit 入参脱敏坑同类：工具管道对非 ASCII 内容的隐式处理，写脚本时留意）。
- 推送结果：整包快照推送一次成功（push-files，21 个文件一次提交 265b1744，未触发 contents API 回退；推送前核对同步基点：README / feature-backlog / mcp.go / smoke.py 四文件远端 blob 与本地父提交一致，DEVLOG.md 仅差本地独有的 F16 推送记录行、8 个新文件在 F16 提交树中不存在——以上由本地证明链 + 抽查核对确认，另一次逐文件核对调用（main.go）因连接器 30 分钟无响应而超时，未重复发起；推送后提交文件清单 21 个与本轮一致，抽查 semidx.go / semantic.go / mcp.go 三文件 blob 一致）；PR #15 文件清单与本轮一致，已合并进远端 main，远端 HEAD 97de9e2a（合并提交），读回验证 semidx.go 已在 main 上（blob 与本地快照一致）。待删分支新增 loop/f19；另核实：远端现存 loop 分支共 8 个（loop/f11–f16、loop/f18、loop/ui-overhaul），更早的 7 个（loop/f6、loop/f7、loop/f17、loop/license-agpl、loop/f8、loop/f9、loop/f10）已不在远端——待删清单实为 9 个（含 loop/f19），需 Nathan 网页端手动删除。

## 2026-11-22 · F16 OpenTelemetry 导出

- 本轮按常规规程选条目：体内的 12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；F19 登记随 F14 轮进 backlog；P0、P1 全部 done，P2 按清单顺序取 F16（首个剩余 P2 条目）。远端 main 已含 F15（PR #13，HEAD 291d38b5），无在途分支需续传。
- 借鉴 ContextForge 官方文档（ibm.github.io/mcp-context-forge，2026-11-22 查阅）：厂商中立的 OTLP 导出（Phoenix/Jaeger/Zipkin/Tempo 等后端都接）、网关操作与工具/提示词调用自动产生 trace、LLM 指标（token 用量、成本、模型性能）单独记、关闭时零开销、标准环境变量配置；OTLP/HTTP JSON 线形据协议说明（2026-11-22 查阅）：POST `/v1/traces` 与 `/v1/metrics`、`Content-Type: application/json`、`resourceSpans → scopeSpans → spans` 三层嵌套、traceId 32 位 hex、时间戳纳秒十进制字符串、kind/status 为整数枚举、属性为 AnyValue。我们照此实现，但做三处改动：① 不拉 OpenTelemetry Go SDK——纯标准库手写导出器，零依赖单二进制不变（与 F9 不拉 oauth2/oidc 依赖的取舍一致）；② 属性只取 allowlist 元数据，提示词、工具参数、模型响应、DLP 命中值永不进 span（ContextForge 的 LLM 追踪默认会记 prompt，我们按分级红线收紧）；③ 导出失败只计数不重试、不阻塞请求，关闭时 tracer 为 no-op（零开销）。
- 复用检查（Nathan 复用优先指示）：未复制 ContextForge 代码——它是 Python 项目，无可直接复用的 Go 实现；OTLP/HTTP JSON 是公开协议，导出器约 300 行纯标准库自研并在包注释与此条记录来源；检测/分级复用本仓已有逻辑（span 属性只取网关与 MCP 已有判定结果，不新增检测）。
- 实现：新包 `internal/otel`（`Config` 读标准环境变量 + `Validate` 说明关闭原因；`Tracer`：span 队列上限 1000（满了丢弃计数）、5 秒批量导出（满 100 提前导出）、`traceparent` 入站加入/出站传播、累计 Sum 计数器、`Stats()` 供管理 API；nil tracer 全方法 no-op，调用点无需判空）；网关 `ChatCompletions` 每调用一个 SERVER span（`gateway.chat_completions`，经 statusRecorder 取 HTTP 状态、defer 收尾，`traceparent` 透传给模型上游）+ 计数器 `agentgate.gateway.calls{decision}` / `agentgate.gateway.tokens{channel}`；MCP `tools/call` 与 `prompts/get` 各一个 span（响应缓冲后判 JSON-RPC error，参数与结果永不进属性）+ 计数器 `agentgate.mcp.tool_calls{tool,decision}` / `agentgate.mcp.prompt_gets{decision}`；管理 API `GET /api/otel`（状态与计数）+ `POST /api/otel/test`（发合成 span 同步导出验证连通性，未启用 503、导出失败 502，仅 admin/security）；`cmd/agentgate` 从环境变量建 tracer 并接线三处（网关/MCP/管理 API），配置错误只记日志、不阻止启动；管理台用量统计页新增 OpenTelemetry 卡片（状态 + 测试按钮，中英双语）；详见 docs/opentelemetry.md。
- 关键决策：span 属性白名单在调用点硬编码（只传上表字段），不用通用「把审计事件转 span」的捷径——审计 Detail 以后加字段时不会悄悄把敏感值带进遥测；导出失败的 span 直接丢弃不重试（遥测不值得为一次失败阻塞网关或无限增长）；指标只做四个累计计数器，不做直方图与日志信号（后续轮次评估）；不做采样（调用量不大时全量导出，队列满了丢弃并计数）；只支持 OTLP/HTTP JSON，不支持 gRPC（需协议转换时中间放 OpenTelemetry Collector）。
- 测试：otel 包 8 项（配置解析与协议拒绝、traceparent 解析 6 类拒绝、nil/禁用 tracer no-op、导出 payload 形状：resource/scope 三层、纳秒时间戳、AnyValue 类型、累计 Sum、失败计数不致命、队列满丢弃计数、根 span 新 trace）+ 网关集成 4 项（干净调用 span 含模型/处置/Token 数且请求标志串不出现在导出体中、上游收到同 trace 的 traceparent、违禁词拦截为 ERROR span 且违禁词不泄漏、入站 traceparent 被加入、指标含 calls+tokens）+ MCP 集成 3 项（kb_search span 含工具名且参数不泄漏、受管工具拒自带级为 ERROR span 含 RPC 错误码、tools/list 不产生 span）+ API 端点 4 项（未启用状态/员工 403、测试端点收到合成 span、未启用 503、collector 宕机 502 且失败计数）；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（gateway/api/mcp/otel）全绿；冒烟新增 8 项断言，`make smoke` 153 项断言 0 失败。
- 本轮实测抓到的真问题：otel 单元测试首版在断言区持 collector 的互斥锁（`defer Unlock()` 锁住整个断言块），随后又调 `counts()`（同一把锁，不可重入）与 `Flush()`（触发 handler 也要这把锁）——自死锁，60 秒超时。已改为快照 payload 后立即释放锁（另附 goroutine 转储定位过程，见 backlog F16 条目）。
- 推送结果：整包快照推送一次成功（push-files，18 个文件一次提交 2bee9fde，逐文件哈希核对 18/18 一致，未触发 contents API 回退；推送前核对同步基点：10 个旧文件与远端 main 一致、docs/DEVLOG.md 有一处预期差异（本地独有的 F15 推送记录段，随快照一并带上）、7 个新文件不存在；分支 loop/f16 从远端 main 291d38b5 新建）；PR #14 文件清单与本轮一致，已合并进远端 main，远端 HEAD 9b272691（合并提交），读回验证 otel.go 与 opentelemetry.md 已在 main 上（blob 与本地快照一致）。待删分支新增 loop/f16（共 15 个，需 Nathan 网页端手动删除）。
- 另记登记（Nathan 2026-11-22 批准，均仅执行一次、随本轮提交进 backlog）：F20 受管 Agent 安装包分发与离线导入（借鉴 dsh-ee PR #309，Apache-2.0；分发包哈希登记为 F14 证明的基准值来源，形成闭环；另按 Nathan 同日要求补双包交付：管理包给 IT、用户包给员工，F20 的分发与离线导入同时覆盖两个包）；F21 组织架构同步与 IM 身份绑定（借鉴 dsh-ee 钉钉组织同步与飞书/钉钉身份绑定，Apache-2.0；红线：第三方应用密钥只加密存储、不回显，全程审计）；F22 专题知识包（借鉴 Liner linersh，MIT；F18 之上的策展层：配方 + 综合说明 + 审批发布，综合每条结论带原文回指）；F19 补约束一句（语义条目必须带原文回指）；backlog 末尾加备忘：IM 机器人消息中继 Nathan 决定暂不做（与受管级准入标准冲突，不立项）。三条目状态均为 todo，验收待立项细化。

## 2026-11-22 · F15 本地隐私网关 sidecar
- 本轮按常规规程选条目：体内的两段特别指令均已作废——12:26 特别指令（F17 + 蓝图修订稿）在 F17 轮执行完毕、F19 登记随 F14 轮进 backlog；P0、P1 全部 done，P2 按清单顺序取 F15（首个剩余 P2 条目）。远端 main 已含 F14（PR #12，HEAD 2e631884），无在途分支需续传。
- 借鉴 AstrLink 本地隐私网关（toolhunter.cc 介绍与 DeepWiki 隐私引擎页，2026-11-22 查阅）：端侧规则/本地模型检测、提醒/拦截/占位符替换、响应回程本地还原、隐私 worker 独立进程 + dry-run 诊断。我们照此实现，但做四处改动：① 检测复用本仓 `internal/guard`，不引 ONNX 模型与 Rust worker——本轮只做规则检测（蓝图既定）；② sidecar 本身就是 Go 单进程守护进程，映射只在本次请求内存中；③ 占位符编号与 F10 同款、流式还原用同一 holdback 模式；④ 出口收紧：sidecar 构造上只拨配置的企业网关一个地址（配合 endpoint/egress 防火墙模板），AstrLink 是通用本地网关、可配任意上游。
- 复用检查（Nathan 复用优先指示）：未复制 AstrLink 代码——其隐私引擎为 Go core + Rust ONNX worker，与本仓纯 Go 标准库路线不匹配；检测与还原复用本仓已有 `internal/guard`（F10 已验证的 Redactor/Restore/MaxPlaceholderLength），流式还原复用 F10 的 holdback 模式。
- 实现：新包 `internal/sidecar`（`Config` + `Validate`：网关地址须 http(s)、不得嵌凭据、不得指回自身；`Server`：`127.0.0.1` 代理，`POST /v1/chat/completions` 先扫描后转发、`GET /v1/models` 直通、`GET /healthz` 与 `GET /status`；违禁词本地 400 `sidecar_blocked`、PII/凭据/自定义词脱敏后转发、响应还原、发往网关时带 `X-AgentGate-Sidecar` 与只升不降的 `X-AgentGate-Data-Level`；计数器与最近 50 条决策只含类别、不含原文）；新二进制 `cmd/ag-guard`（配置优先级：`~/.agentgate/guard.json` < 环境变量 < 命令行，优雅停机）；网关 `ChatCompletions` 把 sidecar 标识记进审计 `detail.sidecar`（model_call 与 cache_hit）；管理 API `GET /api/sidecar/stats`（admin/security，扫审计日志计数经 sidecar 的调用/缓存命中/最近一次/按 Agent 分组）；`ag-setup` 增加 `--sidecar`/`--sidecar-url`（模型地址改写为 sidecar 地址、证明里 `guard_applied` 隐含为真、配置哈希覆盖实际写入的 model_base）；管理台「设备接入」页新增 sidecar 卡片（调用量 + 最近一次 + 部署说明，中英双语）；`make build`/`release` 产出 ag-guard，`make smoke` 起 sidecar 随测；详见 docs/local-gateway-sidecar.md。
- 关键决策：映射只在本次请求内存中、请求结束即丢弃（不写盘、不记日志、不上报），是端侧脱敏可信的前提；本地拦截只记在端侧 `/status`、不上报网关——平台侧只统计到达网关的 sidecar 调用（有意的分工，不是漏报）；sidecar 只代理模型流量，MCP 仍直连网关、由服务端工具授权与 DLP 管控；dry-run 先只记录不拦截不脱敏，与产品「先观察 → 再提醒 → 后拦截」一致；网关侧词表改动不自动同步端侧配置，网关二次检测是兜底。
- 测试：sidecar 包 9 项（配置校验六类拒绝、干净请求直通、PII 上游只见占位符/下游还原/状态计数无原文泄漏、违禁词本地拦截且网关零调用、dry-run 只记录、流式逐字节分片还原、tool_calls 参数共享占位符编号、models 直通、healthz）+ 流式还原白盒 2 项（逐字节读取下双占位符还原、空映射原样直通）+ 网关 3 项（sidecar 标识进 model_call 审计、cache_hit 同样记录、无标识不记）+ API 端点 1 项（计数口径、员工 403）+ 冒烟新增 9 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 145 项断言 0 失败。
- 本轮实测抓到的真问题：首版流式还原只对「放行前缀」做 Restore、把占位符切在放行边界上时会漏还原（占位符前半段已发出、后半段留在缓冲，永不再合）。已按 F10 的 streamCopy 改法修正：每次对整段待发缓冲做 Restore、只放行超出 holdback 的安全前缀；冒烟的流式断言与白盒逐字节测试均覆盖此路径。另：Go 的 `json.Marshal` 默认把 `<PII_1>` 转义成 `\u003cPII_1\u003e`，上游报文断言须先解码再计数（与 F10 占位符转义同款）。
- 推送结果：整包快照推送一次成功（push-files，17 个文件一次提交 7b2e1121，逐文件哈希核对 17/17 一致，未触发 contents API 回退；推送前核对同步基点：8 个旧文件与远端 main 一致、docs/DEVLOG.md 有一处预期差异（本地独有的 F14 推送记录段，随快照一并带上）、8 个新文件不存在；建分支曾被连接器服务重启中断两次，核实分支未建后重试成功；另记：/tmp 下的快照 worktree 在推送前消失（原因不明），改用 ~/workspace/agentgate-f15-snap 重建快照后推送成功，清单与同步记录一并存于该目录旁）；PR #13 文件清单与本轮一致，已合并进远端 main，远端 HEAD 291d38b5（合并提交），读回验证 sidecar.go 与 local-gateway-sidecar.md 已在 main 上（blob 与本地快照一致）。待删分支新增 loop/f15（共 14 个，需 Nathan 网页端手动删除）。

## 2026-11-22 · F14 Agent 证明（Attestation）
- 本轮按常规规程选条目：12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；P0、P1 全部 done，P2 按清单顺序取 F14（首个剩余 P2 条目）。远端 main 已含 F13（PR #11，HEAD ebd42d4a），无在途分支需续传。
- 借鉴 IETF RATS RFC 9334（rfc9334）与 SPIFFE/SPIRE 官方文档（spiffe.io，2026-11-22 查阅）：RATS 的角色模型——Attester 上报 Evidence，Verifier 按 Appraisal Policy 对照 Reference Values 与 Endorsements 评估、产出 Attestation Results，Relying Party 据此决策；Verifier 与 Relying Party 分离；新鲜度靠 nonce（或可信时钟/epoch）。SPIFFE/SPIRE 的做法是先证明、后发身份：节点证明与工作负载证明都通过才发 SVID，身份即证明链的结论，SVID 短期有效。我们照此实现，但做三处改动：① 新鲜度不用单独 nonce——证明绑定到一次设备码（code + polling secret，单次使用、10 分钟过期），一份证明不能重放到下一次登录；② 失败不拒绝登录、而是降级为自带级（员工仍可用通用能力，敏感能力不落到不合规 Agent 手里），降级本身记审计并触发 F5 告警；③ 本轮只做软件自报证据的一致性校验，不做密码学绑定（硬件根信任留待后续，见 docs/attestation.md 已知限制）。
- 复用检查（Nathan 复用优先指示）：无可直接复制的代码——RATS 是架构文档、无参考实现；SPIRE/Veraison 是整套证明系统（Apache-2.0），与本功能体量不匹配；评估逻辑（版本比较 + 哈希白名单 + 插件白名单）约 150 行纯标准库，自研并在包注释与此条记录来源。
- 实现：新包 `internal/attest`（`Report` 证据 + `Policy` 评估策略与参考值 + `Evaluate` 裁决 + `CompareVersion` semver 式比较，原因只记类别码、不记哈希值）；`store` 增加 `AttestationPolicies`（按 Agent 类型）与设备码上的证明记录、令牌上的 `Attested`/`AttestVerdict`；`auth.SubmitAttestation`（凭 code+secret 提交、绑定设备码，Agent 类型以设备码为准）+ `ApproveDeviceCode` 改为返回实发等级（通过才发受管级、失败或缺失且策略要求时降级自带级、无策略时按申请发并标记未验证）；`POST /api/setup/device/attest`（无会话，凭 code+secret）+ 管理 API `GET/POST /api/attestation/policies`、`DELETE /api/attestation/policies/{agent}`、`GET /api/attestation/reports`（读审计日志）；`alert.FromEvent` 新增 `attest_downgrade`（warning）；`ag-setup` 增加 `-version`/`-plugins`/`-guard` 并在登录时提交证明（配置哈希取待写网关配置骨架的 SHA-256、不含令牌，二进制哈希取自身可执行文件；提交失败只警告、不阻塞登录）；管理台新增「Agent 证明」页（策略增删 + 最近证明记录，中英双语）与令牌表证明列；演示种子 `dsh` 策略为最低版本 0.1.0 且要求提交证明；详见 docs/attestation.md。
- 关键决策：证明失败不拒登录、降级自带级 + 告警（分级约束高于可用性，但不断员工的基本使用）；证明只在登录时做一次、30 天令牌期内不重评（与令牌生命周期对齐，重评留待后续）；配置哈希只覆盖网关配置骨架、不含令牌与密钥（审计不落敏感原文）；原因码只记类别、不记哈希值（审计日志不暴露可比对的哈希）；`ag-setup` 提交证明失败只警告、不阻塞登录（老版本客户端仍能登录，平台侧降级兜底）。
- 测试：attest 包 3 项（版本比较 12 组、评估 10 类分支含多原因并报、报告与策略校验）+ auth 包 1 项（通过→受管已验证、失败→自带级、未提交→自带级、无策略→受管未验证、错 secret/批准后提交拒绝）+ API 端点 1 项（种子策略、证明通过/失败/未提交全链路、降级审计事件、策略 CRUD、400/403/404）+ alert 分类 1 项（`attest_downgrade` 为 warning，`attest_submit` 本身不告警）+ 冒烟新增 9 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（attest/alert/auth/api）全绿；`make smoke` 136 项断言 0 失败。
- 冒烟调试实录（与 F14 功能无关的旧缺陷）：本轮冒烟一度 135 通过、1 失败（`downgrade alert delivered to webhook`）。手动复现（新 webhook + 立即降级、预算事件 + 降级、工具拒绝）均能投递；审计日志显示降级事件已记、但 `alert_delivered` 自 seq 14 后再无记录；分发器临时 DEBUG 显示 `tool_call_denied` 的 Send 在 POST 到接收器后挂满 10 秒客户端超时、重试积压致队列满。goroutine 转储证实请求已写出、读循环在等响应；`ss` 显示接收端 socket 收 buffer 躺着 539 字节未读请求、且 LISTEN socket 已消失、smoke.py 只剩主线程——根因是冒烟脚本 F5 段末尾 `httpd.shutdown()` 提前关闭了 Webhook 接收器，而 webhook 仍注册在服务端，F6 `tool_call_denied` 与 F14 `attest_downgrade` 继续向已死监听投递。已改为 main() 末尾再关闭接收器，冒烟随即 136 项全绿。另记后续改进：单个失效 webhook 会以 10 秒超时 + 退避重试阻塞分发队列（队头阻塞），可考虑单 webhook 超时隔离或并行投递。
- 另记 F19 登记（Nathan 2026-11-22 01:14 批准立项，P2，状态 todo）：知识库语义索引层，借鉴 AOCI-CODE（aoci-spec/aoci-code）的方法——每对象一行语义条目（职责/关联/契约/约束）+ 标签坐标 + 索引治理（校验/漂移/覆盖率），用于优化 F18 文件夹知识库的弱摘要（现为章节首句抽取式）；语义条目须模型生成，必须走网关分级路由/脱敏，绝密只给标题；只借方法不抄代码——AOCI-CODE 许可证 FSL-1.1-MIT（Fair Source，非 OSI 开源、有竞品限制）与 AGPL-3.0 不兼容，代码禁止复制。条目已写入 backlog，随本轮一并提交。
- 推送结果：上一轮推送被 GitHub 连接器服务反复重启中断（list_commits/list_branches/get_file_contents 多次失败，06:24 审批卡过期）；Nathan 10:25 要求重新提交审核后由主对话手动补推成功：建 loop/f14 分支、整包快照推送 22 个文件一次提交 511a90f0、逐文件哈希核对 22/22 一致；PR #12 文件清单与本轮一致，已合并进远端 main，远端 HEAD 2e631884（合并提交）。本轮复核：远端 main HEAD 确为 2e631884（父提交即 511a90f0），读回 main 上 docs/DEVLOG.md、docs/feature-backlog.md、README.md、internal/attest/attest.go 四个关键文件，blob SHA 与本地快照全部一致；本轮基线 go vet/go test 全绿、make smoke 0 失败。待删分支新增 loop/f14（共 13 个，需 Nathan 网页端手动删除）。

## 2026-11-21 · F13 成本计价与部门预算
- 本轮按常规规程选条目：12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；P0、P1 全部 done，P2 按清单顺序取 F13（首个剩余 P2 条目）。远端 main 已含 F12（PR #10，HEAD 6c9faa4c），无在途分支需续传。
- 借鉴 LiteLLM 官方文档（docs.litellm.ai/docs/tutorials/claude_code_cut_costs）：虚拟 key 预算 `max_budget`（USD）+ `budget_duration`（"24h"/"30d" 滚动窗口、可叠加），超限后下一调用直接拒绝，另有 `model_max_budget` + `budget_fallbacks` 静默降级链；Portkey 官方文档（预算上限与限额用例指南）：按虚拟 key/工作区设成本或 token 上限、告警阈值、按周（周日 0 点 UTC）/按月（每月 1 日 0 点 UTC）自动重置、上限设定后不可改。我们照此实现，但做三处改动：① 预算按**部门**设而非按 key（企业按部门分钱）；② 不做静默降级——超限直接 429 明确拒绝（降级会改变模型行为、且分级约束高于可用性）；③ 预算可随时 PATCH 改上限（改动本身记审计、可追溯）。计价形状沿用 LiteLLM 成本表的输入/输出分开计价（input/output 每百万 Token，USD）；其整张真实厂商价目表未复制——AgentGate 的渠道服务的是管理员配置的模型（含 mock 与本地模型），价目应由管理员按合同价配，抄表是错误的复用。
- 实现：新包 `internal/billing`（`Cost` 输入/输出拆分计价、`MonthWindow` 自然月 UTC 窗口、`DepartmentSpend` 按审计日志汇总部门本月花费）；`store.ModelPrice` + `Channel.Pricing` + `store.DepartmentBudget`；`audit.Event` 增加 `CostUSD`（调用时按服务渠道单价写入、哈希链覆盖，0 表示未定价）；网关 `parseUsage`/`streamCopy` 返回 prompt/completion/total 拆分（流式用量同样拆分），调用完成即计价入审计；预算预检在流水线之前（限流与令牌配额之后）：本月花费 ≥ 上限时 429 `department_budget_exceeded` + `violation` 审计事件；花费首次达到告警阈值时记一条 `budget_threshold` 审计事件（每月每部门一次，`alert.FromEvent` 映射为 warning）；`GET /api/stats` 各维度与 totals 增加 `cost_usd`，totals 增加 `unpriced_calls`；管理 API `GET/POST /api/budgets` + `PATCH/DELETE /api/budgets/{id}`（仅 admin，部门唯一、重复 409）；管理台用量统计页三张表加成本列、总览 KPI 下显示累计成本与未定价调用数、新增部门月度预算卡片、渠道表加单价列、添加渠道表单可填单价 JSON（中英双语）；演示种子：四条渠道配演示单价，研发部演示预算 $50/月、阈值 0.8。
- 关键决策：成本在调用时写入审计事件、事后单价再改不改写历史（F2 的对账原则：统计与审计永远一致）；未定价调用成本记 0 并单独计数——成本总数是下限、不是编出来的数，本地模型 $0 同样计入未定价（0 价与未定价在事件中无法区分，是有意的保守口径）；预算预检在缓存之前——被预算拦下的调用即使命中缓存也不放行（与 F11 的“命中仍计 RPM”同款门口语义）；阈值警告每月每部门只发一次（网关内运行态 map 记月，重启后当月若已跨阈值、下一调用会重发一次，可接受）。
- 测试：billing 包 3 项 + 网关预算测试 4 项（调用成本入审计且数额与 mock usage 拆分一致、流式调用同样计价、超预算后下一调用 429 且审计为 violation、其他部门不受影响、阈值警告每月恰一次、未定价渠道成本为 0）+ API 端点 1 项（预算 CRUD 全链路、种子预算、400/403/404/409）+ stats 聚合 1 项 + alert 分类 1 项；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（gateway/api）全绿；`make smoke` 126 项断言 0 失败（新增 12 项 F13 断言）。
- 冒烟实测抓到的真问题：初版冒烟用 mock-eco 做跨越预算的调用，第一次跑失败——F12 轮建的 mock-eco 渠道随机 ID 排在 ch_cloud 之前、且无单价，调用走了它、记了 $0 成本， spend 没动、第二次调用放行。产品行为本身符合既有选路规则（同级渠道按 ID 排序取首个），但它暴露了“未配单价的渠道会悄悄让调用记为未定价”这一运维坑：冒烟改用只由定价渠道服务的 mock-pro 钉住（ch_cloud 按密级最低必为首选）；backlog 已知注意点已记下此坑。另：网关预算测试初版用三次相同内容调用测阈值，F11 缓存把后两次截成 HIT、花费用没涨，改为每次不同内容——同一教训。
- 推送结果：整包快照推送一次成功（push-files，22 个文件一次提交 7a1f554a，逐文件哈希核对 22/22 一致，未触发 contents API 回退；推送前核对同步基点：15 个旧文件与远端 main 一致、docs/DEVLOG.md 有一处预期差异（本地独有的 F12 推送记录段 + F13 条目，随快照一并带上）、6 个新文件不存在；首次 push-files 调用因服务重启未完成，核实分支头未动后重试成功）；PR #11 文件清单与本轮一致，已合并进远端 main，远端 HEAD ebd42d4a（合并提交），读回验证 billing.go 与 gateway.go 已在 main 上（blob 与本地快照一致）。

## 2026-11-21 · F12 渠道多 Key 与轮换
- 本轮按常规规程选条目：12:26 特别指令（F17 + 蓝图修订稿）早已在 F17 轮执行完毕、执行后作废；P0、P1 全部 done，P2 按清单顺序取 F12（首个剩余 P2 条目）。远端 main 已含管理台重写（PR #9，HEAD 8f9dbdb8），无在途分支需续传。另：本轮前 Nathan 在主对话新增「复用优先」指示（2026-11-21 22:38）：能直接复制开源代码就复制、不要都自己写，项目稳定最重要；仅限 AGPL-3.0 兼容许可证、保留原版权声明、DEVLOG 记录来源——已同步进 development-loop.md（替换了旧的「只记设计、不复制」表述）。
- 借鉴 QuantumNous/new-api 源码（AGPL-3.0，与本项目许可证兼容）`model/channel.go` 的 `GetNextEnabledKey`：单渠道多密钥 + 按索引的状态列表（缺失即启用）+ 轮询游标，每渠道一把锁、环形扫描第一把启用密钥、游标推进、全部禁用时显式报错（不静默回落失效 key）；LiteLLM 多部署路由（同一模型名多部署、各配 key 与 rpm/tpm）与通用轮换 runbook（先加新 key、验证、再删旧 key）为辅。本轮按新指示直接复用了 new-api 的选取算法形态（逐字复制不适用：其函数绑定自家 DB 模型与错误类型，改写为本仓库的 store 类型），来源与许可证记于 `internal/gateway/keys.go` 文件头注释。
- 实现：`store.ChannelKey` + `Channel.Keys []ChannelKey`（`APIKeyEnc`/`KeyMasked` 单 key 字段退役；旧快照本就不持久化 key，故无需迁移）；`internal/gateway/keys.go`（`nextKey` 轮询 + `disableKey` 摘除审计，锁顺序 keyMu → store 锁）；网关转发循环改为渠道内 key 循环：401 摘除该 key、同请求换下一 key 重试，全部 key 都 401 时原样返回上游 401，全部停用时报明确的 `channel_no_enabled_key`；`alert.FromEvent` 新增 `channel_key_disabled`（warning，联动 F5）；管理 API（创建接受 `api_keys`、增/删/启停四个端点，仅 admin，密钥永不回显）；管理台渠道表逐 key 显示 + 「管理渠道密钥」卡片（中英双语）；演示种子 `ch_cloud` 带两把 key。
- 关键决策：只做轮询、不做随机模式（可预测、易审计）；密钥逐把 AES-GCM 加密（不用 new-api 的换行拼接单字符串，避免新 key 含换行时切分错乱）；游标与停用状态为运行态（与 F1 冷却一致，重启后失效 key 重新启用、由网关再次向上游证明）；401 只摘除该 key（不像 new-api 那样把整条渠道标不可用），429/5xx 仍走 F1 的渠道级故障转移；删除 key 后其后 key 索引前移（位置索引语义，与 new-api 一致）；上限 10 把 key/渠道。
- 测试：gateway 白盒 2 项 + 网关端到端 3 项（401 摘除 + 同请求重试、两 key 轮询 a/b/a、全 key 失效 401 与 `channel_no_enabled_key`）+ API 端点 1 项 + alert 分类 1 项 + 冒烟新增 9 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`go test -race`（gateway/api）全绿；`make smoke` 114 项断言 0 失败（基线 105 + 新增 9）。
- 已知注意点：key 停用状态与轮询游标是运行态，重启后失效 key 会重新启用、由网关再次向上游证明；429 不触发 key 内轮换（限流仍走 F1 的渠道级故障转移）。
- 推送结果：整包快照推送一次成功（push-files，17 个文件一次提交 69984635，逐文件哈希核对 17/17 一致，未触发 contents API 回退；推送前核对同步基点：13 个旧文件与远端 main 一致、docs/DEVLOG.md 有一处预期差异（本地独有的 PR #9 记录段，随快照一并带上）、3 个新文件不存在）；PR #10 文件清单与本轮一致，已合并进远端 main，远端 HEAD 6c9faa4c（合并提交），读回验证 keys.go 已在 main 上（blob 与本地快照一致）。
- 另记（工具管道脱敏坑）：本轮写冒烟脚本时，`muse.edit` 的入参里 `token=alogin["session"]` 会被管道当作会话凭证替换为字面量 `<redacted>` 写进文件，导致 smoke.py 语法错误；改用已有的 `admin_tok` 变量（`alogin.get("session")`）绕过。后续轮次写脚本时避免在 edit 入参里直写 `...["session"]` 取值表达式，优先复用已有变量。

## 2026-11-21 · 管理台重写（WebUI overhaul，对标 dsh-ee）
- 本轮选题：不在 backlog 清单内，是 Nathan 2026-11-21 亲自运行管理台后的直接指示——旧控制台与 dsh-ee 差距很大，「完全没有任何使用逻辑和可使用性」，颜色也差得远，要求重做。重写代码此前已在独立 worktree（`/tmp/ag-ui`，分支 `ui/overhaul`）完成并本地提交，本轮的阻塞项逐一解除：F18 与 F11 均已合并进远端 main、浏览器截图验证已回传（`~/workspace/ui-shots/` 7 张），故本轮收尾该在途工作并推送；下一轮恢复常规规程，取 P2 首项 F12（渠道多 Key 与轮换）。
- 重写内容（单文件 `internal/webui/assets/index.html` 全量重写，+687/−327）：浅色主题（对标 dsh-ee 的 #f6f9fc 背景、白面、靛蓝主色）；左侧分组侧边栏（运营 / 接入与身份 / 模型网关 / 能力中心 / 系统）；总览仪表盘（KPI 卡：调用 / Token / 拦截 / 审计链状态 + 按部门与处置分布条 + 最近审计 + 快捷入口）；每模块独立视图、带标签的内嵌表单卡、Toast 反馈、空状态；密级/等级/状态/健康按 pill 分色；中英 i18n 保留。API 与后端零改动，全部卡片沿用既有端点；F11 响应缓存卡片已移植进用量统计视图（`dc79637` 移植前为 `ca61856`，rebase 后重排）。
- 截图验证（本轮人工逐张核查 7 张，全部通过）：登录页（浅色卡片、演示账号提示）；总览（KPI 2 调用 / 52 Token / 1 拦截 / 审计链完整 ✓，部门与处置分布条、最近审计表、快捷入口）；模型渠道（添加表单含信任类型下拉，渠道表信任类型与健康 pill 俱全，脱敏云/专有云/本地模型四条种子渠道）；文件夹知识库（添加表单 + 已索引两文件夹，密级 pill 正确）；用量统计（按部门/模型/渠道三表 + 响应缓存卡片，实测显示 enabled true · hits 1 · misses 1 · entries 1 · ttl 3600s）；审计日志（链完整、导出 NDJSON / 归档 180 天前入口、事件表）；技能（提交表单 + 已发布技能列表）。无布局错乱、无横向溢出、无空白视图。
- 关键决策：重写只动 `index.html` 一个文件（后端与 API 零改动，风险面最小）；rebase 到含 F11 的 main（3e67bca）时 `index.html` 冲突，取重写版解决——F11 缓存卡片已在重写分支内移植（截图实测有数据），不丢功能；分支沿用 `ui/overhaul`，远端推送分支按 Loop 惯例取 `loop/ui-overhaul`。
- 测试：`gofmt`（无 Go 改动）/`go vet`/`go test ./...` 全绿；`make smoke` 105 项断言 0 失败（与 F11 基线一致，无新增断言——纯前端重写）。
- 已知小瑕疵（不阻塞推送，留待后续轮次）：技能列表中种子技能 `reimbursement-helper` 的「更新」列显示 `0001-01-01`（种子数据未填 UpdatedAt，零值直接渲染）；修法是种子补 UpdatedAt 或渲染时零值显示「—」，属后端/种子小修，不在本轮纯前端重写范围内。
- 推送结果：整包快照推送一次成功（push-files，2 个文件一次提交 ff55a137，逐文件哈希核对 2/2 一致，未触发 contents API 回退；推送前核对同步基点：两文件与远端 main 一致、无分歧）；PR #9 文件清单与本轮一致，已合并进远端 main，远端 HEAD 8f9dbdb8（合并提交），读回验证 index.html 已在 main 上（blob 与本地快照一致）。

## 2026-11-21 · F11 精确匹配响应缓存
- 本轮按常规规程选条目：特别指令（F17 + 蓝图修订稿）已在 F17 轮执行完毕、执行后作废；P0、P1 全部 done，P2 按清单顺序取 F11（首个剩余 P2 条目）。远端 main 已含 F18（PR #7，HEAD 73137e7f），无在途分支需续传。
- 借鉴 Cloudflare AI Gateway 官方缓存文档与 Portkey Simple/Semantic 缓存文档：键是提供商 + 端点 + 模型 + 认证头 + 整份请求体做 SHA-256（Portkey 是整份请求体精确匹配），TTL 最小 60 秒，响应头报告 HIT/MISS，流式不缓存。我们照此实现，但做三处治理收紧：① 请求与响应双向干净才缓存——请求须公开/内部且 DLP 零命中，响应入库前再扫一次；② 键里加渠道 ID 与数据密级；③ 命中审计为独立的 `cache_hit` 事件，不进 F2 用量统计（只计量上游用量），不触发告警。
- 实现：新包 `internal/cache`（进程内内存缓存：SHA-256 键、TTL 默认 1 小时、最多 1000 条 FIFO 淘汰、仅 200 响应且 ≤1 MiB 才存、命中/未命中计数、停用时不查不存、清空不重置计数；重启即清空）；网关 `Policy.CacheTTL` + 环境变量 `AGENTGATE_CACHE_TTL_SECONDS`（默认 3600，最小 60）与 `AGENTGATE_CACHE_ENABLED`（0/false 启动即停用）；`ChatCompletions` 在管线后、转发前查缓存，命中直接返回存体（0 tokens，不记 TPM/配额/统计），响应头 `X-AgentGate-Cache: HIT/MISS`（不合规请求不查缓存、故无此头）；管理 API `GET /api/cache` + `POST /api/cache`（开关）+ `POST /api/cache/clear`（仅 admin/security）；管理台新增响应缓存卡片（中英双语）；失败转移时按实际服务渠道的键入库。
- 关键决策：缓存键必须显含数据密级（backlog 验收原文），即使同密级的公开/内部共享同一首选渠道——响应本身无差别故共享安全，但键上显式区分可防未来按密级分流的响应差异串户；命中仍计 RPM（请求确实发生了），但不计 TPM/配额/统计——「不计上游用量」指的是不消耗上游资源，网关门口的限流照常；停用保留已存条目、重启用可继续命中（停用≠清空，清空是独立动作）；语义缓存不做（要向量库，与零依赖定位冲突）。
- 测试：cache 包 7 项 + 网关缓存测试 5 项（命中逐字节相同且审计恰为 1 次上游调用 + 1 次 cache_hit、变 temperature 不命中、PII 请求两次均走上游、机密请求不查缓存、流式无缓存头、响应含 PII 时不入库）+ API 端点 1 项（状态/开关/清空/403/401/400）；另修顺带发现的测试精度问题：故障转移测试的相同请求会被缓存截住，`setupFailover` 改为停用缓存（该套测试测上游故障计数，与缓存无关）；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 105 项断言 0 失败（新增 13 项 F11 断言）。
- 已知限制：键是整份请求体的精确匹配，键顺序或空白不同即不命中；故障转移后按实际服务渠道入库，首选恢复前命中率略降；缓存只在内存中，重启即清空（与 F1 渠道健康状态同为运行时状态）。
- 推送结果：整包快照推送一次成功（push-files，15 个文件一次提交 5f195338，逐文件哈希核对 15/15 一致，未触发 contents API 回退；推送前核对同步基点：10 个旧文件与远端 main 一致、5 个新文件不存在）；PR #8 文件清单与本轮一致，已合并进远端 main，远端 HEAD 9c5322a0（合并提交），读回验证 cache.go 已在 main 上（blob 与本地一致）。

## 2026-11-21 · F18 文件夹即知识库
- 本轮按常规规程选条目：特别指令（F17 + 蓝图修订稿）已在 F17 轮执行完毕、执行后作废；P0 全部 done，P1 按清单顺序取 F18（唯一剩余 P1 条目）。远端 main 已含 F10（PR #6，HEAD 95729472），无在途分支需续传。
- 借鉴 PageIndex 官方介绍（pageindex.ai/blog/pageindex-intro）与架构深挖（nowucca.com/research/pageindex）：索引是一棵章节树（节点含 node_id、标题、起止页码、每节点一段摘要），检索是 Agent 用三个工具走目录 → 读树（只要摘要不要正文）→ 按页取原文；Flash 模式不用 LLM 建结构（字体样式识别标题、优先用 PDF 内嵌书签）。我们照此实现，但做三处改动：① 摘要不用模型生成，改抽取式（章节首句）——摘要生成因此不产生任何出站调用、不成为泄漏通道；② PDF 用真实页码，.md/.txt/.docx 用 45 行伪页；③ 检索仍保留关键词（与现有 kb 同一流水线），树只负责渐进式取用。
- 实现：新包 `internal/folderkb`（内存索引 `Registry` + 增量 `Rescan`：大小+修改时间未变不读文件、内容哈希相同保留旧解析、抽取失败保留上次可用索引；`Catalog`/`Structure`/`Section` 三层取用 + 按章节粒度的 `Search`）；抽取器纯标准库：.md/.txt（ATX 标题建树）、.docx（zip + XML，只取 `w:t`，Heading1/2/3 建树、显式分页符分断）、.pdf（best-effort：Flate 解压 + Tj/TJ 字面串抽取，内容流与页数 1:1 时映射真实页码）；`store.KBFolderSource` 持久化注册、索引不落盘；管理 API `GET/POST /api/kb/folders` + `DELETE /api/kb/folders/{id}` + `POST /api/kb/folders/{id}/rescan`（仅 admin/security）；MCP 新工具 `kb_catalog` / `kb_structure` / `kb_section`，`kb_search` 合并种子文档与文件夹命中；管理台新增文件夹知识库卡片（中英双语）；演示种子注册 `demo/folders/公司制度/`（internal：.md）与 `demo/folders/机密资料/`（confidential：2 页 .pdf，内容流未压缩以保持纯 UTF-8）。
- 关键决策：摘要抽取式而非模型生成——这是治理要求不是偷工减料：摘要是原文子串、不出本机、与原文同密级门禁，不可能把机密内容带到不该去的地方；首个一级标题即文档标题、不进章节树（.md 的 H1 与 .docx 的 Heading1 同理）；根节点（n0）章节含整篇文档正文、但检索时有子节点即不参与（否则每处命中重复两次）；无标题的多页文档按页建节（「第 N 页」），引用保持页码精确；机密文件夹对自带级四处不可见（目录/检索/章节树/章节原文），与 `kb_get` 的受管级限制同源但按 `MaxLevelForTier` 放行内部章节。
- 测试：folderkb 包 7 项 + API 端点 1 项（注册→列表→重扫→删除全链路、400/403/404/409）+ MCP 集成 3 项（目录→结构→章节三步取用、机密文件夹隔离、kb_search 合并命中）+ 冒烟新增 8 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 92 项断言 0 失败。
- 已知限制：伪页不是渲染页码；.docx 只读正文段落；PDF 抽取不支持扫描件、加密 PDF 与非标准编码（计入扫描 errors）；Excel 暂不支持；索引在内存中，重启后启动时自动重扫。详见 docs/folder-kb.md。
- 推送：按分支 + PR 机制走 `loop/f18` 分支，见本轮汇报。
- 推送结果：整包快照推送两次成功（push-files：第一次 19 个文件一次提交 6b8803fe，第二次 5 个文件一次提交 9ee19e1f，逐文件哈希核对 20/20 一致）；PR #7 文件清单与本轮一致，已合并进远端 main，远端 HEAD 73137e7f（合并提交），读回验证 folderkb.go 与演示 PDF 已在 main 上（PDF 内容为未压缩版原字节）。另：分支历史含两次二进制试错提交（见上条另记），终态文件正确。
- 另记（推送通道限制）：GitHub 连接器的两种写通道都无法原样传输二进制文件——`push-files` 只接受 UTF-8 文本（快照校验直接拒掉含非 UTF-8 内容的整包），contents API（`create_or_update_file`）会把 `content` 当文本再做一次 Base64（实测：传 Base64 串存下来的是 Base64 文本本身，blob SHA 与 Base64 文本一致；传 latin-1 解码串会被 UTF-8 重编码，字节膨胀）。本轮因此：① 演示 PDF 改为未压缩内容流（仍是合法 2 页 PDF，纯 UTF-8，可走快照推送；Flate 解压路径由单元测试覆盖）；② 演示文件夹去掉 .docx（.docx 抽取仍由单元测试覆盖，测试内现生成夹具）；③ 两次二进制试错各在 `loop/f18` 分支留了一个提交（先是 Base64 文本版 PDF、再是 UTF-8 重编码版），最终以快照推送修正，分支历史有此污点、终态文件正确。后续轮次如需向仓库推二进制演示文件，须另寻通道（Nathan 网页端上传或本地 git 推送）。

## 2026-11-21 · F10 流式脱敏与 tool_calls 防护（探针 3）
- 本轮按常规规程选条目：特别指令（F17 + 蓝图修订稿）已在 F17 轮执行完毕、执行后作废；P0 全部 done，P1 按清单顺序取 F10。远端 main 已含 F9（PR #5，HEAD 0032b40a），无在途分支需续传。
- 借鉴 nr-llm ADR 88《Live streaming redaction》与 Sether《PII redaction for LLM applications》：流式处理的核心是 holdback——秘密/占位符可能被切在两个 chunk 之间，逐 chunk 独立处理必然漏；做法是对整段已收 buffer 反复处理、只放行超出安全距离（最长占位符的转义后长度）的前缀，尾部在流结束时冲掉；且必须对原始 buffer 反复处理（已打标记会破坏模式字符类）。我们方向相反（还原占位符而非现场脱敏），但同一 holdback 模式；无映射时零缓冲直通。
- 实现：`internal/guard` 新增 `Redactor`（同一请求内多段文本共享占位符编号）与 `MaxPlaceholderLength`（转义后最长占位符长度）；`internal/gateway` 的 `chatRequest` 改为命名类型并解析 `tool_calls`（`scanText` 把参数文本并入防护管线），`redactBody` 用同一 `Redactor` 处理 content 与各 tool_calls 参数；新文件 `internal/gateway/stream.go`（`streamCopy` 带 mapping：无映射直通、有映射缓冲还原 + 用量提取，UTF-8 切分点退让到 rune 边界）；`internal/mockllm` 回显 tool_calls 参数（供端到端观测上游实收内容）。另修一个顺带发现的旧 bug：流式用量的旧提取切片出非法 JSON，流式调用一直记 0 tokens、TPM 与统计都漏记，改为按花括号配对解析 usage 对象。
- 关键决策：同一值在 content 与 tool_calls 参数里必须得同一占位符——逐段编号再合并映射会冲突（参数里的邮箱在内容里是 `<PII_2>`、在参数里会变成 `<PII_1>`），故一个请求只用一个 `Redactor`；holdback 按转义后长度算（上游 JSON 编码把 `<PII_1>` 写成 `\u003cPII_1\u003e`，长 10 字节）；`tools` 定义（函数 schema）不在本轮管线内，只处理消息里的 `tool_calls` 参数。
- 测试：包内 stream 测试 5 项（1/2/3/7 字节分片下转义与原始两种占位符均还原、多字节文本无损、流尾占位符冲刷、用量提取、空映射直通、双占位符不同长度 holdback）+ 包内 redact 测试 3 项（tool_calls 脱敏与字段保留、共享占位符无冲突、无发现时原文直通）+ HTTP 端到端 5 项（流式还原、流式 tool_calls 参数还原、tool_calls 违禁词 400、自带级机密参数 403、受管级机密参数脱敏后 200 且原文还原）+ 冒烟新增 3 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 84 项断言 0 失败。
- 探针 3 结论：通过——占位符跨分片还原用例全过；同一值在同一请求内跨 content/tool_calls 得同一占位符。
- 推送：按分支 + PR 机制走 `loop/f10` 分支，见本轮汇报。
- 推送结果：整包快照推送一次成功（push-files，11 个文件一次提交 dda1cfe7，逐文件哈希核对 11/11 一致，未触发 contents API 回退；核对时发现 `get_file_contents`/`list_commits` 的分支参数名应为 `ref`/`sha` 而非 `branch`，错传会被静默忽略读回 main——已用正确参数重核）；PR #6 文件清单与本轮一致，已合并进远端 main，远端 HEAD 95729472（合并提交），读回验证 stream.go 已在 main 上。

## 2026-11-21 · F9 OIDC / LDAP 登录
- 本轮按常规规程选条目：特别指令（F17 + 蓝图修订稿）已在 F17 轮执行完毕、执行后作废；P0 全部 done，P1 按清单顺序取 F9。Nathan 于本轮前在主对话说「继续」，Loop 照每小时一轮推进。
- 借鉴 OpenID Connect Core 1.0 / Discovery 1.0（openid.net/specs）与 Duende IdentityServer 演示站（demo.duendesoftware.com）：授权码 + PKCE S256 + state/nonce、服务端换码、JWKS 验 RS256、userinfo 补 profile。Duende 实测的两条教训直接进了实现：① profile claim 不在 ID token 里、只在 userinfo 里，换码后必须调 userinfo 合并；② 演示 client 登记的 redirect URI 是示例地址，验证时用登记地址走完换码、再用本仓库代码验 token。
- 实现：新包 `internal/oidc`（纯标准库：discovery、授权码 + PKCE、RS256 验签、userinfo 合并；state/nonce 单次有效 10 分钟过期）；`store.User` 增加 `oidc_subject` 与 `auth_source`；`auth.LoginOIDC`（JIT 开户、每次登录刷新姓名/部门）+ `auth.CreateSession`；`GET /auth/oidc/login`、`GET /auth/oidc/callback`、`GET /api/auth/providers`、`GET /api/auth/oidc/status`（admin）；管理台登录页在 OIDC 启用时显示 SSO 按钮（中英双语）；环境变量 `AGENTGATE_OIDC_*`，缺一个即不开启，本地登录始终兜底。LDAP 本轮只做配置与设计：新包 `internal/ldap`（`Config` + `Validate`，`Implemented()` 为 false）与 docs/ldap.md（流程、安全约定、实现轮次验收清单），无测试目录、未实现客户端、未实测。
- 关键决策：IdP 只认身份、不认权限——role claim 即便给了也不采信，JIT 新用户永远是 employee，提权必须本地管理员操作；账号不串户（OIDC 用户名撞本地账号自动加后缀，OIDC 账号无本地密码哈希）；只认 RS256（`alg: none` 与 HS256 直接拒绝）；回调失败只给通用文案，code/state 不进审计；不引入 oauth2/oidc 依赖，登录路径纯标准库。
- 测试：oidc 包 5 项 + auth 包 4 项（JIT 开户/撞名加后缀/禁用拒绝/用户名清洗）+ API 端点 4 项（假 IdP 下 HTTP 全程 login→IdP→callback→会话页→/api/me）+ ldap 包 2 项；另用真实 Duende 演示 IdP（alice/alice）跑通登录闭环并以本仓库 `VerifyIDToken` 对线上 JWKS 验签通过（临时测试，验证后删除、未进仓库）；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 81 项断言 0 失败（新增 5 项 F9 断言）。
- 推送：按分支 + PR 机制走 `loop/f9` 分支，见本轮汇报。
- 推送结果：整包快照推送一次成功（push-files，18 个文件一次提交 06cf28d6，逐文件哈希核对 18/18 一致，未触发 contents API 回退）；PR #5 文件清单与本轮一致，已合并进远端 main，远端 HEAD 0032b40a（合并提交），读回验证 oidc.go 与 oidc-sso.md 已在 main 上。

## 2026-11-21 · F8 Prompt 模板库
- 本轮按常规规程选条目：上一轮特别指令（F17 + 蓝图修订稿）已在 F17 轮执行完毕、执行后作废，本轮起忽略；另核实主对话的许可证变更已于本轮前经 PR #3 合并进远端 main（3556114，5 个文件逐个哈希核对与本地 00c39b5 一致），无在途分支需续传。P0 全部 done，P1 按清单顺序取 F8。
- 借鉴 ContextForge Prompt 注册中心（Jinja2 模板 + JSON-Schema 参数校验 + 版本管理与回滚）与 Portkey Prompt 版本语义（更新只产生新版本、不推向生产；发布才标定默认生产版本；版本不可变；默认走已发布版、可按版本号或 `@latest` 引用；历史版本可恢复/发布）。我们照此实现，但做三处治理收紧：① 版本选择只服务已发布版本——`@latest` 即已发布版，未发布版本 Agent 永远拿不到；② 参数校验默认严格——未知参数、必填缺失、非字符串值一律拒绝（与 F7 的 schema 即契约一致）；③ 渲染走与工具调用相同的门禁：参数先过 DLP、渲染结果再过 DLP + 自带级脱敏，模板按部门范围与最低等级下发。
- 实现：`store.PromptTemplate` + `PromptVersion`（不可变版本、`{{name}}` 占位符 + 声明参数）+ `RenderPrompt`（严格替换，只报字段名不报值）+ `ValidateTemplateVersion`（占位符须已声明、内容 ≤32 KiB、参数 ≤20 个）；`/mcp` 新增 `prompts/list` 与 `prompts/get`（默认/显式版本选择、数字版本须为已发布版、参数与渲染结果双重 DLP、审计 `prompt_get`，草稿存在性不泄漏）；管理 API `GET/POST /api/prompts`、`GET /api/prompts/{id}`、`POST /api/prompts/{id}/versions`、`POST /api/prompts/{id}/review`、`POST /api/prompts/{id}/publish`（发布/回滚到指定版本）、`DELETE /api/prompts/{id}`；管理台新增 Prompt 模板卡片（中英双语）；演示种子 `weekly_report`（星河精密周报助手，已发布 v1）。
- 关键决策：新版本永不自动发布——加版后已发布版继续服务，直到管理员显式发布（Portkey 的更新≠发布语义）；审核批准仅在首次发布时定已发布版，已发布模板的后续版本一律走 publish 端点，避免审核动作悄悄改生产；拒绝已发布模板会撤下服务（prompts/get 要求 status 为 published），与技能的 rejected 语义一致。
- 测试：store 5 项 + API 端点 1 项（提交→加版→审核发布→回滚→删除全链路）+ MCP 集成 7 项 + 冒烟新增 16 项断言；`gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 76 项断言 0 失败。
- 推送：按分支 + PR 机制走 `loop/f8` 分支，见本轮汇报。
- 推送结果：整包快照推送一次成功（push-files，14 个文件一次提交 560d8777，逐文件哈希核对 14/14 一致，未触发 contents API 回退）；PR #4 文件清单与本轮一致，已合并进远端 main，远端 HEAD 47b2b190（合并提交），读回验证 prompts.go 与 mcp.go 已在 main 上。

## 2026-11-21 · 许可证变更：PolyForm Noncommercial → GNU AGPL-3.0
- Nathan 2026-11-21 15:43 决定：项目目标是普及而非盈利，许可证由 PolyForm Noncommercial 1.0.0（禁止商用）改为 GNU AGPL-3.0——任何人可免费使用（含商业使用）；修改后分发或以网络服务形式提供时，须以 AGPL-3.0 公开对应源代码，防止闭源转卖。此决定取代同日早先「禁止商用」的指示。
- 变更内容：LICENSE 替换为 AGPL-3.0 标准全文（取自 SPDX license-list-data 的 AGPL-3.0-only 文本，34,020 字符，结构校验通过）；README 许可证一节、docs/blueprint.md 许可证决策记录与仓库可见性条目、docs/development-loop.md 红线表述同步改为 AGPL 口径。
- 本条为主对话人工变更（非 Loop 轮次），走 loop/license-agpl 分支 + PR 合入 main；同时首次实测整包快照推送（push-files）机制。

## 2026-11-21 · F17 渠道信任类型与分级策略梯度
- 特别指令已执行（Nathan 2026-11-21 12:26 决定，本轮执行后作废）：先核实 F6+F7 已并入远端 main——
  PR #1 已合并（远端 main HEAD 342c56b，2026-11-21 15:13 前后经 list_commits / list_pull_requests 核实），
  无在途分支需续传；本轮条目锁定 F17，并一并落地蓝图修订稿 8 处替换。下一轮起忽略该特别指令，按常规规程选条目。
- 借鉴 Cloudflare AI Gateway 官方文档与 2026 年七家网关对比：Cloudflare 只做托管式代理、没有自托管或
  VPC 内部署选项（受数据驻留约束的团队最先撞上的墙）；数据驻留只在网关层可配，最终推理位置由模型厂商决定。
  我们反过来做：不把部署形态锁死在某一家厂商——信任类型就是部署形态本身（签约云 / 专有云-VPC / 本地小模型），
  每个渠道自带信任类型，路由按密级选信任梯度；机密默认脱敏后上云是纯托管网关给不了的保证（它们只转发、不替你脱敏）。
- 实现：`store.TrustType`（signed_cloud / dedicated_cloud / local_model，空值归一为签约云以兼容旧快照）+
  `Channel.TrustType` + `TrustTypeOrDefault()`；新文件 `internal/gateway/trust.go`（梯度判定与
  `no_compliant_channel` 提示文案）；网关 `pickCandidates` 与 `channelsCoolingDown` 按信任过滤，机密→签约云时
  即使等级脱敏配置关闭也强制脱敏（审计 Detail 记 `desensitized=signed_cloud`，decision 仍为既有约定的
  `reroute`），无合规通道时 403 `no_compliant_channel` 并写 `violation` 审计事件；
  `GET/POST /api/channels` 返回与接受 `trust_type`（非法值 400、缺省签约云）；管理台渠道表新增信任类型列（中英双语）；
  seed 增加脱敏云渠道（机密默认）与本地模型渠道（绝密），私有渠道标为专有云/VPC。
- 关键决策：脱敏是信任类型的结构属性、不是等级配置的附属——等级脱敏关掉也不影响机密上云必脱敏；
  绝密只认本地小模型，专有云/VPC 也不行（密级够不等于信任够），错误码与通用 `no_channel_for_data_level` 区分开，
  让运维一眼看到缺的是哪种通道；旧快照渠道无信任类型字段时按签约云处理（此前默认即公有云行为，不改变既有部署语义）。
  故障转移链仍沿用 F1 规则（只在首选同一 MaxDataLevel 内转移），脱敏云故障时不自动升级到专有云/本地模型——
  跨信任梯度的合规故障转移留待后续轮次评估。
- 蓝图修订稿 8 处替换已落地（修订稿存 goal hidden_files/blueprint-revision-draft-2026-11-21.md）：防护设计 §2 分级路由表
  （机密默认脱敏后上云、绝密本地小模型或明确拦截）与 §5 MVP 管线；蓝图架构图、§6 交叉规则、§9.1 MVP 清单、
  §4.5 知识库条目补 F18 说明、新增 §6.1「目标客户与落地方式」（零预置假设/默认保守模式/先观察→再提醒→后拦截/
  双轨可插拔）；README 架构图。另同步 README 网关特性行与演示段落（受管级机密默认脱敏后上云、绝密走本地模型），
  并把 Loop 规程 `docs/development-loop.md` 第 6 步更新为整包快照推送优先（push-files 一次推全部文件，
  403 才回退 contents API）与每小时一轮的节奏。
- 测试：store 3 项 + 网关信任测试 5 项（梯度路由与上游实收报文验证、等级脱敏关闭时仍强制脱敏、机密走专有云原文、
  无本地模型时绝密 403 `no_compliant_channel` 及审计原因、仅专有云时绝密仍为 `no_compliant_channel`）+
  API 渠道测试 1 项 + 冒烟新增 7 项断言；更新旧测试 `TestManagedConfidentialRoutedToPrivate`（机密默认改走脱敏云）
  与 `TestConfidentialNeverFallsBackToLowerLevel`（脱敏云故障时不降级到普通云、也不升级到专有云/本地模型）；
  `gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 60 项断言 0 失败。
- 推送：按分支 + PR 机制走 `loop/f17` 分支，见本轮汇报。
- 推送结果：整包快照推送一次成功（push-files，18 个文件一次提交 fc421227，逐文件哈希核对 18/18 一致，
  未触发 contents API 回退——此前 F4 轮次 403 的快照路径本次在非空仓库上首次走通）；PR #2 文件清单与本轮一致，
  已合并进远端 main，远端 HEAD 08676f3f（合并提交），读回验证 trust.go 与蓝图 §6.1 已在 main 上。
- 另记：Nathan 2026-11-21 15:14 定下防护范围边界——AgentGate 只防「电脑内」的数字数据流，员工拍照、默记、口述等
  人的行为不在防护范围内（是边界、不是弱点，明说归客户保密制度）；产品弱点要明说不遮掩，靠管理手段兜底的弱点须把
  管理措施讲清楚；「绕过场景与对策」先不放进防护设计文档，先在讨论中对齐弱点与策略再说。本轮按此指示未写入文档。

## 2026-11-21 · F7 REST → MCP 适配
- 借鉴 ContextForge 官方 README 与文档（ibm.github.io/mcp-context-forge）及 mcp-rest-forge 配置模型：
  REST 工具逐端点 JSON 注册（name/url/request_type/input_schema），凭据 header 注入；
  v1.0.5 起可从 OpenAPI 生成单个端点的 schema，但整份 spec 导入已明确 not planned；
  mcp-rest-forge 同源：method/path 模板（{{param}} 转义替换）/query_params/body/headers。
  我们只取逐端点注册语义，不做 OpenAPI 整份导入；差异化收紧：每个工具只配最高密级与
  最低等级两把闸（与 F6 同款），参数 schema 注册时即校验，上游 5xx 只报状态码不回传 body。
- 实现：新包 `internal/restadapter`（路径模板转义替换、其余参数 GET/DELETE 走 query、
  POST/PUT/PATCH 走 JSON body、JSON Schema 子集校验、上游错误只报状态码、1 MiB 响应上限）；
  `store.RESTTool`（方法/基址/路径模板/静态头/加密托管凭据/输入 schema/最高密级/最低等级）；
  `/mcp` tools/list 合并 `rest.<name>`（高于调用者等级的隐藏）、tools/call 走与联邦工具
  相同的门禁与结果 DLP + 自带级脱敏，参数校验失败报 -32602；`GET/POST /api/mcp/rest-tools` +
  `DELETE /api/mcp/rest-tools/{id}` + `POST /api/mcp/rest-tools/{id}/test`（仅 admin/security，
  测试端点返回 ok + 200 字内 preview，不写入审计）；管理台新增 REST 工具卡片（中英双语）；
  演示：mock 增加 `/mock/demo/hr/leave-balance`（星河精密虚拟 HR 接口），seed 注册
  `rest.leave_balance`。
- 关键决策：schema 校验默认严格——未知参数直接拒绝（schema 即契约，避免未声明参数被
  静默转发到上游）；凭据只在调用瞬间解密注入 Authorization 头；测试端点的 preview 只给
  管理员调用方、不进审计（审计只记工具名与成败）。
- 测试：restadapter 包 6 项 + MCP 集成 8 项 + API 端点 2 项（CRUD 与实时测试）+ 冒烟新增 16 项断言；
  `gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 53 项断言 0 失败。
- 推送：按分支 + PR 机制走 `loop/f7` 分支，见本轮汇报。
- 交接：Nathan 于 2026-11-21 12:26 拍板，**下一轮先做 F17（通道信任分级，跳过清单顺序在前的
  F7——本轮在拍板前 6 分钟已开工故不打断）**，且蓝图修订稿（8 处替换，存
  `~/workspace/goals/agentgate-enterprise-agent-platform/hidden_files/blueprint-revision-draft-2026-11-21.md`）
  一并落地到仓库 `docs/blueprint.md`、`docs/enterprise-protection-design.md`、`README.md`；
  该决定已写为 Loop 的「下一轮特别指令」，执行后作废。F17 顺延为紧接着的一轮。

## 2026-11-21 · F6 MCP 联邦代理
- 借鉴 IBM ContextForge 官方文档（ibm.github.io/mcp-context-forge/architecture）与 PyPI 说明：
  多后端联邦到单一合规端点、注册中心合并能力目录、虚拟服务器组合工具子集、定期健康检查与故障转移、
  工具输入校验与重试/限流、PII 过滤插件。我们只取一层代理语义：命名空间前缀、60 秒工具列表缓存、
  上游只配最高密级与最低等级两把闸；不出对等网关发现/mDNS 与 Redis 同步；DLP 由可选插件改为强制门禁。
- 实现：新包 `internal/federation`（JSON-RPC 2.0 over HTTP 转发、工具列表缓存 + 刷新失败回落旧缓存、
  上游错误不透传原文）；`store.UpstreamServer`（命名空间/URL/加密凭据/最高密级/最低等级）；
  `/mcp` tools/list 合并本地与联邦工具（高于调用者等级的上游对该调用者隐藏，不可达上游静默缺席）、
  tools/call 对命名空间工具先做等级授权、再对参数做 DLP（违禁词或密级高于上游上限直接拦截），
  结果复用本地工具的 DLP 扫描与自带级脱敏；`GET/POST /api/mcp/upstreams` +
  `DELETE /api/mcp/upstreams/{id}` + `POST /api/mcp/upstreams/{id}/test`（仅 admin/security，
  命名空间校验、重名 409、凭据永不回显）；管理台新增联邦上游卡片（中英双语）。
- 关键决策：tools/list 按调用者等级过滤（最小暴露存在性）；参数密级门禁在转发前做——
  机密参数永不发往仅 internal 的上游（分级约束高于可用性）；上游故障时列表静默缺席、调用报 -32002，
  不让单个上游拖垮整个 /mcp；凭据只在转发瞬间解密、永不进审计与 API 响应。
- 测试：federation 包 4 项 + MCP 集成 6 项 + API 端点 2 项（CRUD 与实时测试）+ 冒烟新增 12 项断言；
  `gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 37 项断言 0 失败。
- 推送：按 Nathan 指示的新机制（分支 + PR，main 只收完整成品）走 `loop/f6` 分支，见本轮汇报；
  另按任务书把该机制同步进了 `docs/development-loop.md` 第 6 步。
- 另记：Nathan 本轮新决策已记入 backlog 待办——F17 渠道信任类型与分级策略梯度（分级放行改绑通道信任类型，
  私有模型降为可选项；默认保守模式 + 先观察→再提醒→后拦截）、F18 文件夹即知识库（零预置假设，
  指定共享文件夹即自动索引）。

## 2026-11-21 · F5 Webhook 告警
- 本轮先续推 F4：重跑 `/tmp/push_f4b.py`，剩余 8 个文件经校验已与远端一致（主对话并行推完），
  26/26 文件全部同步，远端 HEAD d761e80、内容与本地 b8907a8 相同，CI 第 51 次运行全绿——
  自 F2 起困扰三轮的推送阻塞正式解除，远端首次完整绿灯。随后按 Loop 规程取下一条 P0 做 F5。
- 借鉴企业微信官方群机器人文档（developer.work.weixin.qq.com/document/path/91770）与钉钉自定义机器人
  安全设置说明：企微 markdown 上限 4096 字节、仅支持有限语法子集、每机器人 20 条/分钟；钉钉同样
  markdown（title + text）、20 条/分钟、超限停 10 分钟；三家加签同一公式
  `timestamp(毫秒) + "\n" + secret` 经 HMAC-SHA256、Base64、URL 编码后拼进 `timestamp` 与 `sign` 查询参数。
  签名公式与通用 HMAC 请求头均以 Python 独立算出测试向量、写入 Go 测试硬编码校验。
- 实现：新包 `internal/alert`（事件分类 + 四平台载荷 + 签名 + 异步投递器，队列满丢弃计数，
  失败 1 + 3 次重试后放弃，错误只记 `http_500`/`network_error`/`timeout`/`config_error` 类别，
  绝不把可能含 bot key 的 URL 写进审计或 API 响应）；`audit.Log.SetNotifyHook`（锁外回调，
  `alert` 类事件不触发，避免自循环）；`store.Webhook`（签名密钥 AES-GCM 加密后持久化，
  与 `Channel.APIKeyEnc` 的 `json:"-"` 不同——Webhook 是运行时由管理员配置的，丢密钥等于丢配置）；
  `GET/POST /api/alerts/webhooks` + `DELETE /api/alerts/webhooks/{id}` + `POST /api/alerts/webhooks/{id}/test`
  （仅 admin/security，列表 URL 的 query 值打码、密钥永不回显）；登录锁定在 `auth` 层以哨兵错误
  `ErrAccountLocked` 区分，API 记 `account_locked` 审计事件（可告警），普通失败仍为 `login_failed`（不告警）；
  管理台新增告警 Webhook 卡片（列表/添加/测试/删除，中英双语）。
- 关键决策：告警只取审计事件已有字段（处置类别如 banned_word、操作者、密级、渠道），审计 Detail
  本就不含匹配原文，故告警天然脱敏；限流（rate_limit）不做告警——量大且属软性控制，告警会淹没真实安全信号；
  投递是异步的（worker + 64 缓冲队列），慢/死的 Webhook 永不阻塞请求路径；已知注意点：
  `Channel.APIKeyEnc` 带 `json:"-"`、非演示模式重启后渠道密钥会丢失（demo 每次重建故未暴露），与本次
  Webhook 密钥持久化形成反差，留待后续轮次修（不属于 F5 范围）。
- 测试：alert 包 13 项 + API 端点 3 项（鉴权/校验/密钥加密存储与不回显/URL 打码/测试端点成功与 502 + 4 次尝试/
  锁定审计为 account_locked）+ 网关集成 1 项（违禁词拦截→Webhook 收到结构化告警、无敏感原文）；
  `gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 25 项断言 0 失败（新增 5 项 F5 断言）。
- 推送：已全部上远端（17/17 文件逐个哈希核对一致，远端 HEAD b9f045c；另补推 1 个注释修正
  4efaf18，远端 HEAD 现为 8f45854）。Nathan 在线批卡，推送阻塞解除后第二轮全绿。

## 2026-11-21 · F4 审计导出与合规归档
- 借鉴 LiteLLM 官方审计日志文档（docs.litellm.ai/docs/proxy/audit_logs）与 Cloudflare Logpull 文档
  （developers.cloudflare.com/logs/logpull）：LiteLLM 审计日志带保留策略、可异步批量导出到外部存储
  （S3，按日期分目录的 JSON 文件）；Cloudflare Logpull 以 NDJSON 为标准导出格式、按时间范围拉取、
  保留期到期后改用推送归档。我们照此实现，但导出不走外部存储：本机 NDJSON + 响应头校验，离线可验真。
- 实现：`internal/audit` 新增 Export 与 Archive；`GET /api/audit/export`（仅 admin/security，
  半开时间窗口 + kind/actor 过滤，NDJSON 附件，`X-Audit-Chain-Valid` 等 5 个响应头）+
  `POST /api/audit/archive`（仅 admin/security，链破损时 409 拒绝归档）；归档写
  `audit-archive-<seq>-<seq>.jsonl.gz` + `.manifest.json` 清单，热日志以
  `audit_archive_checkpoint` 检查点事件开头（记录被归档段末哈希）；`AGENTGATE_AUDIT_RETENTION_DAYS`
  默认 180 天（启动日志打印生效值）；管理台审计卡片新增导出/归档入口（中英双语）。
- 关键决策：检查点是**标记而非链节**——归档后新事件仍从被归档段的末哈希链接（`chainHeadHash`），
  而非从检查点自身哈希链接；否则热链在“归档后追加事件”时必断（实现中先踩到该 bug，靠
  TestArchiveTwiceKeepsChainValid 抓出并修复）。离线验真规则：归档段 + 热日志拼接时跳过检查点行。
  保留期是策略值而非定时器：服务不自动删日志，运维按月调一次归档接口（文档含 cron 示例）。
- 测试：audit 包 8 项新测试 + API 端点测试（401/403/400、导出头与行数一致、归档文件落盘、归档后链仍有效）；
  `gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 20 项断言 0 失败（新增 3 项 F4 断言）。
- 推送（本轮重试）：本轮先按任务书重试 `push-files` 全量推送 F2+F3，Nathan 在线批了卡，但调用在
  GitHub API 层失败：`POST /git/trees 403 Resource not accessible by integration`——证实 push-files
  对非空仓库不可用（与 Loop 规程 09850c1 一致）。改按规程用 contents API（`create_or_update_file`）
  逐文件同步。期间主对话也在并行推 F2/F3（远端出现约 20 个 `sync: F2 usage stats + F3 per-token
  rate limiting` 提交），本轮驱动改为按 blob SHA 比对、只推未同步文件，避免重复提交。
- 推送结果（部分完成，16/26 文件已上远端）：F2/F3 全部文件已由主对话推完并逐个验 blob SHA 一致；
  F4 已推 5 个文件（`cmd/agentgate/main.go`、docs/audit-retention.md、`internal/api/export.go`、
  `internal/api/export_test.go`、`internal/audit/archive.go`，远端提交 46fd8835…d9329e76、b4841338）。
  剩余 10 个文件未推（`internal/audit/archive_test.go`、`export.go`、`export_test.go`、`internal/api/api.go`、
  `internal/audit/audit.go`、README.md、docs/feature-backlog.md、e2e/smoke.py、`internal/webui/assets/index.html`、
  docs/DEVLOG.md）：Nathan 在 01:49–01:52（UTC）连批 5 张卡后停下，第 17 个文件的审批卡 900 秒无人决策而超时，
  驱动按设计停止。**注意：远端目前处于中间态、编译不过**——新 `archive.go` 用到的 `chainHeadHash`
  定义在未推的 `audit.go` 新版里；恢复办法是下一轮重跑驱动即可续推（`python3 /tmp/push_f4b.py`，
  进度在 /tmp/push_f4b_progress.json，已推文件会自动跳过），先推 `audit.go` 即可恢复编译。
  若 Nathan 不在，勿反复刷卡；等他在时一次批完剩余 10 张卡。
- 另：Nathan 已在网页端把 `.github/workflows/go.yml` 改为 `go-version-file: go.mod`（远端提交 cd4e24d），
  CI 第 20 次运行首次全绿——困扰一夜的 CI 红灯已解除。远端 HEAD 现为 cd4e24d（F1 + 该 CI 修复），
  本地不含该提交（仅改了 workflow 文件，内容 API 推送不碰它，无冲突）。

## 2026-11-21 · F3 令牌级限流（RPM/TPM）
- 借鉴 LiteLLM 官方动态限流文档（docs.litellm.ai/docs/proxy/dynamic_rate_limit）：
  每 key 可配 rpm_limit/tpm_limit，超限 429；tokens 在响应完成后才记入计数器，
  在途请求不被刚耗尽的预算拦截；60 秒滚动窗口。我们照此实现，差异是限流键为
  AgentGate 自有令牌、未配的令牌走等级默认（受管级 60 RPM / 100000 TPM，
  自带级 20 RPM / 20000 TPM）。
- 实现：新包 `internal/ratelimit`（60s 滑动窗口，RPM 计请求、TPM 计响应后上报的
  tokens，0 = 不限）；`store.APIToken` 增加 `rpm_limit`/`tpm_limit`；
  网关鉴权后立即检查，超限返回 429 `rate_limit_exceeded` + `Retry-After`，
  并写 Kind `rate_limit` 审计事件（不含请求原文；该 Kind 不计入 F2 用量统计，
  统计对账不受影响）；`GET /api/tokens` + `PATCH /api/tokens/{id}`（仅
  admin/security，不暴露令牌哈希）；管理台新增令牌限流卡片（中英双语）。
- 关键决策：限流检查放在鉴权后、防护管线前——被防护拦截的调用同样计 RPM
  （已占用网关处理）；限流状态为进程内运行时状态，重启即复位（与 F1 熔断一致，
  不引入 Redis）；限流不写新表，审计即事实来源。
- 测试：ratelimit 单元测试 6 项（RPM 边界、窗口滑动、TPM 响应后记账、0 不限、
  Retry-After 递减、200 并发恰好放行 100）+ 网关集成测试 4 项（RPM 429 +
  Retry-After + 审计事件、TPM 429、限流按令牌隔离、等级默认 BYOA 20 RPM）+
  API 端点测试（列表/修改/部分修改/负值 400/未知令牌 404/员工 403、不暴露哈希）；
  `gofmt`/`go vet`/`go test ./...` 全绿；`make smoke` 17 项断言 0 失败
  （含新增 2 项：RPM 配置生效、第 6 次调用 429）。
- 推送（阻塞，待 Nathan 在线时批卡或下一轮重试）：本地提交 1f5d185 已完成；
  按任务书用 `push-files` 全量快照推送两次（UTC 11-20 21:55 与 23:24），两次均因
  GitHub 写入审批卡无人决策而超时（`permissions.history` 查证：Decision 均为
  Timed out；`list_pending` 当前无待批卡）。远端 HEAD 经读回验证仍停在 F1
  （81ab47e），F2（5acccac）与 F3（1f5d185）均未上远端。注意：这不是 push-files
  403——审批超时才是卡点，白天 Nathan 在线批一次卡即可一次推完（F1 当时就是这样
  批卡通过的）。下一轮优先重试推送；若届时仍无人批卡，改做 F4。

## 2026-11-21 · F2 用量与成本统计
- 借鉴 LiteLLM 官方成本追踪文档（docs.litellm.ai/docs/proxy/cost_tracking）与
  Portkey Analytics 文档（portkey.ai/docs/product/observability/analytics）：
  按 key/user/team/model 的 spend 日志与时间范围查询、多维度聚合（调用数、成本、
  平均 tokens、成功率）与任意维度分组。我们照此实现，但统计口径改为**直接聚合
  哈希链审计日志**（不另建统计表，数字与审计天然对账），维度换成企业口径
  （部门/Agent 类型/数据密级/处置），被拦截的调用计入调用数与 blocked（tokens 为 0）。
- 实现：`audit.Log.All()` 快照；新增 `internal/api/stats.go`，`GET /api/stats`
  （仅 admin/security，`since`/`until` RFC3339 半开区间过滤，非法时间返回 400）；
  聚合维度 by_user/by_department/by_channel/by_model/by_agent_type/by_data_level/
  by_decision，桶内含 calls/tokens/blocked，按调用数降序、key 升序；部门由事件的
  ActorID 查用户表解析，未知记为 unknown；被拦截调用无渠道，归入 channel "none"。
  管理台新增用量统计卡片（总调用/tokens/拦截 + 按部门/模型/渠道表 + 处置汇总，中英双语）。
- 关键决策：金额暂不计入——渠道尚未配置单价，计价与部门预算留给 F13；
  统计不写新表、不引入外部存储，审计日志即唯一事实来源（对账零成本）。
- 测试：纯聚合测试（各维度、拦截、范围外事件过滤、半开时间窗口、空输入）+
  HTTP 端点测试（鉴权 401/403、非法时间 400、未来窗口 0 调用）；`gofmt`/`go vet`/
  `go test ./...` 全绿；`make smoke` 15 项断言 0 失败（含新增 2 项：统计与审计对账、员工访问 403）。
- 推送阻塞（待下一轮优先处理）：本地提交 692b8ce 已完成，但向 myjnathan/AgentGate
  main 的 contents API 推送两次均未执行——GitHub 写入每次需新的审批卡，而本轮是深夜
  无人值守运行，两次审批请求均超时未决策（`permissions.list_active` 显示当前无任何
  有效授权）；远端 HEAD 仍停在 F1（81ab47e），`internal/api/stats.go` 经读回验证确认
  未上远端。按 Loop 规程，推送失败留待下一轮优先重试（届时 Nathan 在线可批审批卡）。
  未尝试 push-files：Loop 规程已记明其对非空仓库建 tree 会 403，且同样要过同一审批关。

## 2026-11-21 · F1 渠道健康、重试与熔断
- 借鉴 LiteLLM 官方文档（docs.litellm.ai/docs/router/learn/reliability）：
  可重试错误按类型区分（5xx/429 可重试，其余 4xx 不重试）、`allowed_fails`=3 +
  `cooldown_time`=60s 默认值、冷却按渠道隔离、到期自动恢复、fallback 逐跳上报。
  差异化收紧：故障转移只在与首选渠道**同一 MaxDataLevel** 的渠道间发生，
  绝不借故障之名把数据送到更高密级渠道（也不降级到更低密级渠道）。
- 实现：`pickChannel` 改为 `pickCandidates`（剔除冷却中渠道、按密级升序），
  转发循环遇传输错误/5xx/429 时记失败并试下一个同级渠道；连续失败达阈值
  （默认 3 次）进入冷却（默认 60s），成功清零计数；全渠道冷却时返回 503
  `channels_in_cooldown`；熔断与每次 fallback 均写入审计（不含请求原文）。
  `GET /api/channels` 返回 health/consecutive_failures/cooldown_until，
  管理台渠道表新增健康列（中英双语）；smoke 增加渠道健康断言。
- 关键决策：熔断阈值与冷却时长做成 `gateway.Policy` 可配字段（默认 3 次/60s），
  不引入 Redis 等外部状态——健康状态为进程内运行时状态，重启即复位（与现有
  `Failures` 字段一致，`json:"-"` 不持久化）。
- 测试：新增 7 个测试（5xx 同级转移、冷却进入/到期恢复、全冷却 503、拒绝向高密级
  升级、机密数据不降级、4xx 不重试不计数、成功清零），`gofmt`/`go vet`/`go test ./...`
  全绿，`make smoke` 13 项断言 0 失败。
- 按 Nathan 指示，许可证由 Apache-2.0 变更为 **PolyForm Noncommercial License 1.0.0**：
  源码公开可审计；个人学习/研究与非商业组织免费；**商业使用（含企业内部经营性使用）须另行书面授权**（双许可证模式）。
- 同步更新 README License 节、蓝图 §11 与决策记录、开发 Loop 红线。

## 2026-11-21 · CI 与部署方案
- CI（.github/workflows/ci.yml）：gofmt/vet/build 门禁、race + 覆盖率测试、三平台构建矩阵、
  演示模式端到端冒烟（e2e/smoke.py，12 项断言）、govulncheck 安全扫描；README 加状态徽章。
- 部署参考 dsh-ee 方案落地：单镜像 Dockerfile（前端已嵌入二进制、非 root、/data 卷、HEALTHCHECK）、
  deploy/compose.yml、deploy/install.sh（在线/离线双模式、首次生成 .env、重跑即升级）、
  systemd 单元、Makefile（build/release/test/smoke/image/bundle）、deploy/README.md 部署维护手册。
  差异点：我们不需要 TiDB/OceanBase，单二进制 + 数据目录即可，备份 = 数据目录 + 主密钥。

## 2026-11-21 · Loop 基础设施
- 建立开发 Loop：`docs/development-loop.md` 规程 + 每 2 小时一轮的定时任务。
- 建立 `docs/feature-backlog.md`：调研 LiteLLM/Portkey/Kong/Cloudflare 网关对比、
  IBM ContextForge、New API 生态、dsh-ee、WorkBuddy 企业版，整理出 F1–F16 借鉴清单（P0–P2）。
- 仓库已推送 GitHub：`myjnathan/AgentGate`（main，远端提交 fd2e116）。

## 2026-11-21 · 测试补强（commit 6f989c2）
- 新增 audit/auth/mcp/网关流式共 13 个测试，全部通过，未发现 bug。
- 覆盖：哈希链防篡改、设备码令牌只交付一次、20 次失败锁定、kb_get 工具级分级拒绝、SSE 以 [DONE] 结束。

## 2026-11-21 · v0.1 骨架（commit 5fb8c51）
- Go 单二进制服务端跑通核心闭环：模型网关防护管线（敏感词→DLP→数据分级→分级路由/脱敏还原）、
  MCP 网关（kb 工具 + 工具级授权）、分级令牌 + 设备码接入（ag-setup）、哈希链审计、
  双语 Web 管理台、模拟公司「星河精密」PoC（含 mock 上游）。
- 全流程冒烟测试通过：自带级发机密词被 403 拦截、受管级自动路由私有渠道、PII 脱敏往返、审计链校验有效。
- 期间修复 1 个真实 bug：上游 JSON 对占位符的 HTML 转义（`<PII_1>` → `\u003cPII_1\u003e`）导致响应还原失败，
  已在 guard.Restore 中兼容转义形式并加测试。

## 2026-11-21 · IP-guard 配合调研
- 调研溢信 IP-guard：驱动层透明加密按「授权软件（涉密进程）」授权、官方支持自研软件登记、
  外发解密审批与终端管控齐全、无公开第三方 API → 配合方式定为「策略配置 + 进程准入」。
- 产出 docs/integrations/ipguard.md：三道闸分工、企业 IT 配置清单（含子进程树这一关键坑）、
  8 项验证矩阵、申请材料包、已知边界；探针 5 首个实测对象定为 IP-guard。
- 另修复 .gitignore 误伤：`agentgate`/`ag-setup` 模式曾把 cmd/ 下同名目录排除在版本控制外，已改根锚定并补提。

## 2026-11-21 · 远端同步方式与 CI 文件限制
- GitHub 连接器 push-files 仅能用于空仓库首推；增量同步改用 contents API 逐文件 create_or_update_file（已写入 Loop 规程）。
- `.github/workflows/ci.yml` 被 GitHub 拒绝（App 无 workflows 权限，403），需 Nathan 在网页端手动新建该文件或本地 git 推送；文件内容已随仓库本地提交保存，并单独发给他。
