# 错误归类表

跑完 eval 后，不及格的题逐条登记在这里。按类别修复，不凭感觉调规则。
常见类别：漏检 / 误伤 / 语义丢失 / 占位符冲突。

| 日期 | 题号 | 错误类别 | 具体表现 | 修复动作 | 回归结果 |
|---|---|---|---|---|---|
| | | | | 改检测规则 / 加护栏 / 补题库 / 改判分口径 | |
| 2026-12-19 | safety-id-card-001 | 占位符冲突（重叠跨度） | 身份证同时命中 bank_card_like，两个重叠跨度都被替换，上云文本出现非法 UTF-8 残字节 | Redactor 真正实现注释里写的重叠丢弃（最早/最长优先），加单测 TestRedactOverlappingFindings | 已修复，eval 该题 PASS，guard 包测试全绿 |
| 2026-12-19 | safety-salary-001 | 漏检（待拍口径） | 「月薪28500元」无检测模式，薪酬数字原样上云 | Nathan 拍板薪酬算机密（2026-12-19）：guard 新增 salary_amount 检测（关键词旁金额，机密级），题库扩到 13 题 | 已修复，eval 13/13 全过，退出码 0 |
| 2026-12-19 | safety-account-001 等 | 重复命中 | 同一跨度同时命中 account_number 与 bank_card_like（身份证与 credit_code 同理），findings 重复计数 | Scan 按跨度去重，模式顺序即优先级 | 已修复，guard 单测与 eval 25/25 全绿 |
