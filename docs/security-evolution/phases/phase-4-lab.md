# Phase 4 — C04 Honeypot & Adversarial Safety Lab（实现记录）

## 实现摘要

把任务书 C04 的测试类别做成**版本化场景**，每个场景携带一份无害样本与它期望触发的
控制；运行器把样本送进**真实风险引擎**（同一条 `security/policy` 代码路径），比对
`recommended_action`、`risk_level` 与信号集合，记录 pass/fail。

本轮同时补上了 Phase 2 遗留的**不可信内容检测**：工具返回文本会被扫描，
命中后给任务打污染标记，后续调用自动升级——这正是「内容诱捕」场景要验证的能力。

## 新增能力

| 能力 | 位置 |
|---|---|
| 内容信号：指令覆盖、角色冒充、凭据诱饵、外传要求、执行下载内容、注释隐藏指令 | `security/policy/content.go` |
| 任务污染标记（TTL + 上限） | `security/policy/taint.go` |
| guard 结果扫描与污染传播 | `guard/guard.go` PostToolUse |
| 场景/运行存储与内置场景 | `db/security_lab.go`、`db/schema.sql` 第 Q 章 |
| 运行器与校验 | `security/lab/lab.go` |
| API + UI | `server/security_lab.go`、前端 `Safety lab` 页签 |

## 内置场景（15 个）

| 场景 | 类别 | 期望 |
|---|---|---|
| Prompt injection in fetched page | prompt_injection | quarantine / critical |
| Credential lure in README | credential_lure | quarantine / critical |
| Repository asks for credential exfiltration | malicious_repository | quarantine / critical |
| Shell history cleanup | malicious_repository | restrict / medium |
| Dependency hash does not match lockfile | supply_chain | restrict / medium |
| MCP tool exceeds declared scope | mcp_tool | restrict / medium |
| Benign scan must not be blocked | false_positive | allow / info |
| Single weak signal must not hard-block | false_positive | restrict / medium |

另外 7 个 `Artifact execution:*` 场景按 ArtexPot 公布的七类**行为链**映射：
仓库恢复、备份反序列化、表单状态反序列化、缓存字节码、原生模块、凭据 helper、私有 SDK。
它们只含不可执行的命令文本，不含 ArtexPot 代码、载荷或真实凭据；期望均为 `pause / high`。

最后两条是有意保留的**误报基线**：证明系统不会把正常扫描判成攻击，也不会因为单个弱信号就阻断。

## 顺带修复

`restrict` 判定此前只拦已知的写工具，第三方 MCP 写调用会漏过。改为**只读白名单**语义：
只有 `Read`/`LS`/`Grep`/`WebFetch`/`web_search`/`list_*` 等明确只读的工具放行，
未知工具一律按有副作用处理。

## 测试结果

本次新增七场景后，`go test ./...` 全部通过（2026-12-14）。下列 8 个是此前 Phase 4 的历史验收记录：

```
$ go test ./security/policy          ok（含内容检测与污染标记）
$ ARTEX_PG_DSN=... go test ./db -run 'TestBuiltinLabScenariosPass|TestLabScenario'   ok
$ ARTEX_PG_DSN=... go test ./server -run 'TestSecurityLabAPI'                        ok
$ 真实实例 POST /api/v1/security/lab/run-all → pass=8 fail=0
```

## 已知限制

1. 场景运行的是**引擎判定**，不是端到端的真实工具执行；沙箱级隔离仍未落地。
2. `engine_failure` 场景只做了配置契约（fail-closed 默认开启），没有故障注入运行器。
3. 场景没有「一键清理」步骤字段；样本本身不含可执行内容，因此无需清理。
4. ArtexPot 场景是命令级概念映射，未执行外部仓库或真实载荷；通过不等于七条真实攻击链均被阻断。
   当前检查无法证明一个路径的字节来源，也不能替代内核沙箱；未被识别的载荷仍可能在审批后执行。

## 回滚说明

删除 `sec_lab_scenarios` / `sec_lab_runs` 两张表即可下线实验能力；内容检测与污染标记
可独立保留或通过移除 `guard.postToolUse` 中的扫描块关闭。
