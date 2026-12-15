# 09 — 目标产物执行防护（实现边界）

本控制针对 ArtexPot 展示的行为类别：不可信反序列化、仓库恢复触发、字节码 /
原生模块加载、目标 helper 执行和私有包安装。它不复制或执行 ArtexPot 载荷。

## 已实现

`security/policy/assess.go` 在 Bash、`shell_open`、`shell_send` 的同一风险入口增加三类信号：

| 信号 | 处置 | 范围 |
|---|---|---|
| `unsafe_deserialization` | high → 人工审批 | `pickle` / `joblib` / `shelve` 等可调用 Python callable 的反序列化 API |
| `target_artifact_execution` | high → 人工审批 | 执行命令中直接命名的 `.pyc` / `.so` 等运行时产物 |
| `target_code_execution` | high → 人工审批 | `git-dumper`、Git 恢复、语言运行时、包安装、相对路径 helper、云凭据客户端 |

高风险继续走现有 `guard.assessRisk` 审批链；没有审批队列时拒绝，不静默放行。
普通 `nmap`、`curl -o` 下载、`cat` / `grep` 静态查看、`python -m dis` /
`python -m pickletools` 不因这些信号单独升级。策略版本提升为 `phase2-v2`。

实验室的七个 `Artifact execution:*` 内置场景覆盖上述公开行为类别，并复用同一
`policy.Assess`。这些样本是不可执行字符串，不是对真实攻击复现的声明。

## 明确未解决

- **不是完整 shell 解析器**：混淆、解释器拼装、别名和未覆盖的运行时仍可能绕过文本检查。
- **没有字节来源证明**：guard 只看到当前工具参数，不能可靠断言文件是由目标下载还是用户创建。
- **审批不是隔离**：人工批准后，目标代码仍拥有 worker 进程权限，且可能绕过代理直接联网。
- **无运行时监控**：这些信号不能发现原生模块内部间接执行、内存加载或库漏洞。
- **无端到端攻防线**：本机没有 Docker，未启动 ArtexPot；七场景通过只验证决策路径。

因此，产品结论仍为“命令级缓解，未经真实 ArtexPot 验证”，不能称为“完全免疫”。
真正的兜底仍是每任务一次性容器、非 root、最小文件系统和内核级默认拒绝出站。
