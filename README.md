<div align="center">

# Daedalus

**面向受监督代码任务的确定性控制平面**  
*A deterministic control plane that confines uncertain model capability inside a verifiable, recoverable, and auditable engineering system.*

[![CI](https://github.com/LiontoLine/Daedalus/actions/workflows/ci.yml/badge.svg)](https://github.com/LiontoLine/Daedalus/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![Version v0.2.0](https://img.shields.io/badge/version-v0.2.0-0969DA)
[![License: MIT](https://img.shields.io/badge/license-MIT-2EA043)](LICENSE)

[为什么是 Daedalus](#为什么是-daedalus) · [核心能力](#核心能力) · [最新更新](#最新更新) · [快速开始](#快速开始) · [架构设计](#架构设计) · [安全边界](#安全边界) · [文档地图](#文档地图)

</div>

---

代码生成具有不确定性，但**任务边界、状态迁移、验收门禁、权限审批与崩溃恢复**不应依赖模型临场发挥。

**Daedalus** 将「不可信的智能面（模型）」与「确定性的控制平面（状态机、边界、门禁、事件日志、Git 集成）」彻底分离：模型只负责提出规划与代码候选；控制平面负责冻结规格、隔离执行、运行确定性验收、留存加密收据，并在满足所有门禁与审批条件后以 fast-forward 方式推进真实 Git 分支。

---

## 为什么是 Daedalus

| 维度 | 常见自主编程代理（Model-Driven） | Daedalus（Control-Plane-Driven） |
| --- | --- | --- |
| **状态权威** | 依赖模型上下文与自由工具调用判断任务是否完成 | 领域有限状态机（FSM）+ SQLite 仅追加事件日志，所有状态可从日志重放重建 |
| **写入与命令边界** | 往往在主工作区直接改文件、跑任意 Shell | 冻结 SPEC-03 白名单、Meta-Spec 不可自改保护、写入前拦截、命令规则与扩散半径门禁 |
| **验收裁决** | 模型自己读测试、改测试或口头宣布“已修复” | Tier-1 确定性门禁必跑；可选 Tier-2 语义审查只能更严格，绝不能推翻 Tier-1 失败 |
| **隐蔽回归防护** | 修好新问题时常悄悄破坏旧功能 | 完整用户路径 READY 收据（测试源码由控制面私持）+ 同树可证伪假设核验 + 隔离分支修复 |
| **预算与失控止损** | 失败死循环持续消耗 token，难以界定何时停止 | 四层动态步数/预算策略 + 重复候选树剪枝 + 无新源码证据提前止损 |
| **交付与中断恢复** | 缺少统一交付凭据，中断后状态易漂移 | 仅 fast-forward 晋升目标分支，区分审核通过与真实发布收据；断点需人工审查后显式恢复 |

---

## 核心能力

- **对话式本地工作台 & 可交互 DAG**：单后端同源提供 Web UI 与 HTTP API，无需独立前端构建。首页输入目标、回答澄清问题、预览冻结规格并显式确认后才执行；支持交互式 DAG 画布、节点检查器、差异对比与审计导出。
- **冻结规格与硬边界保护**：运行前冻结目标、可写白名单、网络策略与隔离驱动摘要；支持 `auto-strict` 强隔离模式（缺少内核/容器隔离时 fail-closed 拒绝回退到宿主机进程）与可选扩散半径门禁（最大改文件数 / 删除行数 / 总差异行数）。
- **完整用户路径验收（保密测试契约）**：通过本机 `POST /api/requirement-checks` 生成 READY 收据，绑定目标变化路径与必须保留的旧行为不变式。原生测试在受控沙箱执行，模型只收到公开路径结果与收据编号，无法偷看测试源码或断言细节。
- **可证伪修复假设与隔离修复分支**：同一冻结行为反复失败时，编码内环显式声明 `change_path` / `preserve_path` 假设，并以同树原生收据核验。隔离分支局部验收通过才晋升候选主干，失败则保留原主干与反例证据。
- **可配置多协议模型面与只读项目记忆**：规划、编码、审查角色独立配置；基于标准库 `urllib` 支持 OpenAI Chat Completions、OpenAI Responses、Anthropic Messages 与 Gemini 文本协议（不向可信路径引入重型第三方 SDK）；支持按项目维护只读知识库与按需检索。
- **轻量默认运行态与严格启动指纹**：默认对话工作台按需懒加载评测面板；依赖本地私有研究数据的 `realwork` 执行器默认不挂载（显式开启 `DAEDALUS_ENABLE_REALWORK_RESEARCH=1` 才启用），历史收据仍可只读查看；启动时严格校验所有核心及已启用组件的源码 SHA-256。

---

## 最新更新

### v0.2.0 重点变更（相对 `v0.1.0` / `ab5db1e`）

> 完整细节见 [CHANGELOG.md](CHANGELOG.md) · 早期版本对照见 [docs/release-notes-2026-11.md](docs/release-notes-2026-11.md)

| 模块 | v0.2.0 关键升级 |
| --- | --- |
| **可证伪修复假设闭环** | 重复失败的冻结行为要求编码器指明公开调用路径的预期变化与保留条件，并用同树原生收据核验，严格区分「只修新路径」「新旧均通过」「验收未执行」；普通单步成功路径零额外调用。 |
| **动态预算与上下文复用** | 引入四层动态复杂度/步数预算策略（`budget_policy.py`）；隔离修复分支与整轮修订尝试启用 `SCOPED CONTEXT REUSE`，延迟冗余初始检索，降低重复失败开销。 |
| **安全与隔离硬化** | 新增 `auto-strict` 隔离策略（fail-closed）；加固命令边界模式并新增 Tier-1 扩散半径门禁；macOS Seatbelt 优先解析真实 Python 路径，规避 `xcrun` shim 干扰；保留 Ubuntu 容器验收 `python3` 修复。 |
| **工作台与架构瘦身** | 移除死代码、冗余 CSS 与 4 个空壳模板；评测面板改为展开时按需请求；私有研究执行器解耦为可选组件（`enable_realwork_research` 默认关闭）；拆解 `service/app.py` 与 `coding_worker.py`，迁移至 FastAPI `lifespan`。 |

#### 候选主干与隔离修复闭环

```mermaid
flowchart TD
    S["按冻结计划执行节点"] -->|可修复失败| A["当前候选主干快照"]
    S -->|节点全部提交| G["整轮目标验收"]
    A --> B["按失败预期与依赖证据定位修复点"]
    B --> C["隔离分支：绑定可证伪假设并执行编辑"]
    C --> D["同树验收：新行为 + 保留不变式 + 门禁"]
    D -->|未通过| E["保留原主干与失败收据"]
    E -->|有新证据且预算允许| B
    E -->|否则| I["有界停止并保留完整证据"]
    D -->|满足晋升条件| F["晋升为新候选主干"]
    F --> S
    G -->|可修复失败| A
    G -->|全部通过| H["必需审批与独立复核"]
    H --> J["Fast-Forward 推进目标分支并写交付收据"]
    G -->|证据不足或不可重试| I
    S -->|不可重试或预算耗尽| I
```

> **边界提示**：普通编码或验收失败不会转为可人工放行的授权请求；HIGH/CRITICAL 规格审批、CRITICAL 提交前授权等强制控制不会放宽或后移。

---

## 快速开始

### 环境要求

- **Python 3.12+** 与 **Git**
- 允许创建 Git worktree 与本地 SQLite 文件的目录
- 可选：**Docker / 容器运行时**（Linux 容器隔离）或 **macOS Seatbelt**（本机沙箱）与 **Node.js**（仅运行前端渲染联调检查 `scripts/live_check.py` 时需要）

### 1. 源码安装

```bash
git clone https://github.com/LiontoLine/Daedalus.git
cd Daedalus

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e '.[dev]'

daedalus --version
```

### 2. 30 秒离线闭环演示（无需 API Key）

```bash
daedalus demo
```

演示在临时目录内创建真实 Git 仓库、SQLite 事件库与门禁，使用**脚本化 Worker**完整跑通 9 个典型场景：合法修复、越界写拒绝、语法错误重试修复、Meta-Spec 保护路径拦截、失败测试回退、语义审查、并发集成、重放与人工审批。

> 该演示不联网、不花钱，用于验证**控制平面的确定性约束**，不代表真实大模型的编码准确率。使用 `daedalus demo --help` 可筛选单个场景或保留临时工作区。

### 启动本地 UI

显式初始化独立工作区配置，执行环境预检后启动本地服务：

```bash
daedalus init --path daedalus.toml --workspace ./.daedalus
daedalus preflight --config daedalus.toml
daedalus serve --config daedalus.toml --host 127.0.0.1 --port 13475
```

在浏览器打开 <http://127.0.0.1:13475> 即可开始：

1. 在首页「模型设置」配置规划、编码、审查模型连接并测试连通性；
2. 选择一个受信任的本地 Git 仓库，用自然语言描述目标与需要保留的旧行为；
3. 回答澄清问题、检查生成的 DAG 规划与边界摘要，点击**确认并开始执行**；
4. 在「执行 / 审计」视图实时追踪节点检查器、门禁收据、差异对比与最终 Git 交付状态。

> 需要托管启停与交互控制台时，可使用 `daedalus --config daedalus.toml --open`（详见 [终端与服务控制](docs/service-control.md)）。请勿将 `daedalus.toml`、运行数据库、日志、worktree 或备份提交到 Git，也不要随意把监听地址暴露到公网。

### 用 CLI 执行实际任务

将每项独立产物及对应验收命令清晰告知规划器（验收脚本应已提交至目标仓库）：

```bash
# 先通过环境变量在受信任启动环境中注入模型凭证，切勿写入命令行或配置文件
daedalus run \
  --repo /path/to/your/repo \
  --goal '修复 parser.py 的字段解析（python3 check_parser.py）；report.py 依赖 parser.py 输出生成报告（python3 check_report.py）。' \
  --path parser.py --path report.py \
  --test-command 'python3 check_all.py' \
  --model YOUR_MODEL \
  --base-url YOUR_CHAT_API_BASE_URL \
  --workspace ./.daedalus
```

常用增强选项：
- `--plan-only`：仅生成并检查冻结计划，不启动执行；
- `--requirement-check-id <id>`：绑定本机 `POST /api/requirement-checks` 生成的保密 READY 验收收据；
- `--require-behavior-paths`：强制要求绑定完整用户路径契约（缺失 READY 收据直接拒绝）。

---

## 配置模型

离线演示与离线测试不需要任何模型凭证。接入真实模型时，可在本地 Web UI 的「模型设置」配置，或在 `daedalus.toml` 中通过 `api_key_env` 引用环境变量（配置文件**绝不保存明文密钥**）：

| 协议 (`api_format`) | 适用范围 |
| --- | --- |
| `openai_chat` | OpenAI Chat Completions 及兼容网关（如 DeepSeek、vLLM、Ollama 等） |
| `openai_responses` | OpenAI Responses API |
| `anthropic_messages` | Anthropic Messages API |
| `gemini` | Google Gemini 文本生成 API |

```toml
[model.coder]
provider = "openai"
api_format = "openai_chat"
base_url = "https://api.openai.com/v1"
model = "填写账户可用的模型ID"
api_key_env = "DAEDALUS_CODER_KEY"
```

- **凭据安全**：macOS 支持将凭据绑定保存至系统钥匙串；其他平台在安全存储不可用时会明确报错，绝不降级明文落盘。网页导出配置自动剔除密钥值。
- **外发边界**：远程模型会收到任务所需的仓库上下文与检索摘录，接入前请确认目标代码允许外发。详见 [模型设置](docs/model-settings.md) 与 [凭证保存边界](docs/model-credential-storage.md)。

---

## 架构设计

```mermaid
flowchart TD
    UI["CLI / 本地 Web UI"] --> C["控制平面：冻结规格 · FSM · DAG 调度 · 预算策略"]
    C --> M["不可信模型面：规划 / 编码 / 审查候选"]
    M --> W["SPEC-03 写入前边界检查 & Git Worktree"]
    W --> G["Tier-1 确定性门禁（语法 · 边界 · 扩散半径 · 原生验收）"]
    G --> R["可选 Tier-2 语义风险审查（只可收紧，不可放行）"]
    R --> D["控制平面裁决：提交 / 隔离续修 / 人工签批"]
    C --> E[("SQLite 仅追加事件日志 & 可重建投影")]
    D --> E
    D --> V["Fast-Forward Git 集成 & 加密交付收据"]
```

### 源码分层（严格单向依赖）

| 目录 | 职责边界 |
| --- | --- |
| [`src/daedalus/domain/`](src/daedalus/domain/) | 纯领域契约、FSM 状态机、规格、事件、摘要与制品定义；**零 I/O、零上层导入** |
| [`src/daedalus/application/`](src/daedalus/application/) | 规划、调度、编码 Worker、预算策略、两层门禁、审批、分支修复、恢复与检索 |
| [`src/daedalus/infrastructure/`](src/daedalus/infrastructure/) | SQLite 事件库、Git worktree、隔离驱动（Container / Seatbelt / Host）、脱敏与知识存储 |
| [`src/daedalus/security/`](src/daedalus/security/) | SPEC-03 写入与命令边界检查、Meta-Spec 保护、凭证代理与出站防泄漏 |
| [`src/daedalus/model/`](src/daedalus/model/) | 窄协议封装的不可信模型客户端（纯 `urllib` 传输、用量观测、多协议适配） |
| [`src/daedalus/service/`](src/daedalus/service/) | 同源 FastAPI 路由模块、严格启动源码清单、服务端模板与静态前端资源 |

---

## 安全边界

Daedalus 追求**工程诚实**而非夸大宣传，部署与使用前请明确以下边界（详见 [SECURITY.md](SECURITY.md) 与 [路线图](docs/roadmap.md)）：

- **受监督使用**：面向**可信仓库中的受监督工程任务**，不是无人值守交付保证。
- **门禁 ≠ 形式化证明**：Tier-1 通过只表示已配置的确定性检查通过，不证明代码零缺陷或无漏洞；Tier-2 模型审查也不是独立事实源。
- **Worktree ≠ 强安全沙箱**：Git worktree 只隔离代码树，不隔离进程与网络；实际进程隔离取决于宿主机驱动（容器 / macOS Seatbelt / `host-process`）。需要强制隔离时请使用 `auto-strict` 并先运行 `daedalus preflight`。
- **回滚边界**：回滚仅覆盖受管仓库与任务状态，无法撤销已发送到第三方系统的外部副作用。
- **预生产状态**：当前 `v0.2.0` 的 `release-gate --mode production` 仍按设计阻断，直至补齐部署绑定的运行时逃逸与依赖溯源证据。

---

## 开发与验证

在仓库根目录执行完整离线检查（无需网络与真实模型密钥）：

```bash
python -m ruff check src tests --select E9,F63,F7,F82   # 阻塞级静态检查
python -m pytest -q                                     # 全量离线行为与对抗测试
python scripts/run_demo.py                              # 9 场景离线闭环演示
python scripts/live_check.py                            # 真实本机服务 + HTTP + 前端渲染检查
python -m build --wheel                                 # 构建发行 Wheel
```

> 默认测试绝不访问外部模型网关；部分测试会启动本机回环假网关，需要本机监听权限。真实模型评测须显式启用，详见 [AGENTS.md](AGENTS.md) 与 [贡献指南](CONTRIBUTING.md)。

---

## 文档地图

| 主题 | 文档入口 |
| --- | --- |
| **架构与契约** | [系统架构](docs/architecture.md) · [系统实施规格 v2.1](Daedalus_System_Implementation_Spec_v2.1.md) · [设计取舍与限制](docs/design-decisions.md) · [项目导航](PROJECT_INDEX.md) |
| **使用与运维** | [本地工作台指南](docs/ui-workspace.md) · [终端与服务控制](docs/service-control.md) · [运维手册](docs/runbook.md) |
| **模型与检索** | [模型设置](docs/model-settings.md) · [凭证保存边界](docs/model-credential-storage.md) · [项目记忆与 Agentic RAG](docs/agentic-rag.md) · [检索策略](docs/retrieval-strategy.md) |
| **安全与发布** | [安全策略](SECURITY.md) · [依赖完整性](docs/dependency-integrity.md) · [GitHub 发布指南](docs/publishing.md) · [演进路线图](docs/roadmap.md) |
| **变更与贡献** | [更新记录](CHANGELOG.md) · [参与贡献](CONTRIBUTING.md) · [编码代理约定](AGENTS.md) · [文档总索引](docs/README.md) |

---

## 许可与致谢

- 本项目基于 [MIT License](LICENSE) 开源，软件按“原样”提供，不作任何担保。
- Daedalus 的设计思路及部分选择性移植参考了同为 MIT 许可的 [AgentPanelX](https://github.com/aowo-1345/AgentPanelX)；具体继承、改写与未复用范围详见 [来源与差异记录](docs/agentpanelx-reuse.md)。
- 静态目录内置的第三方前端资源均保留各自原始许可声明（见 `src/daedalus/service/static/vendor/`）。
