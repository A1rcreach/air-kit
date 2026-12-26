# air-kit

AirCreach 统一基础库仓库（多语言 Monorepo）：沉淀跨项目复用、极简抽象、零领域耦合的核心基础包。各语言实现共享同一套语义规格，独立发版、独立演进。

## 定位

- **一个仓库，多门语言**：按语言划分子目录，同一基础能力（如授权模型）在各语言中保持一致语义，规格与测试向量共享，避免多仓之间的语义漂移。
- **核心零依赖**：每门语言的核心包只依赖该语言标准库（TS 为零 runtime dependencies），绝不把无关依赖传递给宿主应用。
- **按需生长**：不预建空目录。哪门语言有了第一个真实模块，才新增哪个语言目录。

## 语言与状态

| 语言 | 目录 | 状态 | 发版方式 |
| --- | --- | --- | --- |
| Go | `go/` | 已落地：`authz` 授权框架 | 子目录模块 `github.com/A1rcreach/air-kit/go`，Tag `go/vX.Y.Z` |
| TypeScript | `ts/` | 规划中（首个模块落地时创建） | npm `@aircreach/*`，Tag `ts/vX.Y.Z` |
| Java | `java/` | 规划中（首个模块落地时创建） | Maven 多模块 / GitHub Packages，Tag `java/vX.Y.Z` |
| Python | `python/` | 规划中（首个模块落地时创建） | PyPI，Tag `python/vX.Y.Z` |

## 仓库结构

仓库保持单一默认分支 `main`，按语言划分子目录，各语言通过带前缀的 Tag 独立发版：

```text
air-kit/
├── README.md
└── go/                         # module github.com/A1rcreach/air-kit/go
    ├── go.mod                  # 严格零外部依赖（100% Go 标准库）
    └── authz/                  # 通用 Go 授权框架（ABAC + RBAC + ReBAC + 多租户 + 可插拔组织 SPI）
        ├── schema/
        ├── expr/
        ├── scope/
        ├── audit/
        ├── spi/
        └── authztest/
# ts/ java/ python/ 等语言目录在首个真实模块落地时按同样规则新增
```

## 架构红线

1. **核心模块零第三方依赖**：以 Go 为例，`go/go.mod` 只允许依赖 Go 标准库（`go list -m all` 仅包含 `github.com/A1rcreach/air-kit/go`）；其他语言同理（TS 零 runtime dependencies、Java/Python 核心包不引入第三方库）。
2. **重依赖扩展独立子模块**：需要数据库驱动、协议栈或第三方 SDK 的适配层（如 SQLite、PostgreSQL、gRPC 扩展），统一放在同仓同语言的独立子模块目录（例如 `go/ext/<name>/go.mod`），绝不污染核心模块依赖树。
3. **严格单向无环分层**：每个包职责单一、边界清晰，对外通过纯 SPI 接口解耦存储、身份与组织模型。
4. **跨语言语义一致**：同一能力的多语言实现以共享规格为准，行为差异视为 bug；规格变更先改规格，再同步各语言实现。
5. **发版规范**：各语言独立版本、独立 Tag 前缀（`go/v0.1.0`、`ts/v0.1.0`、……），互不阻塞。宿主项目按需导入具体包，例如 Go：`import "github.com/A1rcreach/air-kit/go/authz"`。

## 模块导航

| 语言 | 模块 | 导入路径 | 状态 | 定位 |
| --- | --- | --- | --- | --- |
| Go | `authz` | `github.com/A1rcreach/air-kit/go/authz` | 已落地（测试覆盖率 92%+） | 零依赖通用授权框架：正交 ActionMeta、Kleene-K3 条件代数、多租户硬隔离、可插拔组织 SPI、衰减链、防提权委托与 O(1) 流式复核 |

## 新增一门语言的准入清单

1. 有第一个真实模块（不是空壳或占位），且已有明确宿主项目消费。
2. 核心包零第三方依赖，重依赖扩展独立子模块。
3. 目录内自带该语言的构建/测试配置与 README，CI 按路径过滤只跑本语言。
4. 发版渠道与 Tag 前缀在本 README 的语言表中登记。

## 本地开发与校验（Go）

```bash
cd go
go list -m all                          # 校验零第三方依赖
gofmt -l .                              # 校验代码格式
go vet ./...                            # 静态检查
go test -race -count=1 -cover ./...     # 全量单测 + 竞态检测 + 覆盖率
go test -fuzz=Fuzz -fuzztime=5s ./authz/expr ./authz/scope
go test -bench=. -benchmem ./authz      # 热路径基准测试
```
