# air-kit

AirCreach 统一基础库仓库（Monorepo）：沉淀跨项目复用、极简抽象、零领域耦合的核心基础包。

## 仓库结构与多语言演进

仓库保持单一默认分支 `main`，按语言划分子目录，并通过 Go 子模块 Tag（`go/v0.x.y`）独立发版：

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
```

## 架构红线

1. **核心模块零第三方依赖**：`go/go.mod` 只允许依赖 Go 标准库（`go list -m all` 仅包含 `github.com/A1rcreach/air-kit/go`），避免把无关依赖传递给任何宿主应用。
2. **重依赖扩展独立子模块**：未来沉淀需要数据库驱动、协议栈或第三方 SDK 的适配层（如 SQLite、PostgreSQL、gRPC 扩展）时，统一放在同仓独立子模块目录（例如 `go/ext/<name>/go.mod`），绝不污染根模块依赖树。
3. **严格单向无环分层**：每个包职责单一、边界清晰，对外通过纯 SPI 接口解耦存储、身份与组织模型。
4. **发版规范**：
   - Go 模块路径：`github.com/A1rcreach/air-kit/go`
   - 发版 Tag 格式：`go/v0.1.0`、`go/v0.2.0`（与 `go/` 子目录对应，完全兼容 `go get` 与 `GOPROXY`）
   - 宿主项目按需导入具体包，例如：`import "github.com/A1rcreach/air-kit/go/authz"`

## 模块导航

| 模块 | 导入路径 | 状态 | 定位 |
| --- | --- | --- | --- |
| `authz` | `github.com/A1rcreach/air-kit/go/authz` | 已落地（测试覆盖率 92%+） | 零依赖通用授权框架：正交 ActionMeta、Kleene-K3 条件代数、多租户硬隔离、可插拔组织 SPI、衰减链、防提权委托与 O(1) 流式复核 |

## 本地开发与校验

```bash
cd go
go list -m all                          # 校验零第三方依赖
gofmt -l .                              # 校验代码格式
go vet ./...                            # 静态检查
go test -race -count=1 -cover ./...     # 全量单测 + 竞态检测 + 覆盖率
go test -fuzz=Fuzz -fuzztime=5s ./authz/expr ./authz/scope
go test -bench=. -benchmem ./authz      # 热路径基准测试
```
