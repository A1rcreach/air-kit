# authz — 通用 Go 授权框架

`github.com/A1rcreach/air-kit/go/authz` 是 `air-kit` 首个基础框架包：**100% 纯 Go 标准库、零第三方依赖、零业务耦合**。

它面向需要高严谨度权限控制的服务端系统：融合强类型 Schema 与 Deny-Overrides 语义、轻量关系 SPI 与 Revision 快照一致性，同时内置 Kleene-K3 三值条件代数、多 `AttrSets` 全称/存在量词、显式 `FieldSet` 字段投影、可插拔组织/作用域模型以及多项式时间防越权委托证明。

---

## 目录

1. [包分层架构](#包分层架构)
2. [核心概念](#核心概念)
3. [5 分钟快速上手（单租户）](#5-分钟快速上手单租户)
4. [多租户硬隔离](#多租户硬隔离)
5. [可插拔组织模型（Flat / Tree / Matrix / 自定义 SPI）](#可插拔组织模型flat--tree--matrix--自定义-spi)
6. [通用能力衰减链（Attenuation）](#通用能力衰减链attenuation)
7. [防越权委托（AuthorizeDelegationInTx）](#防越权委托authorizedelegationintx)
8. [长连接 O(1) 复核与列表裁剪](#长连接-o1-复核与列表裁剪)
9. [SPI 适配清单](#spi-适配清单)
10. [ReasonCode 速查表](#reasoncode-速查表)
11. [性质测试（Property Tests）](#性质测试property-tests)
12. [规则 Fields 编码（已知歧义与目标态）](#规则-fields-编码已知歧义与目标态)

---

## 包分层架构

所有子包严格遵循单向无环依赖：

```text
github.com/A1rcreach/air-kit/go/authz
├── authz (根包)   # Engine、Immutable Snapshot、Decide/Explain、DecideBatch/Filter、StillValid、AuthorizeDelegationInTx
├── schema/        # 正交 ActionMeta、AuthMode、EffectKind、FieldSet、Registry 静态校验与通配展开
├── expr/          # 强类型条件 AST、Kleene-K3 求值、Fluent Builder、Window、Covers/Disjoint 防提权证明
├── scope/         # 可插拔组织/作用域 SPI（OrgResolver）+ 内置 Flat / Tree / Matrix(DAG)
├── spi/           # 纯接口契约（Transactor/PolicyStore/PrincipalProvider/RevisionStore/RelationResolver/Clock）与 CanonicalRules/Diff
├── audit/         # 结构化 ReasonCode、按需零分配 DecisionTrace Recorder
└── authztest/     # 并发安全内存 Store、RelationResolver、Fixture Builder 与断言工具
```

---

## 核心概念

### 1. PARC + S + R 决策模型
每次授权决策围绕六要素展开：**Principal（主体）**、**Action（动作）**、**Resource（资源）**、**Context（上下文）**、**Scope（组织作用域）** 与 **Relation（主体-资源关系）**。

### 2. 正交 `ActionMeta`
每个动作在启动期注册到 `schema.Registry`，由正交属性声明：
- `Mode`：`ModeAnonymous`（匿名可调）、`ModeSelf`（任意已认证主体仅操作自身）、`ModeAuthorized`（受策略/关系裁决）、`ModeInternal`（仅限显式注册的内部系统主体）。
- `ExplicitOnly`：设为 `true` 的高危动作（如 `doc.purge`）**永不被 `*` 或 `prefix.*` 通配符命中**，必须精确指名。
- `AllowedRelations`：声明允许免显式 Grant 放行的关系（如 `owner`、`editor`），但**永远受显式 Deny 压制**，且禁止跨租户生效。
- `DeclaredFields`：声明动作可投影的结果字段白名单，用于静态校验规则中的 `FieldSet`。
- `Collection` / `ItemAction`：标记列表预开动作，允许基于关联单条动作规则预先放行集合查询，随后再通过 `Filter` 逐项裁剪。

### 3. Kleene-K3 三值逻辑与 Fail-Closed
条件 AST 在严格 Kleene 三值逻辑（`TriFalse` / `TriUnknown` / `TriTrue`）下求值：
- 缺失属性求值为 `TriUnknown`；`Not(TriUnknown) == TriUnknown`，顶层非 `TriTrue` 一律 fail-closed，杜绝“缺失属性取反后意外放行”。
- 列表预开模式（`Collection: true`）下，所有 `resource.*` 引用自动求值为 `TriUnknown`，`subject.*` 与 `context.*` 正常求值。
- 内置深度上限（默认 8 层）与节点数上限（默认 64 节点）防 DoS，并支持 `OpaqueRefs` 禁止对不透明标识符使用前缀或大小比较。

### 4. 强类型属性、Multi-AttrSets 量词与 Deny-Overrides
- **零反射强类型属性**：`Subject`、`Resource`、`Context` 与 `spi.PrincipalRecord` 均原生支持 `Attrs`（string）、`IntAttrs`（int64）与 `BoolAttrs`（bool），配合 `CheckOptions.KindResolver` 实现从静态校验、运行时求值到委托覆盖证明的 `KindString` / `KindInt` / `KindBool` 全链路闭环。
- **Multi-AttrSets 量词**：当一次变更涉及多个状态快照（如“变更前旧状态 + 变更后新状态”）时，可传入按索引对齐的 `Resource.AttrSets` / `IntAttrSets` / `BoolAttrSets`。每组状态内的 `id` / `type` / `owner` 及类型化键**优先于**顶层 `Resource` 字段，避免多状态被顶层字段遮蔽：
  - **Allow 采用全称量词（∀）**：每一组状态都必须满足条件才允许，防止把合法资源篡改为越权状态（或反之）。
  - **Deny 采用存在量词（∃）**：只要任意一组状态命中 Deny 条件，整笔请求直接拒绝。
- **Deny-Overrides 绝对优先**：显式 Deny 永远压过 Role Allow、Direct Allow、通配 Allow 与 `AllowedRelations`。

### 5. 显式 `FieldSet` 投影
多条 Allow 规则命中时取 `FieldSet` 并集（`Union`）；经过能力衰减链（`Attenuation`）时取交集（`Intersect`），若收窄为空集则直接拒绝（`ReasonAttenuationDenied`）。

---

## 5 分钟快速上手（单租户）

默认模式为 `authz.WithSingleTenant()`，宿主无需传递任何 `Tenant` 字段：

```go
package main

import (
	"context"
	"fmt"

	"github.com/A1rcreach/air-kit/go/authz"
	"github.com/A1rcreach/air-kit/go/authz/authztest"
	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func main() {
	ctx := context.Background()

	// 1. 注册静态 Schema
	reg := schema.NewRegistry()
	reg.MustRegisterAction(schema.ActionMeta{
		Name:           "project.read",
		ResourceType:   "project",
		Mode:           schema.ModeAuthorized,
		Effect:         schema.EffectRead,
		DeclaredFields: []string{"id", "name", "secret"},
	})

	// 2. 准备策略存储（生产环境替换为 DB 实现的 spi.Transactor / spi.PolicyStore）
	store := authztest.NewMemoryStore()
	store.SetPrincipal(spi.PrincipalRecord{ID: "alice", Status: spi.StatusActive})
	store.AddGrant("", "alice", authztest.DirectGrant("g1", spi.Rule{
		Effect:  spi.EffectAllow,
		Actions: []string{"project.read"},
		When:    []expr.Cond{expr.Eq("resource.env", "prod")},
		Fields:  []string{"id", "name"},
	}))

	// 3. 构建 Engine（并发安全，进程内单例复用）
	eng, err := authz.New(
		authz.WithRegistry(reg),
		authz.WithTransactor(store),
	)
	if err != nil {
		panic(err)
	}

	// 4. 发起裁决
	dec := eng.Decide(ctx, authz.Subject{ID: "alice"}, authz.Request{
		Action: "project.read",
		Resource: authz.Resource{
			Type:     "project",
			ID:       "p1",
			AttrSets: []map[string]string{{"env": "prod"}},
		},
	})
	fmt.Printf("allowed=%v reason=%s fields=%v\n", dec.Allowed, dec.Reason, dec.Fields.Slice())
}
```

---

## 多租户硬隔离

只需在构建 Engine 时加入 `authz.WithMultiTenant()`：
- **强制租户存在**：主体缺失租户、仅含空白或包含非法空白字符时直接 fail-closed 返回 `audit.ReasonMissingTenant`。
- **跨租户默认硬拒绝**：主体租户与目标资源租户不一致时，普通 Grant 与 `AllowedRelations` 均不生效，返回 `audit.ReasonCrossTenantDenied`。
- **显式跨租户授权**：只有显式标记 `Platform: true`（或 `Source: spi.GrantPlatform`）的平台级 Grant 允许跨租户生效。
- **按租户独立 Revision**：租户 A 的策略变更递增租户 A 的修订号，不会导致租户 B 的长连接快照失效。
- **纵深防御**：快照加载与委托校验都会显式丢弃 `g.Tenant != tenant` 的非平台 Grant，即使底层 Store 查询实现有缺陷也不会跨租户泄漏权限。

---

## 可插拔组织模型（Flat / Tree / Matrix / 自定义 SPI）

核心引擎不写死任何组织层级，通过 `scope.OrgResolver` 接入任意业务组织结构：

| 模式 | 构造函数 | 适用场景 |
| --- | --- | --- |
| 扁平（默认） | `scope.Flat()` | 无多级组织，零额外 I/O |
| 单父树形 | `scope.Tree(scope.TreeConfig{...})` | 租户 → 组织 → 部门 → 团队 → 项目（任意深度，内置防环与深度上限） |
| 多父矩阵 DAG | `scope.Matrix(scope.MatrixConfig{...})` | 跨部门共享项目、双线汇报矩阵组织（内置每路径防环、去重与路径上限） |
| 自定义 SPI | 实现 `scope.OrgResolver` | 接入外部 LDAP / IAM / 图数据库 |

作用域继承策略：
- `scope.InheritDownward`（零值默认）：挂载在父节点的角色、组或 Grant 自动向下覆盖所有子孙节点。
- `scope.InheritExactOnly`：仅对叶子节点精确等于挂载点的资源生效。

解析后的作用域会自动投影到 ABAC 属性 `resource.scopes` 与 `subject.scopes`，可直接在条件中用 `expr.Contains("resource.scopes", "dept:eng")` 或 `expr.Intersects(...)` 组合判断。命中的 `scope.Membership.Attrs` 会作为 `subject.<key>` 的回退属性参与条件求值（优先级：调用方 `Subject.Attrs` > `PrincipalRecord.Attrs` > 首个命中资源作用域的 `Membership.Attrs`）。

---

## 通用能力衰减链（Attenuation）

`Subject.Attenuations` 用于叠加 API Token Scope、OAuth Scope、子任务委托等能力收窄层：
- **只收窄不放大**：每层 `Attenuation` 对动作白名单、条件 `When` 与字段集 `Fields` 取交集。
- **永不绕过 Deny**：衰减链在显式 Deny 之后执行，无法覆盖任何显式拒绝；甚至对 `BreakGlass` 主体同样生效。

---

## 防越权委托（AuthorizeDelegationInTx）

当用户要把自己的部分权限转授给他人（签发子 Token、创建角色绑定等）时，在写事务内调用 `eng.AuthorizeDelegationInTx(ctx, txView, caller, req)` 防止 TOCTOU 提权：
- **时间窗单调性**：Allow 仅在持有窗口完全覆盖请求窗口时参与证明；任何与请求窗口**部分重叠**的持有 Deny 都会阻断委托（除非条件可静态证明互斥）。
- **字段集单调性**：持有 `FieldSet` 必须覆盖请求 `FieldSet`，且所有字段必须已在 `Registry` 声明。
- **作用域单调性**：`DelegationRequest.Scopes` / `Inheritance` 受严格校验（并自动纳入 `OrgResolver.Memberships` 授予的角色）：局部组织 Grant 永不可委托为全局 Grant 或上级/兄弟节点 Grant；任何与目标作用域重叠（祖先、自身、或向下继承时的子孙节点）的持有 Deny 都会阻断委托。
- **条件覆盖与静态互斥**：通过纯数学多项式时间谓词 `expr.CondCovers`、`expr.CondsDisjoint` 与 `expr.SingleAxisUnionCovers` 验证字符串、整数区间与布尔域收窄；Deny 互斥只基于所有未来请求上下文的静态互斥性证明，绝不依赖调用者当前上下文豁免。
- **衰减链约束**：如果调用者本身受 `Attenuations` 限制，转授出的权限不能突破衰减链上界。

---

## 长连接 O(1) 复核与列表裁剪

- **长连接 / 流式会话（`Engine.StillValid`）**：
  在已配置修订源（`Transactor` 或 `RevisionStore`）、`now < snap.NextTransitionAt()`（或无定时边界）且 `RevisionStore.Revision(ctx, tenant)` 未变化时，`StillValid` 直接在内存不可变快照上复核请求，**0 次回源加载 Principal / Grants / Roles / Memberships**，且严格保留原 `FieldSet` 投影；仅在修订号变更、跨过时间窗边界或未配置修订源（fail-closed）时重建快照。
- **列表页批量裁剪（`DecideBatch` / `Filter` / `FilterWithDecisions`）**：
  先抓取一次 `snap := eng.Snapshot(ctx, caller)`，再使用泛型 `authz.Filter(ctx, snap, items, toReq)` 在单快照下完成整页过滤，彻底消除 N+1 数据库查询。
- **单路径可观测（`Decide` vs `Explain`）**：
  `Decide` 传入 `nil` Recorder 实现零 Trace 分配热路径；`Explain` 走**完全同一套求值代码**并输出结构化 `audit.DecisionTrace`，保证排障解释与线上裁决 100% 一致。

---

## SPI 适配清单

宿主应用接入生产存储时，建议优先实现统一的 `spi.Transactor`（保证同一事务快照读，避免 TOCTOU）：

| 接口 | 必选性 | 说明 |
| --- | --- | --- |
| `spi.Transactor` 或 `spi.PolicyStore` | **二选一必选** | 提供 `GrantsOf`、`RoleVersions`；推荐 `Transactor` 以确保一致性读视图 |
| `spi.PrincipalProvider` | 推荐 | 加载主体状态（Active/Disabled/Deleted）、静态 Groups/Attrs 与 `BreakGlass` |
| `spi.RevisionStore` | 推荐 | 按租户返回单调递增修订号，启用 `StillValid` O(1) 快速路径 |
| `scope.OrgResolver` | 可选（默认 `Flat()`） | 接入树形/矩阵组织结构与作用域成员关系 |
| `spi.RelationResolver` | 可选 | 当 `AllowedRelations` 需要动态查库（非内联 `Resource.Owner` / `Relations`）时接入 |
| `spi.Clock` | 可选（默认系统时钟） | 测试或确定性回放时注入 `spi.FixedClock` |

---

## ReasonCode 速查表

| ReasonCode | 含义 | 允许 |
| --- | --- | --- |
| `allowed` | 命中 Allow 规则且通过衰减链 | 是 |
| `anonymous_allowed` | `ModeAnonymous` 动作直接放行 | 是 |
| `self_allowed` | `ModeSelf` 动作对已认证主体放行 | 是 |
| `internal_allowed` | `ModeInternal` 动作对已注册内部主体放行 | 是 |
| `relation_allowed` | 命中 `AllowedRelations` 且无显式 Deny | 是 |
| `break_glass` | `BreakGlass` 紧急特权主体放行 | 是 |
| `implicit_deny` | 默认拒绝（未命中任何允许规则） | 否 |
| `explicit_deny` | 命中显式 Deny 规则（最高优先级） | 否 |
| `unknown_action` | 动作未在 `schema.Registry` 注册 | 否 |
| `unauthenticated` | 需要认证但主体为空 | 否 |
| `account_disabled` | 主体账户已被停用 | 否 |
| `account_deleted` | 主体账户不存在或已删除 | 否 |
| `missing_tenant` | 多租户模式下缺失或非法租户标识 | 否 |
| `cross_tenant_denied` | 跨租户访问且无匹配 `PlatformGrant` | 否 |
| `scope_mismatch` | 规则作用域与资源作用域不匹配（Trace 步进码） | 否 |
| `attenuation_denied` | 被能力衰减链（动作/条件/字段）拦截 | 否 |
| `authz_unavailable` | 底层存储、组织或关系解析失败（Fail-Closed） | 否 |

更多完整可运行示例请直接查看 `example_test.go`。

---

## 性质测试（Property Tests）

`authz/property_test.go` 用固定种子的确定性随机（标准库 `math/rand`，零第三方）固化四条数学不变量：

1. **Deny 绝对优先**：任意规则集上注入一条匹配请求的显式 Deny 后，结果必为 `ReasonExplicitDeny`。
2. **布尔对称性**：Kleene-K3 下任意重排 `All` / `Any` 子条件顺序，求值结果（含 `TriUnknown`）恒等。
3. **并集单调性**：只新增 Allow 规则时，原先允许的请求仍然允许；可见字段只按 `FieldSet.Union` 扩大或不变（`after.Covers(before)`）。
4. **委托健全性**：`AuthorizeDelegation` 通过后，被委托方在委托规则下允许的请求，持有者也必须允许，且持有者字段覆盖被委托方字段；委托时间窗 ⊆ 持有者时间窗。

失败时打印 `seed` 与最小反例，可单独重放。

---

## 规则 Fields 编码（已知歧义与目标态）

### 现状（v0.1.x，刻意未在本版本打破）

| 层 | 类型 | 空值语义 |
|---|---|---|
| 运行时投影 | `schema.FieldSet{All, List}` | `All=false` 且 `List` 空 = **零字段**（`NoFields`） |
| 规则存储 / JSON | `spi.Rule.Fields []string` `omitempty` | 空 / 省略 = **全部字段**（`AllFields`） |
| 决策裁剪输出 | `FieldSet.Slice()` → `[]string` | `All=true` 时返回 `nil`（宿主常解释为全部字段） |

因此 **`Rule.Fields` 无法表达「允许动作但零字段」**；空切片在规则里与「全集」绑定，在运行时 `FieldSet` 里却与「空集」绑定。这是存储编码尖角，不是运行时投影的 bug。

### 目标态（破坏性、零垫片；需与宿主 API / 前端契约同步）

把规则与决策线上的投影改成显式结构，例如直接序列化 `FieldSet`：

```json
{ "all": true }
{ "list": ["id", "title"] }
{ "list": [] }
```

- `all: true` → 全部字段  
- `list: [...]` → 仅这些字段  
- `list: []` 且无 `all` → 零字段  

迁移：存量空 `fields` / 省略 → `{ "all": true }`；非空数组 → `{ "list": [...] }`。

**影响面（宿主侧，本仓库不改）**：AirCLI-CTL 的 `api.RoleRule.Fields`、`api.AccessDecision.Fields`、`api.Grant.Fields`（forward）、`policy.ruleFromAPI` / `rulesAPI`、角色/授权 JSON 持久化；AirCLI-Web `contract.ts` 的 `AccessDecision.fields` 与身份模块 `WireRule.fields`。应在同一变更里改掉「empty means every field」注释与前端解释，不留双语义垫片。
