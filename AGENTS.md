# xrayctl 开发指引

本仓库用 Go 构建单文件 CLI。先从任务对应的入口和回归测试读起。保持命令、退出码、JSON 字段、持久化格式和默认策略兼容。路线图中的候选功能以单独确认的需求为准。

## 环境与改动范围

- 开始前确认 Git 工作区、挂载源与容器目录、容器用户。仓库未提供固定的 Compose 文件，从已有容器的 Compose 标签确认项目和服务名。
- 工具链和验证均用 `docker compose -p <项目> exec -T <服务> …` 在挂载的仓库根目录执行。工具容器停止时先征得同意。不要自行重启、重建、拉取服务或清理 Docker 资源。
- 只改本次任务涉及的代码。新增依赖、改 Dockerfile、Compose 或开发容器配置前先确认。不读取、输出或提交真实凭据与运行状态。

## 按任务定位

下表路径相对于 `internal/`，同一单元格内省略的目录沿用前一个文件的目录。命令入口在 `app/cli.go` 和 `app/mesh_cli.go`，补全定义在 `app/completion_spec.go`。

| 任务 | 实现入口 | 相关测试 |
| --- | --- | --- |
| 单机部署、修订与恢复 | `app/deploy.go`、`node.go`、`transaction.go` | `app/deploy_test.go`、`transaction_test.go` |
| 入群、退群、备份与成员管理 | `app/mesh_bootstrap.go`、`mesh_token.go`、`mesh_leave.go`、`mesh_backup.go`、`mesh_members.go` | `app/mesh_e2e_test.go`、`audit_regression_test.go` |
| 控制面与签发 | `mesh/server.go` 注册路由，`server_*.go` 处理注册、心跳、成员和状态，`issuer*.go` 负责签发 | `mesh/integration_test.go`、`audit_v111_security_test.go` |
| 集群声明与节点协调 | `app/mesh_transaction.go`、`mesh_trust.go`、`mesh_reconcile*.go`、`mesh_node_status.go`，计划计算在 `mesh/reconcile.go` | `mesh/compiler_test.go`、`app/audit_regression_test.go` |
| 线路观测 | `mesh/route_observe.go` 采样，`route_heartbeat.go` 和 `route_cache.go` 传递摘要，`route_report.go` 汇总健康、订阅和影响 | `mesh/route_observe_test.go`、`app/route_observe_e2e_test.go` |
| 订阅发布 | `app/mesh_sub.go`、`mesh_publish.go`，策略与远端交互在 `mesh/sub_reliability.go`、`mesh/substore.go` | `mesh/sub_reliability_test.go`、`app/sub_reliability_e2e_test.go` |

## 状态汇总

- 只读查询从 `app/mesh_observe.go` 的 `observeCluster` 进入。在 `withSpecRead` 内校验授权与声明，释放锁后再做聚合。看板、告警、指标和线路查询复用同一视图。
- 写操作和 `--wait` 从 `app/mesh_rollout.go` 的 `buildClusterRolloutSummary` 进入。两条路径共用 `evaluateRolloutRoutes` 和 `summarizeRollout`。只读查询遇到发布保护评估错误直接返回错误，写后检查保留可用汇总并返回错误。等待指定修订时还要检查它是否已被取代。
- 节点在线取决于租约。配置收敛用 `mesh.EvaluateNodePhase` 检查该节点的目标代数、摘要和条件。线路健康用 `mesh.BuildClusterRouteReport`，缺少适用样本时保留未知，过期样本不能证明当前可用。
- `mesh.BuildRolloutSummaryWithOptions` 将所有启用订阅的同步结果计入集群收敛。远端目标与内容修订需匹配，元数据丢失或损坏不能把远端订阅降为仅本地。撤权优先于暂缓发布。清理回执、远端退役和本地提交各自保留状态。

## 历史兼容与写入顺序

- 旧修订按原标记逐字节还原 `uri.txt` 和 `server.json`。新修订通过 `app/node.go` 的 `useCurrentLinkFormat` 启用当前格式与 `FreedomGuard`。修改渲染时同时检查 `app/mesh_node_test.go` 和 `app/audit_net_fix_test.go`。
- CLI 版本、运行中的 Mesh Agent 版本和核心版本独立。旧节点缺失字段显示未知。心跳空切片与省略字段等价时不得推进代数。旧成员的出口端点过渡规则见 `mesh/control_keys.go` 与 `server_heartbeat.go`，已上报证明后禁止降级。
- 写控制面时先取状态文件锁，再取进程内锁。声明事务保留 `spec.pending` 恢复顺序。协调在部署前记录已接受目标，失败时保留原已应用代数和摘要。回滚必须重新检查当前授权、吊销和角色。
- 退群备份有意排除静态凭据及可能保留撤权信息的部分状态。不要把退群清单当作完整控制机快照。

## 验证与校验清单

- 按改动范围选择已有测试。纯文档只核对引用。不要临时编写验证脚本、启动开发服务或放宽断言。完整验证在收尾时执行一次，修复后仅重跑失败项。
- 命令以 `.github/workflows/ci.yml` 为准。容器内使用 `go vet ./...`、`go vet -tags externalcore ./...`，以及 `XRAY_TEST_EXE="$exe" XRAY_ARCHIVES="$PWD/bin" go test -race -count=1 -cover ./...` 和 `XRAY_ARCHIVES="$PWD/bin" go test -tags externalcore -count=1 ./...`。其中 `$exe` 指向从仓库对应架构压缩包解出的可执行 Xray，未设置时部分集成测试会跳过。
- 调整 Go 文件后用 `gofmt` 格式化改动文件。涉及 `scripts/release.sh` 的清单输入时，用 `bash scripts/release.sh --update-checksums` 更新 `SHA256SUMS`，不要手改。内部整理保留现有版本号。
