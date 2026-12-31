# 命令与故障处理

[首页](../README.md) · [安装与升级](installation.md) · [集群静态上游与纯静态订阅](cluster-static.md)

示例使用安装到 `/usr/local/bin/xrayctl` 的单文件程序。完整包请在解压目录使用 `./xrayctl`。用 `/usr/local/bin/xrayctl 子命令 --help` 查看参数。退出码 0 表示成功，非零表示失败。

## 命令速查

| 命令 | 执行效果 |
| --- | --- |
| `plan` 或 `up --dry-run` | 预览参数差异、服务动作和防火墙变更，支持 `--json` |
| `up --force` | [覆盖已改动的托管服务端配置](#自动化部署与重试)。先用 `plan --force` 预览 |
| `up` | 安装或更新节点，复用身份，补齐服务和防火墙状态 |
| `list [--cluster]` | [列出当前入口或集群订阅的全部可导出线路](#节点管理)，不输出凭据 |
| `upstream list` / `add` / `update` / `remove` / `detach` / `clear` / `policy` / `sync` | [查询、按名称增删改静态上游，或管理集群自动托管上游策略与协调对账](#节点管理) |
| `mesh static import` / `key` / `bind` / `retire` | [由控制机导入第三方上游、绑定入口公钥、配置纯静态订阅和轮换凭据](cluster-static.md) |
| `upstream prune [--apply]` | [一键清理不可用上游](#一键清理不可用上游)，默认预览，连续两次转发失败才移除 |
| `mesh init \| token \| join \| leave \| validate \| diff \| apply \| history \| rollback \| rollout \| nodes \| node \| sub \| events \| status` | [集群自动发现、声明式协议编排、可观测闭环与外部 Sub-Store 无损推送](#集群自动发现与声明式编排) |
| `tag list` / `add` / `remove` / `set` | [查询、追加、删除或替换入口标签](#节点管理) |
| `history` | [查看本节点保留的修订](#节点管理)，标出当前和上一修订 |
| `diff [--from 编号] [--to 编号]` | [比较已保存的配置](#比较修订)，默认从上一修订到当前修订，支持 `--json` |
| `doctor [--cluster]` | [一次诊断本机节点或全网集群收敛与 Sub-Store 一致性](#一键诊断)，支持 `--json` |
| `sni list` / `sni best` | 离线列出授权候选，或实际检测并推荐站点。支持 [授权目录或清单](installation.md#自动优选-sni) |
| `sni check` | 复测当前 SNI 的目标 TLS 握手，显示成功次数、平均耗时和证书到期时间 |
| `up --auto-sni` | 首次自动优选，已有节点默认保留当前 SNI。提交前验证本机 REALITY 转发 |
| `up --hy2` / `up --no-hy2` | [启用或关闭应急 UDP 入口](#hysteria2-应急入口)，可用 `plan` 预览 |
| `up --allow-direct` / `up --no-direct` | 保留上游，开启或关闭入口服务器的本机直出线路 |
| `verify` | 汇总各条线路的本机转发和目标 TLS 握手结果，支持 `--json`。公网入口和出口 IP 仍需单独检查 |
| `status` | 查询本机服务、监听、活动区域和规则，默认输出 JSON |
| `export` | 默认仅导出日常线路；支持 `--cluster [--subscription 订阅名]` 在控制机按订阅导出，或用 `--protocol` / `--upstream` / `--direct` 选择单机线路 |
| `rollback` | 切换到上一修订，自动化重试用 `--revision` 固定目标。加 `--dry-run` 仅预览 |
| `recover` | 预览如何处理未完成的变更 |
| `prune` | 预览可以删除的历史修订，支持 `--all` 和 `--json` |
| `uninstall` | 预览卸载与端口清理范围，支持 `--purge`、`--remove-core`、`--force`、`--resolve-pending` 和 `--json` |
| `select` | 部署前独立选参并写入运行时和永久防火墙规则，不启动服务 |
| `completion bash \| zsh \| fish` | 输出对应 Shell 的自动补齐脚本到标准输出（仅 RPM 安装自动配置到系统目录） |
| `version [--json]` | 显示 CLI 版本、内置核心版本、构建编号和 Git 提交 |
| `dashboard [--once] [--interval 3s]` | [查看集群看板](#集群观测)，按 Enter 查看节点详情 |
| `mesh versions [--json]` / `mesh alerts [--json]` / `mesh metrics [--listen 127.0.0.1:9108]` | [查询版本分布、故障告警和 Prometheus 指标](#集群观测) |
| `mesh upgrade preflight \| plan \| verify` / `mesh node drain \| undrain` / `mesh backup list \| create \| verify \| restore-preview \| destroy` | [混合版本升级预检、逐台波次计划与核验、可逆维护排空，以及控制机灾备创建、校验与恢复预览](#集群观测) |

**`recover`、`prune`、`upstream prune` 和 `uninstall` 默认预览，添加 `--apply` 才执行。** `up`、`rollback`、`select`、上游增删改清和修改标签需要加 `--dry-run` 才仅预览。

## 节点管理

在已部署的服务器上执行。查询默认输出文本，加 `--json` 可供脚本读取。查询只读本机配置，不检查服务健康或联网。遇到未完成的变更请先执行 `recover`。

| 查询 | 返回内容 |
| --- | --- |
| `xrayctl list` | 入口地址、端口、SNI 和各条线路。显示名与当前版本的 `export` 一致。JSON 还含修订号、标签和直出模式 |
| `xrayctl upstream list` | 仅列中转线路，含名称、落地地址、端口和显示名 |
| `xrayctl tag list` | 每行一个入口标签，保留顺序和内部空格。无标签时 JSON 返回空数组 |
| `xrayctl history` | 按 `node.json` 修改时间从新到旧列出本节点的完整修订，含可用于 `rollback --revision` 的完整编号 |

历史中的 `role` 分为 `current`（当前）、`previous`（上一份）和 `retained`（其他保留配置）。相同配置复用同一修订。准备完成但未成功启用的配置也可能保留，`modified_at` 仅代表文件修改时间。损坏的修订会被跳过并报错，其他完整记录仍可查看。

**以下命令仅预览。** 确认后去掉 `--dry-run` 执行，预览也支持 `--json`。变更沿用 `up` 的检查和回退流程。上游文件要求见[服务端中转](#服务端中转)。

| 操作 | 预览命令 |
| --- | --- |
| 添加上游并保留本机直出 | `xrayctl upstream add --name 台湾 --file /root/tw.uri --allow-direct --dry-run` |
| 同名更换落地，保留入口链接 | `xrayctl upstream update --name 台湾 --file /root/new-tw.uri --dry-run` |
| 删除指定上游 | `xrayctl upstream remove --name 台湾 --dry-run` |
| 清空本机手工上游并预览直出变化 | `xrayctl upstream clear --dry-run` |
| 追加或删除指定标签 | `xrayctl tag add --tag 专线 --dry-run`、`xrayctl tag remove --tag 专线 --dry-run` |
| 替换全部标签或清空 | `xrayctl tag set --tag 香港 --tag 01 --dry-run`、`xrayctl tag set --tag "" --dry-run` |

单机首次添加上游默认关闭直出，已有上游时保留直出设置。需要使用原入口凭据的本机上游可使用保留名 `--name default`。添加重名上游、更新或删除不存在的上游都会报错。删除最后一条手工上游前，用 `upstream clear --dry-run` 检查直出变化。集群分配的静态线路由控制机撤销，移除最后一条也不会自动恢复直出。

标签操作可重复传入 `--tag`。删除时按完整标签匹配，任一标签不存在就取消整次变更。

## 一键清理不可用上游

`upstream prune` 跳过来源为 `cluster_static` 的上游。请从控制机调整对应分配。

| 操作 | 命令 |
| --- | --- |
| 检测并预览待移除的上游名称 | `sudo /usr/local/bin/xrayctl upstream prune` |
| 重新检测并一次移除符合条件的上游 | `sudo /usr/local/bin/xrayctl upstream prune --apply` |

预览和执行都会通过当前入口运行 [`verify` 的转发检查](#一键诊断)。发现失败时复查，仅移除两轮都无法完成目标 TLS 握手的上游。任一轮没有可用上游、已启用的直出验证失败，或因本机客户端异常、目标解析失败、整批超时等原因未完成检测，均停止清理。没有需要移除的上游时，配置和服务保持不变。

双入口结果不一致或任一入口缺少可用对照时，保留全部上游。Hy2 转发错误无法单独证明落地失效，此时暂停清理。SOCKS5 与 HTTP(S) 上游在复查后若确认无法连接、认证失败或 HTTPS 证书验证失败则予以清理；若上游在线但拒绝 CONNECT 目标，保守起见保留并提示检查代理商白名单。

实际移除时会重启 `xrayctl.service`，已有连接可能中断。直出设置和保留线路的凭据不变。剩余线路验证失败会回退。清理成功后请更新客户端，原配置保留在上一修订中。单独的 `prune` 命令只清理历史修订。

## 比较修订

`sudo /usr/local/bin/xrayctl diff` 默认显示从上一份修订到当前修订的变化。使用 `history` 获取完整编号，分别用 `--from` 和 `--to` 指定起点和终点。仅传 `--from` 时与当前配置比较。没有上一修订时须指定起点。两端都要通过本节点身份和修订文件校验。

`diff --json` 的 `changes` 按字段列出 `before` 和 `after`。上游按名称匹配，新增时旧值为 `null`，移除时新值为 `null`。同名上游的凭据有变化时只标记 `credentials_changed`。结果还包含以下判断。

| 字段 | 含义 |
| --- | --- |
| `changed` | 修订编号是否不同。同一修订返回空的 `changes` 数组 |
| `server_changed` | 两份修订生成的服务端配置是否不同 |
| `client_changed` | 修订内的链接是否不同，包括显示名变化 |

比较成功的退出码为 0，即使存在差异。此命令不联网、不触发部署。需要查看即将执行的操作时使用 `plan`。

## 预览变更

已有节点可以直接比较计划和当前配置。以下命令均不修改文件、服务和防火墙。

```bash
sudo /usr/local/bin/xrayctl plan --port 54433
sudo /usr/local/bin/xrayctl plan --port 54433 --json
sudo /usr/local/bin/xrayctl rollback --dry-run --json
```

预览和正式执行各自检查当时的状态。预览不预留端口，不安装核心，也不生成新凭据。要复用候选结果，请在正式执行时明确指定端口和目标。预览可能包含主机地址和域名。

| JSON 字段 | 含义 |
| --- | --- |
| `before`、`after` | 地址、端口、SNI、区域、核心版本和入口基础名称 `tag`。首次选参前 `before` 为 `null`。只有独立选参记录时，原值不含地址、版本和显示名 |
| `before.upstreams`、`after.upstreams` | 每项含线路名称 `name`、客户端显示名 `display_name`、上游地址 `host` 和端口 `port`。SOCKS5/HTTP(S) 代理额外含 `auth`（`password` 或 `none`）、`tls` 和 `udp`（`unverified` 或 `unsupported`）。空数组表示直连，仅选参时原值为 `null` |
| `warnings` | 仅当存在公网明文代理或公网无认证代理上游时输出安全提示数组 |
| `after.hy2_mode`、`after.links`、`link_changes` | `off`、`same`、`fixed` 表示关闭、跟随或固定。双协议节点列出两段协议和端口、应急标识及受影响的链接 |
| `before.direct`、`after.direct` | `off` 表示仅中转，`original` 表示原入口链接直出，`separate` 表示使用独立直出链接。仅选参时省略 |
| `before.direct_display_name`、`after.direct_display_name` | 启用本机直出时的直出链接显示名，含纯直连 |
| `before.mlkem_hint`、`after.mlkem_hint` | 为 `true` 时，修订中的 `uri.txt` 包含 `support-x25519mlkem768=true`。旧修订省略此字段 |
| `changed` | 是否计划更改修订、服务、开机自启或端口规则。已有部署时，`before.revision` 和 `after.revision` 给出当前与目标修订编号。需要生成新凭据或后缀时，预览不提供目标编号 |
| `service`、`enable` | `start` 表示启动，`restart` 表示重启，`keep` 表示保持运行。`enable` 表示是否需要启用开机启动 |
| `upgrade_core` | 是否需要显式[迁移核心](installation.md#迁移核心) |
| `overwrite_server` | 仅在将强制覆盖已改动的 `server.json` 时输出 `true` |
| `auto_sni` | 仅自动模式返回，含目标握手的 `passed`、`samples`、`mean_ms` 和 `expires_at`。预览不会启动验证客户端 |
| `client_changed` | 客户端链接是否变化。仅改显示名时原连接仍可用，改连接地址时客户端需要更新 |
| `firewall` | 按执行顺序列出规则的 `action`（`add` 或 `remove`）、`layer`（`runtime` 或 `permanent`）、`zone` 和 `port`。空数组表示无需修改 |

## 一键诊断

运行 `sudo /usr/local/bin/xrayctl doctor`，一次检查当前修订、托管配置、服务状态、端口归属、firewalld 区域与两层规则、SNI 直连和各条线路的本机转发。诊断期间持有状态锁，会连接配置中的目标站点并按需启动临时验证客户端。不会重启托管服务、修复配置或修改防火墙。

单项失败后继续检查独立项目。修订校验失败时跳过联网验证，无法确认服务监听时跳过线路验证。遇到未完成的变更时先查看 `recover`。**公网入口和实际出口 IP 需从外部设备确认。**

| 结构化命令 | 输出 |
| --- | --- |
| `doctor --json` | `ok`、修订号、核心版本、端口、区域、`checks` 检查项、`sni` 采样和 `routes` 线路结果。未执行的采样不输出 |
| `verify --json` | 只检查本机转发所需的服务状态和线路，不检查防火墙或单独采样 SNI |
| `sni check --json` / `sni best --json` | `results` 含站点、是否通过、成功次数、总采样数、平均耗时和可用的证书到期时间。`best` 成功时还返回推荐站点 |

检查项用 `id` 定位，线路用 `kind` 区分 `upstream` 和 `direct`，中转还含 `name`。状态 `pass`、`fail`、`skipped` 分别表示通过、失败、跳过。线路的 `reason` 可区分准备失败、单条超时、整批时间耗尽和转发失败。解析参数后，检查失败仍会输出 JSON，并返回非零退出码。`protocol` 与 `exit_protocol` 标识两段协议，`entry_auth`、`certificate_trust`、`upstream_connection` 和 `target_access` 分别描述认证、信任、上游和目标。SOCKS5/HTTP(S) 上游失败时，`upstream_connection` 会进一步区分 `pass`、`auth_failed`、`refused` 和 `unreachable`。无法定位的阶段显示 `unconfirmed`。输出可能含主机地址、站点和标签，不含访问凭据。

## 检查连接

使用 `sudo /usr/local/bin/xrayctl sni check` 确认服务器能否直连当前目标。再用 `sudo /usr/local/bin/xrayctl verify` 确认本机客户端能通过运行中的节点完成相同的 TLS 握手。两项检查都不会更换 SNI。若两项均通过但外部设备连接失败，请检查客户端导入的配置、DNS、云安全组和端口映射。

`verify` 在每批验证开始时统一校验核心、解析目标地址，最多同时验证 2 条线路。每条线路最多 15 秒，整批共用 60 秒。单条失败后继续检查其余线路，按入口协议和上游名称排序输出，各入口的直出排在中转之后。总时间用尽时会标明未执行的线路。只要有线路未通过，命令就返回非零退出码。

```bash
sudo /usr/local/bin/xrayctl status --json=false
sudo systemctl status xrayctl.service
sudo journalctl -u xrayctl.service -n 50 --no-pager
sudo firewall-cmd --get-active-zones
```

自动化使用 `sudo /usr/local/bin/xrayctl status`。程序能完成检查时，会输出以下字段。若状态文件、服务单元或配置有冲突，可能直接报错，请同时检查退出码和标准错误。

| 字段或现象 | 如何判断 |
| --- | --- |
| `active`、`enabled` | 服务是否运行、是否开机自启。异常时先查看服务日志 |
| `listening`、`port` | systemd 主进程是否持有该端口的监听套接字 |
| `hy2_mode`、`hy2` | 入口模式和启用后的 UDP 端口、监听、运行时规则、永久规则与证书信任信息 |
| `zone`、`zone_active` | 保存的区域及其是否仍在 firewalld 活动区域列表中。若为 `false`，即使两层规则仍在，命令也会返回非零退出码 |
| `runtime`、`permanent` | 保存的区域内是否分别存在运行时规则和永久规则 |
| `version`、`bundled_version` | 托管单元使用的核心版本及 CLI 随附的目标版本 |
| `revision`、`previous_revision` | 当前和上一修订的完整编号。没有上一修订时后者为空字符串 |
| `upstreams`、`direct`、`direct_display_name` | 同预览中的上游列表、直出设置和显示名。只展示当前配置，使用 `verify` 检查实际连通性 |
| `external: unverified` | 未验证外部可达性。检查 DNS、云安全组、NAT 和客户端地址，再从其他设备连接 |
| 目标站点检查失败 | 核对授权域名、IPv4、系统 CA、TLS 1.3 和 HTTP/2。目标不能指向本机 |
| 状态与配置不一致 | 先核对服务单元和当前修订，避免覆盖手工修改。若存在 `.pending`，按下文恢复 |

如果网卡切换了区域，请用 `firewall-cmd --get-active-zones` 确认入站网卡所在区域。多个区域同时活动时，`zone_active` 只能确认指定区域仍在列表中。需要更换区域时，先用 `plan --zone 区域名` 预览，再用 `up --zone 区域名` 应用。

## 导出客户端凭据

```bash
sudo /usr/local/bin/xrayctl export
sudo /usr/local/bin/xrayctl export --format uri --output ./node.txt
sudo /usr/local/bin/xrayctl export --format json --output ./client.json
```

默认导出 `vless://` 链接，复制后在支持 VLESS、REALITY 和 Vision 的客户端中从剪贴板导入。客户端 JSON 为客户端本机提供 `127.0.0.1:10808` 的 SOCKS 入口。

升级 xrayctl 后可直接重新导出，无需运行 `up`。以下格式只影响导出文件，保留入口凭据和路由。

### 多个客户端共用一个订阅地址

1. 用 `sudo /usr/local/bin/xrayctl export --format universal --output ./nodes.jsonl` 导出。每条线路一行，支持 `--direct` 或 `--upstream 名称`。把一台或多台服务器的内容逐行粘贴到同一个 Sub-Store 本地订阅源，替换同一批线路的旧记录。
2. 运行 `/usr/local/bin/xrayctl export --format universal-script`，将完整输出粘贴到该订阅的「脚本操作」（Script Operator）中，保存一次即可。脚本不含凭据，只处理带 `_xrayctl` 标记的节点，输出时移除标记。小火箭省略 `support-x25519mlkem768`，Stash 保留该提示。省略脚本时，小火箭也会收到该提示。
3. 给各客户端填入同一个订阅地址。保留鉴权信息，去掉固定客户端的路径后缀及 `target`、`platform` 参数。[Sub-Store 根据请求头识别客户端](https://github.com/sub-store-org/Sub-Store/blob/master/backend/src/utils/user-agent.js)并转换格式。若客户端隐藏了身份或代理改写了 User-Agent，可为该客户端单独指定 `target=Stash` 或 `target=ShadowRocket`。

后续更新只需替换节点内容。客户端需支持 VLESS、REALITY 和 Vision。订阅地址和节点内容均须保密。

### 单独导入和双份配置

| 导出命令 | 用途 |
| --- | --- |
| `xrayctl export --format shadowrocket` | 小火箭直接导入。沿用旧版 VLESS 参数，省略 `support-x25519mlkem768` |
| `xrayctl export --format stash` | 与默认 `uri` 相同，链接带 `support-x25519mlkem768=true` |
| `xrayctl export --format substore --output ./nodes.json` | 供这两个客户端共用的 Sub-Store 本地订阅源。将文件全文替换到源内容中，保留原有的两个订阅地址并刷新，无需脚本 |
| `xrayctl export --format substore-jsonl --output ./nodes.jsonl` | 每行一个完整的节点对象，每条线路占两行。多台服务器的 JSONL 内容可以逐行拼接后粘贴到同一个本地订阅源，无需加逗号或数组括号 |

`substore` 和 `substore-jsonl` 包含每条线路的两份同名配置。[Sub-Store 按目标过滤](https://github.com/sub-store-org/Sub-Store/blob/master/backend/src/core/proxy-utils/index.js)后，`target=Stash` 的 `reality-opts` 带握手提示，`target=ShadowRocket` 省略该字段。源预览可能提示重名，保留两份，避免在过滤前去重或启用 `includeUnsupportedProxy`。这两个目标最终应只看到每条线路一次。如果转换器未按目标过滤，使用对应客户端的链接直接导入。

- **链接、JSON 和 JSONL 都是访问凭据。** 避免写入日志、工单或公共终端。导出不包含服务器私钥。
- `--output` 在目标目录写完权限为 `0600` 的临时文件后，通过硬链接一次性创建目标文件。已有文件不会被覆盖。目标文件系统需支持硬链接。
- `up` 和 `rollback` 即使省略 `--show-uri` 也会生成链接。该选项只在正式执行时用于可信交互终端。

## Hysteria2 应急入口

默认只启用 VLESS。已有节点先用 `plan --hy2` 预览，再用 `up --hy2` 启用同一 Xray 进程的 UDP 入口。首次默认跟随 TCP 端口，`--hy2-port same` 恢复跟随，`--hy2-port 8443` 固定 UDP 端口。即使两个端口号相同，数字仍表示固定。以后省略参数保留设置。只开放本机入口所需的安全组和 NAT 映射，上游端口由链接指定。

入口标签用地区代码，例如 `HK` 或 `HK01`。首次启用任一段 Hy2 后，`list` 按两段协议标明日常和应急线路。`xrayctl-HK01VtoTW01H-k2N9` 表示 VLESS 连接香港，再经 Hy2 到台湾，`xrayctl-HK01Hdirect-x9P1` 表示 Hy2 连接香港后直出。以 `TW-V` 和 `TW-H` 两个上游为例，选定出口后只切换发生故障的一段。

| 线路 | 导出命令 |
| --- | --- |
| 日常中转 | `xrayctl export --protocol vless --upstream TW-V` |
| 只切换客户端到入口 | `xrayctl export --protocol hy2 --upstream TW-V` |
| 只切换入口到落地 | `xrayctl export --protocol vless --upstream TW-H` |
| 两段均用 Hy2 | `xrayctl export --protocol hy2 --upstream TW-H` |
| 已授权的本机直出 | `xrayctl export --direct` 或 `xrayctl export --protocol hy2 --direct` |

提前单独保存并测试应急链接。客户端手动切换后，已有连接可能要重建。直出会改变出口，不能作为中转的自动后备。使用 Hy2 的每一段都需要 UDP 可达。`up --no-hy2` 停用本机 UDP，保留 VLESS 经 Hy2 上游的线路。重新启用会签发新的入口凭据，恢复旧凭据请回滚到对应修订。

默认自签证书有效期一年，`status` 显示指纹和到期时间，并在到期前 30 天内给出续期提醒（`doctor` 也会同步提示）。通过可信渠道核对指纹。自签 [Hy2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/) **仅输出 `pinSHA256` 证书指纹，不携带 `insecure=1`**，请勿手工添加 `insecure=1` 降低证书校验强度，且仅可交给强制校验该指纹的客户端。Xray 客户端优先使用 `--format json`，直接固定证书。无法确认第三方格式保留指纹时禁止导出。受信任证书可用 `--hy2-certificate` 提供 PEM 链、`--hy2-key` 提供私钥文件（权限 0600，均须为普通文件而非符号链接；使用 Certbot 时请指向实际归档文件或复制为独立文件），`--hy2-sni` 指定证书匹配的域名，默认使用入口地址。证书和私钥保存到受保护的修订中，更新文件后需重新导入。

用 `plan --rotate-hy2-certificate` 查看换发自签证书的影响，执行前通知所有引用该入口的客户端与中转服务器，换发后更新指纹并复测。仅换一条 Hy2 密码可用 `up --rotate-hy2-password TW-V`，直出用 `@direct`。修改服务端配置会重启共享进程。

## 服务端中转

本节介绍入口机手工配置。若要在控制机统一分配并按订阅发布，请按[集群静态上游指南](cluster-static.md)操作。集群下发只允许公网目标，本地 WARP 等回环代理仍由入口机维护。

每条线路通过独立的 VLESS UUID 或 Hy2 密码选择落地。先在各落地用 `export --output` 导出单条链接，安全传到入口服务器，或将第三方 SOCKS5/HTTP(S) 代理链接写入私有文件。文件必须是 root 所有的普通文件，建议权限 `0600`。支持以下上游格式：

- xrayctl 导出的 VLESS + REALITY + Vision TCP 链接（兼容不带握手参数的旧链接）；
- 单端口 `hysteria2://`、`hy2://` 链接，使用证书指纹或系统 CA 验证；
- SOCKS5 代理链接：`socks5://[user:pass@]host:port`（兼容 `socks://`、`socks5h://` 及 v2rayN `socks://BASE64(user:pass)@host:port`），允许指向 `127.0.0.1` 等本机回环代理（如 WARP），UDP 转发能力标记为 `unverified`；
- HTTP / HTTPS 代理链接：`http://[user:pass@]host:port`、`https://[user:pass@]host:port[?sni=...&pinSHA256=...]`。HTTPS 代理默认用系统 CA 校验证书，禁止 `insecure=1`，自签证书需提供 `pinSHA256`。HTTP(S) 上游不支持 UDP（`unsupported`）。

公网明文代理（SOCKS5 和 `http://`）在入口到上游段不加密认证信息与目标域名，公网无认证代理需确认上游按来源 IP 授权，`upstream add --dry-run`、`plan` 和正式应用都会对此给出提示。SOCKS5 与 HTTP(S) 出口通过 VLESS 入口接入时属于日常线路，默认导出包含它们。出口协议代号分别为 `S` 和 `P`（如 `xrayctl-HK01VtoUS01S-b5D1`、`xrayctl-HK01VtoUS01P-c9F4`）。请确认落地允许来自入口的连接，避免相互转发。

先用 `up` 部署好入口节点（指定 `--host` 和 SNI 来源，`--target` 仍用于入口自身的 REALITY 回落），再用 `upstream add --name 美国 --file /root/us.uri --dry-run` 预览添加上游，确认后去掉 `--dry-run` 执行。多条落地按名称依次添加；`up` 与 `plan` 只负责入口配置，不修改已有上游列表。

**同时保留入口直出**　首次添加上游时加 `--allow-direct`，已有中转可单独运行 `plan --allow-direct` 和 `up --allow-direct`。用 `up --no-direct` 仅停用直出，至少要保留一个上游。两个开关互斥，省略时保持原设置。直出与中转共用入口端口，只有选用直出链接的客户端才从本机出站。

**客户端链路名称**　单机和集群使用同一格式。以 `--tag CN-control` 为例，首次预览显示 `xrayctl-CN01Vdirect-待生成`，部署后直出名称如 `xrayctl-CN01Vdirect-A7k2`，经 `US01` 中转的名称如 `xrayctl-CN01VtoUS01V-m3Q8`。四位后缀包含字母和数字，同一线路重复导出、切换客户端格式或修改入口标签时保留后缀。

单机从入口标签和手工上游名称分别提取地区与编号。省略序号默认用 `01`，未识别出地区时用 `ND01`。独立地区标签优先，复合标签 `CN-control` 与分开传入 `--tag CN --tag control` 的地区和辅助标签相同。`tag list` 保留原始写法。入群后以控制机实际分配的节点编号为准，编号已占用时可能与单机显示不同。

从旧修订执行 `list`、`export` 或 `--show-uri` 也使用新名称。历史修订的 `uri.txt` 和 `status` 仍反映该修订的原始名称。用 `plan` 预览、`up` 保存新名称，无需重新指定上游。仅改显示名会保留原凭据，健康服务无需重启。更改上游名称会改变线路身份。

- **增删改与保留**　本机手工上游通过 `upstream add`、`update`、`remove`、`clear` 和 `prune` 管理，执行 `up` 保留已有上游列表。名称区分大小写，支持中文、字母、数字和 `_.-`，须以字母或数字开头，最长 64 个字符。
- **入口凭据**　仅添加普通命名上游时，开启直出可沿用原直连凭据。使用保留名 `default` 的 VLESS 上游会接管原入口凭据，直出改用独立凭据。Hy2 上游使用独立的应急凭据。移除 `default` 并保留其他上游时，继续使用独立直出身份。`upstream clear` 不能解除集群静态上游的直出保护。
- **链接有效期**　同名且协议不变时，更换落地保留入口链接，删除线路会停用它。删除后重新添加应急线路时需再次导出。直出开关随修订回滚。
- **导出**　默认 `export`、`--show-uri` 与 `uri.txt` 只包含日常线路，每行一条，直出排在中转之后。用 `export --direct` 单独导出直出链接，或用 `export --upstream 日本` 选择中转。多条线路时导出 `--format json` 必须选择其一。修订内的 `client.json` 优先采用首条日常线路。若仅有应急线路，该文件保留第一条的配置供核心校验，`uri.txt` 为空，默认导出会报错。上游凭据只写入受保护的节点和服务端配置，历史修订也会保留它们。
- **切换与故障**　`plan` 和 `--dry-run` 不连接上游。正式部署先在激活前对 VLESS 落地做 TCP 端口检查，对 SOCKS5/HTTP(S) 落地做原生协议握手与认证检查（最多同时检查 4 条，每条最多 5 秒，整批共用 15 秒）；随后由本机核心对 Hy2 与 SOCKS5/HTTP(S) 落地完成端到端转发预检。更新服务后按 `verify` 的并发数和时限验证转发。任一失败即取消其余检查，等待验证客户端退出后回退。运行期间落地故障不会切换到其他出口或直连。更改出站会重启服务，已有连接可能中断。

## 修改配置与回滚

以下是分别执行的示例。先预览预期变更，再选取需要的命令。

```bash
sudo /usr/local/bin/xrayctl plan --port 54433
sudo /usr/local/bin/xrayctl up --port 54433
sudo /usr/local/bin/xrayctl up --rotate-port --port-range 52000-52999
sudo /usr/local/bin/xrayctl up --rotate-sni --sni-file domains.txt
sudo /usr/local/bin/xrayctl up --host node.example.com
sudo /usr/local/bin/xrayctl up --tag "香港" --tag "01"
```

- **入口标签** 单机使用 `--tag "香港" --tag "02"` 或 `--tag HK02` 时，直出显示为 `xrayctl-HK02Vdirect-A7k2`。辅助标签保存在修订中，不拼入链路名。每个参数支持中文和内部空格，最多 128 个字符。去除首尾空白后完全相同的标签只保留第一次出现的位置。
- 用 `plan --tag "01"` 预览。省略 `--tag` 保留原标签，`up --tag ""` 清空标签，标签随修订回滚。旧版自定义名称在首次追加时作为第一个标签保留。
- `export` 和 `--show-uri` 生成的 VLESS 链接会带上显示名。仅改名时无需重启健康服务，也不改变客户端 JSON。已导入的节点可在客户端改名或重新导入链接。
- 重复执行 `up` 默认复用 UUID、密钥、short ID、端口、SNI、区域和地址。仅更新客户端连接地址时，健康服务不会重启。
- 轮换端口时需再次指定范围。范围内没有其他可用端口就会失败。若旧 SNI 已从候选文件移除，需用 `--rotate-sni` 明确更换。
- 端口、SNI 或主机地址改变后，请重新导入链接。更换端口或区域会清理本工具管理的旧规则，保留预先存在的非托管规则。

**撤销成功提交的变更** 时，先用 `sudo /usr/local/bin/xrayctl rollback --dry-run` 核对，再执行 `sudo /usr/local/bin/xrayctl rollback`。该命令在当前和上一份成功修订之间切换。默认回滚和指定编号回滚都会在预览和执行前核对目标修订的全部文件，文件缺失或内容不符时停止。旧端口须可用，旧站点须再次通过检查。核心版本不变。

### 自动化部署与重试

用 `up --non-interactive` 部署，首次提供地址和站点来源。以退出码判断成功，再读取 `status` 的 JSON。配置、服务和规则已符合预期时，重复执行会复查健康状态，跳过事务记录和服务重启。预检和复查时同一主进程仍持有监听端口，就无需重新等待 5 秒。新启动、重启或监听中断后仍需完整的稳定检查。缺失的托管规则会补齐。需要重复执行同一目标时，避免使用 `--rotate-port` 和 `--rotate-sni`。

若自动化中断后提示“服务端配置已被改动，未覆盖”，先运行 `xrayctl plan --force` 或 `xrayctl up --force --dry-run --json`。确认可丢弃文件中的手动改动后，运行 `xrayctl up --force --non-interactive`。如需继续原部署，预览和执行时都带上原来的目标参数。

`--force` 根据已校验的当前修订和本次参数重新生成托管的 `server.json`。发生覆盖时会重启服务，已有连接可能中断。配置一致时，重复执行不会因 `--force` 额外重启。它不会接管未知服务、覆盖符号链接或跳过修订校验。若存在 `.pending`，请先[恢复中断的变更](#恢复中断的变更)。强制覆盖中断后，未提交的变更按原修订恢复，手动改动不会恢复。

更新前保存 `status` 中的 `revision` 作为 `TARGET_REVISION`，整个回滚任务及其重试都使用这一个值。每次重读 `previous_revision` 会在成功回滚后得到不同的目标。

```bash
sudo /usr/local/bin/xrayctl rollback --revision "$TARGET_REVISION" --dry-run --json
sudo /usr/local/bin/xrayctl rollback --revision "$TARGET_REVISION"
```

目标必须是当前节点仍保留、文件完整的修订，编号为 64 位小写十六进制。传入空值、其他节点的编号或已清理的修订会报错。已到达目标时再次执行保留现有回滚历史。未指定编号的 `rollback` 仍会切换修订，不适合自动重试。

## 恢复中断的变更

出现 `selection.json.pending` 时，先确认没有部署操作仍在执行。若记录仍存在，预览恢复范围。

```bash
sudo /usr/local/bin/xrayctl recover
```

确认后执行 `sudo /usr/local/bin/xrayctl recover --apply`，再用 `status` 核对结果。已提交的变更仅清理记录。未提交的变更会尝试恢复原服务和规则。首次部署失败还会核对并清理本次新增的修订和独立核心，保留原有文件及已启动的 firewalld。若本来没有节点，恢复后 `status` 提示没有部署记录是预期结果。

**经本机 Xray 登录时，恢复可能中断 SSH。** 检测到 SSH 或 sudo 会话且需要还原服务时，`recover --apply` 通过 `systemd-run` 将任务交给独立的 `xrayctl-recover.service`。终端在线时会等待结果，任务启动后断线也会继续。重连后用 `sudo journalctl -u xrayctl-recover.service -b -n 30` 查看结果，等任务结束再运行 `sudo xrayctl recover` 检查剩余变更。如果恢复会停掉唯一代理入口，请事先准备云控制台或独立的管理连接。

恢复失败时保留记录，排除故障后可重试。请勿手工删除 `.pending`、锁或相关修订。断电、文件损坏或其他管理员并发更改都可能需要人工核对。若不再需要原节点、希望跳过旧服务重启直接彻底清理该中断变更及其关联端口，可先用 `sudo /usr/local/bin/xrayctl uninstall --resolve-pending [--purge]` 预览，确认后加 `--apply` 拆解。

### 状态文件与恢复范围

默认目录为 `/var/lib/xrayctl/`。服务单元位于 `/etc/systemd/system/`，独立核心位于 `/usr/local/bin/xrayctl-core-<版本>`。

| 相对路径 | 管理与恢复 |
| --- | --- |
| `selection.json`、`selection.json.pending`、`selection.json.lock` | 当前选参、未完成的本机变更与文件锁。用 `recover` 预览，状态不匹配时先排查 |
| `server.json`、`revisions/<编号>/` | 运行配置与历史修订包含密钥和访问凭据。修订目录权限为 `0700`，敏感文件为 `0600`，清理中的 `.pruning-<编号>` 也可能含有凭据 |
| `mesh/` | 集群信任、签发密钥、凭据库、订阅和节点状态。控制机的 `static-vault.json` 与入口的 `static.key` 仅供 root 使用，禁止公开或提交到仓库 |
| `mesh-leave.pending` | 退群事务中断时，排除故障后继续 `mesh leave --apply`。控制机保留的 `mesh-leave-backup-*` 仍包含 CA 等敏感材料 |

## 清理与卸载

下表列出的命令均为预览（均支持 `--json` 输出结构化预览或执行报告，不含任何访问凭据）。确认后在原命令末尾加 `--apply`。**删除修订不可撤销。**

| 预览命令 | 确认执行后的结果 |
| --- | --- |
| `sudo /usr/local/bin/xrayctl prune` | 保留当前及上一修订，清理其余内容可验证的修订 |
| `sudo /usr/local/bin/xrayctl uninstall` | 停止并禁用服务，移除托管单元、当前服务端配置、选参状态和本工具管理的 TCP/UDP 防火墙规则；逐条列明保留的非托管规则并审计历史修订遗留端口。保留独立核心和历史修订 |
| `sudo /usr/local/bin/xrayctl uninstall --remove-core` | 额外删除全部摘要匹配的固定版本独立核心（含核心升级遗留的旧版本）。卸载提交后才执行，清理失败可单独重试 |
| `sudo /usr/local/bin/xrayctl uninstall --purge` | **一步完整清理**：先事务性卸载节点、服务与托管端口并验证端口释放；提交后再清理全部可验证的历史修订（含 `.pruning-*`）、全部固定版本独立核心，以及仅剩状态锁时的空 `revisions/`、`selection.json.lock` 和 `/var/lib/xrayctl` |
| `sudo /usr/local/bin/xrayctl uninstall --force [--purge]` | 允许移除内容已与当前修订偏离的托管 `server.json`（沿用 `up --force` 的预检 SHA-256 精确校验），仍严格拒绝被修改的服务单元或符号链接 |
| `sudo /usr/local/bin/xrayctl uninstall --resolve-pending [--purge]` | 校验 `selection.json.pending` 后直接拆解中断的变更及其关联服务与新旧托管端口，无需先运行 `recover` 重启故障旧服务 |
| `sudo /usr/local/bin/xrayctl prune --all` | 仅限没有已部署节点时，清理所有可验证的修订及其中的凭据 |

**一步完整清理示例**：

```bash
sudo /usr/local/bin/xrayctl uninstall --purge
sudo /usr/local/bin/xrayctl uninstall --purge --json
sudo /usr/local/bin/xrayctl uninstall --purge --apply
```

若需要连同 CLI 本体一并移除，完成上述清理后再按安装方式执行：RPM 安装使用 `sudo dnf remove xrayctl`，单文件安装删除 `/usr/local/bin/xrayctl`。

**`uninstall --json` 与 `prune --json` 字段说明**（仅输出公开运维元数据，不含 UUID、私钥、Short ID、Hy2 密钥/密码或上游凭据）：

| JSON 字段 | 含义 |
| --- | --- |
| `ok`、`applied`、`mode` | 检查或执行是否成功、是否已实际写入（`false` 为预览）、清理模式（`uninstall`、`remove_core`、`purge`） |
| `pending_resolved` | 仅在使用 `--resolve-pending` 拆解 `.pending` 时为 `true` |
| `firewall_mode` | `online`（`firewall-cmd`）、`offline`（`firewalld` 已停止，使用 `firewall-offline-cmd` 处理永久规则）或 `skipped`（无须操作防火墙） |
| `service` | 托管单元名、`status`（`remove`、`removed`、`absent`）、卸载前运行/自启状态、`force_server_config` 及卸载后的 `ports_released` |
| `firewall` | 逐条列出 `zone`、`port`、`protocol`（`tcp`/`udp`）、`layer`（`runtime`/`permanent`）、`managed` 和 `action`（`remove`/`removed`、`already_absent`、`keep_unmanaged`、`absent`、`skipped_offline`、`zone_removed`） |
| `residual_ports` | 历史修订曾用但仍在 firewalld 中开放的端口列表（`source: historical_revision`、`action: audit_only`，仅审计提示、不自动删除） |
| `files`、`cores`、`directories` | 涉及的单元/配置/状态文件、固定版本独立核心以及 `revisions/`、`.lock` 和 `/var/lib/xrayctl` 的清理或保留状态 |
| `revisions` | `--purge` 模式下的 `planned`、`removed`、`resumed`、`skipped` 与 `skipped_items` |
| `warnings`、`external`、`next_steps` | 保留的非托管规则/历史端口/异常文件告警、外部网络未验证标识（`unverified`）及后续人工核查建议 |
| `prune --json` 字段 | 包含 `ok`、`applied`、`all`、`planned`、`removed`、`resumed`、`skipped`、`revisions`（修订号列表）和 `skipped_items` |

**端口清理与审计语义**：
- 清理逐条列出每个端口在 `runtime` 和 `permanent` 层的归属与动作（`remove`、`already_absent`、`keep_unmanaged`、`absent`、`skipped_offline`、`zone_removed`）。部署前已存在的非托管规则绝不会自动删除，但会显式输出警告提醒该端口仍对外开放。
- 若 `firewalld` 当前未运行（退出码 252），清理**不会自动启动 `firewalld`**（避免意外激活永久策略阻断管理连接），而是通过 `/usr/bin/firewall-offline-cmd` 离线查询并移除受管的永久端口规则。
- 若原防火墙区域已被删除（`INVALID_ZONE`），经确认区域已不存在后将跳过对应规则而不会卡死清理。
- 卸载提交前会复核目标规则已清除、托管单元已彻底卸载且原服务主进程已释放 TCP/UDP 监听套接字；同时对历史修订曾用过但仍在 firewalld 中开放的端口执行只读审计并输出核查提示（不自动删除）。云安全组和 NAT 映射需人工同步回收（`external: unverified`）。

**清理中断后**，重新执行对应的预览或 `--apply` 命令即可幂等续清。`--purge` 在卸载提交后才开始删除修订与核心，中断后重跑 `uninstall --purge --apply` 会自动续清剩余 `.pruning-*` 修订、核心和空目录，无需 `recover`。

清理会跳过手工改动、存在链接、含额外文件或没有清理标记的残缺目录，并在存在异常或未知文件时自动保留对应目录与 `.lock` 同时列出保留原因。清理不会移除 `/etc/xrayctl/sni.d/` 用户资产、其他 Xray 服务或 CLI 本体；如需移除 CLI，请另行执行 `sudo dnf remove xrayctl` 或删除 `/usr/local/bin/xrayctl`。再次部署会生成新凭据。

## 集群自动发现与声明式编排

控制机通过 [cluster.example.yaml](../cluster.example.yaml) 编排直出、集群中转和第三方静态上游。外部 Sub-Store 使用[独立凭据文件](../substore.secret.example.yaml)。下列步骤演示首次建群，已有集群可直接阅读[静态上游分配与纯静态订阅](cluster-static.md)。

**五步端到端运维流**：

```bash
# 1. 控制机（兼任入口）初始化基础 VLESS + 地区 tag（省略 --host 自动探测公网 IPv4）并建群（单机即可直接代理，控制机直用公网 IPv4）
/usr/local/bin/xrayctl up --auto-sni --tag HK
/usr/local/bin/xrayctl mesh init --role entry

# 2. 初始化模板，按需导入 0600 私有 Sub-Store 凭据，预览并应用
/usr/local/bin/xrayctl mesh spec init-template --output /etc/xrayctl/cluster.yaml
/usr/local/bin/xrayctl mesh sub set --file /root/substore.secret.yaml
/usr/local/bin/xrayctl mesh validate --file /etc/xrayctl/cluster.yaml
/usr/local/bin/xrayctl mesh diff --file /etc/xrayctl/cluster.yaml
/usr/local/bin/xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --dry-run
/usr/local/bin/xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --wait
/usr/local/bin/xrayctl mesh sub test

# 3. 签发复制即用短期入群口令（默认 root 环境免 sudo；--role auto 按 roleByRegion 自动赋角色）
/usr/local/bin/xrayctl mesh token create --role auto --ttl 2h --uses 5 --print-join-command

# 4. 新节点仅需初始化基础 VLESS + 地区 tag（自动探测公网 IPv4），粘贴加入口令回车即自动编号、派生协议与挂载上游
/usr/local/bin/xrayctl up --auto-sni --tag TW

# 5. 查看全网收敛状态、节点详情、事件与全局巡检
/usr/local/bin/xrayctl mesh rollout status
/usr/local/bin/xrayctl mesh node describe HK01
/usr/local/bin/xrayctl doctor --cluster
```

新模板仅启用 `direct-nodes`，默认匹配 HK、SG、US。使用 Sub-Store 时请先建好同名本地订阅。仅本地使用可跳过 `mesh sub set` 和 `mesh sub test`。示例 5 默认注释，避免首次应用时要求第三方凭据。已有 YAML 不会自动更新。

`mesh sub test`、`mesh sub diff` 和 `mesh sub sync` 默认只处理启用的订阅。指定 `--subscription` 时，名称为空、不存在或已停用均返回非零，预览和正式同步采用相同规则。全部停用时批量操作也会提示没有可处理的订阅。

`mesh sub status` 按已应用的声明列出订阅。`enabled: false` 的组显示为 `Disabled`。从声明中移除的组只保留待确认的远端退役提示。应用声明或执行不带 `--subscription` 的 `mesh sub sync --apply` 时，控制机会清理已移除组的本地快照和无待确认事项的推送记录，保留 Sub-Store 上的原有内容。

更换 Sub-Store 后端地址或订阅目标后，原目标的确认记录不再计入同步成功。运行 `mesh sub sync --apply` 推送到新目标。控制面状态更新或订阅发布失败时，`upstream sync --apply` 返回非零退出码，`--json` 输出保留 `substore_errors`。使用自定义 `credentialsFile` 时请自行维护该文件，`mesh sub set` 和 `mesh sub clear` 不会覆盖或删除它。

### 集群观测

在控制机运行 `xrayctl dashboard`。默认每 3 秒刷新，`--interval` 最短为 1 秒。↑/↓ 或 J/K 选择和滚动，Enter 查看节点或线路详情并返回，L 查看全网线路列表，S 查看订阅（含基准覆盖率与健康数量），A 查看告警，E 查看近期事件，R 刷新，Q 退出。`--once` 或非交互终端只输出一份快照。所有看板刷新和查询命令只读快照，不触发探测。运行时间是节点上次采集的主机开机时长。

**线路可观测性与影响分析（v1.10）**：

| 命令 | 用途 |
| --- | --- |
| `xrayctl mesh routes [--issues \| --unhealthy] [--node 编号] [--exit 目标] [--protocol 协议] [--source 来源] [--subscription 订阅名] [--json]` | 按入口、出口与协议稳定列出全网逻辑线路的配置状态、健康状态、最近握手耗时、最近检查时间与关联订阅 |
| `xrayctl mesh explain --subscription <订阅名> [--json]` | 展开配置修订基准、当前匹配、有效上报、新鲜验证成功、去重、截断、最终输出及相对基准缺失/新增原因 |
| `xrayctl mesh explain --route <ROUTE_ID> [--json]` | 查看单条线路的三维独立状态（配置 / 健康 / 订阅）、验证样本来源、窗口成功率、握手耗时、故障阶段及排查建议 |
| `xrayctl mesh node describe <节点编号> --impact [--json]` | 评估维护该节点对依赖入口、预计影响线路、当前已缺失线路及受影响订阅的范围 |
| `xrayctl mesh policy local [--enable-route-probe \| --disable-route-probe] [--json]` | 在本机按需启停低频线路轮巡（默认关闭，使用独立 `xrayctl-route-probe.timer`，纯控制机 `role=none` 跳过） |

线路健康样本来自已提交的部署验证、本机 `verify` / `doctor` 以及按需开启的低频轮巡（每 2 分钟附加 0–20 秒随机延迟，单次预算 1 条线路、超时 10 秒，同线路常规间隔至少 10 分钟，首次失败标 `Suspect` 并优先复查，连续两次有效失败标 `Unhealthy`；验证器启动、目标 DNS 解析或部署锁冲突记为环境观测异常，不计入线路失败次数）。成员机在已有心跳中附带脱敏精简摘要，观测变化不触发配置重编译、服务重启或订阅推送，也不自动摘除线路或改写订阅。

**订阅可靠性与远端差异核对（v1.11）**：

| 命令 / 配置 | 用途 |
| --- | --- |
| `cluster.yaml` `substore.publishGuard` / `subscriptions[].publishGuard` | 按集群默认或按单条订阅设置非空发布保护：`minRoutes`（最低条数）、`minRatio`（相对有效基线的最低比例 `0–1`）、`action`（`hold` 暂缓远端推送或 `warn` 仅告警继续推送，配置阈值时默认 `hold`）、`countMode`（`publishable` 可发布数、`exclude_unhealthy` 扣除确认故障数、`healthy` 新鲜验证成功数，默认 `publishable`） |
| `xrayctl mesh sub diff [--subscription <名称>] [--check] [--json]` | 只读 `GET` 核对远端 Sub-Store 内容与本地当前聚合、本地磁盘快照及 `meta.json` 推送记录的差异（识别 `in_sync`、`pending_push`、`publish_held`、`remote_drifted`、`remote_matches_unrecorded`、`snapshot_drifted`、`remote_error`），仅输出脱敏条目名与摘要，绝不输出 URI 或凭据；追加 `--check` 在存在不一致时返回非零 |
| `xrayctl mesh sub sync [--subscription <名称>] --apply --force` | 管理员确认非空缩减可接受或需覆盖远端漂移时，人工绕过 `publishGuard` 强制推送（`emptyGuard` 的 0 条保护仍保持独立生效） |

发布保护遵循**撤权优先**原则：当节点临时离线、未收敛或确认故障导致可用线路跌破阈值时，`action: hold` 会保留远端上次已确认内容并将本地状态标记为 `Held`（本地快照仍正常更新）；一旦远端已推送内容中仍包含已吊销/踢出节点、角色降级节点、已撤权或轮换的集群静态上游，或被 `cluster.yaml` 移除授权的线路，系统会强制绕过暂缓立即推送并写入 `SubStoreGuardBypassedForRevocation` 审计事件与 `subscription_guard_bypassed` 告警。推送前 `Inspect` 若发现远端内容已偏离本地上次推送记录，也会自动记录 `SubStoreRemoteDriftDetected` 事件。

**集群升级与控制机灾备核验（v1.12.6）**

控制机备份必须逐文件记录 SHA-256 和大小，仅旧版退群清单可省略。恢复预览会核对同集群的现行成员角色、维护排空授权、入群令牌撤销和使用次数。若备份与当前排空状态不同，须保留最新决定并确保根信任与成员状态一致。请检查 `safe_to_restore` 和 `conflicts`，不可仅凭退出码决定恢复。备份中的 `tokens.json` 仅供核对，恢复时保留现行令牌库或初始化空库，按需重新签发。

节点仍处于排空状态时，即使版本已达标，也应先通过 `upgrade verify` 再解除排空。静态授权定时器须已加载、运行且持久启用，定时器及服务须从受管路径加载且无异常覆盖配置。

`doctor` 和控制机的 `doctor --cluster` 用 `static_guard_execution` 单独报告本机静态授权任务最近一次执行结果，以及本次系统启动后可确认的最近成功时间。任务失败会使巡检返回非零。未执行或查不到结果时显示 `unknown`，无法确认成功时间时省略 `last_success_at`。

排空、解除排空、角色变更、踢出、吊销或清理节点后，如审计写入、状态汇总或订阅同步报错，命令返回非零。踢出或吊销提交后，单独的审计写入失败不会阻断撤权协调和订阅更新。若 JSON 中 `local_committed=true` 且 `partial_failure=true`，请先核对失败项和当前状态，避免重复操作。

控制机上的 `mesh alerts` 和 `doctor` 通过 `security_audit_integrity` 报告安全审计日志异常。若 `security-audit.jsonl` 含重复字段、标准字段大小写错误或必填字段缺失等无效记录，审计读写会报告行号并保留原文件。请先安全归档原件，再核查损坏原因。

| 命令 | 用途 |
| --- | --- |
| `xrayctl mesh upgrade preflight [--target-version vX.Y.Z] [--json]` | 只读预检混合版本兼容性、未决事务（`.pending`、`static-purge.pending`）、`control.keys.json` 就绪状态、`ExitEndpointsProof` 抗降级风险、明文 `static-vault.json` 与 `static.key` 绑定、Xray-core 版本差异、旧版 `subscriptions/meta.json` 与控制面 `offlineGrace` 窗口；存在阻断项时返回非零退出码。`doctor --cluster` 同步包含非破坏性的 `upgrade_compatibility` 巡检项（仅在真实阻断项或活跃节点 Agent 与 CLI 不一致时失败） |
| `xrayctl mesh upgrade plan [--target-version vX.Y.Z] [--node 编号] [--json]` | 只读生成按波次排序的严格逐台升级清单（`control_plane` → `exit` → `relay` → `entry`，同波次按影响半径与节点编号排序），模拟各节点排空对依赖入口、`blocked` 风险、受影响订阅及 `publishGuard` 的影响，并给出含显式 `plan` / `up --upgrade-core` 在内的建议命令 |
| `xrayctl mesh upgrade verify [--node 编号] [--target-version vX.Y.Z] [--allow-core-skew] [--wait] [--timeout 2m] [--json]` | 单步核验指定节点（省略 `--node` 时核验全网）的租约（`Ready`）、CLI 与运行中 Agent 版本对齐、已部署核心版本一致（暂不升级核心可附加 `--allow-core-skew`）、配置收敛（`Converged`）与无目标回执告警；配合 `--wait` 按 500ms 轮询直至就绪或超时 |
| `xrayctl mesh node drain <节点编号> [--reason 原因] [--apply] [--wait] [--timeout 2m] [--json]` / `xrayctl mesh node undrain <节点编号> [--apply] [--wait] [--timeout 2m] [--json]` | 默认仅预览排空或恢复影响，加 `--apply` 提交可逆维护排空（权威授权写入控制机 `root_trust.json`，纯控制机 `role=none` 跳过）；节点升级核验后执行 `undrain --apply` 恢复流量 |
| `xrayctl mesh backup create [--include-static-secrets] [--json]` / `verify --name <备份目录名> [--json]` / `restore-preview --name <备份目录名> [--json]` / `list [--json]` / `destroy --name <备份目录名> [--apply] [--json]` | 在控制机创建 `0700`/`0600` 受控灾备快照（`mesh-cp-backup-*`），离线校验文件权限、SHA-256 摘要、CA/控制面/节点证书链、CRL 一致性与 `spec-history/` 哈希链，只读预览宿主机恢复范围与冲突，或按需预览并删除受控备份（`destroy` 加 `--apply` 执行） |

- **可逆维护排空与撤权的边界**：`mesh node drain` 用于升级与维护窗口，与 `mesh leave`、`mesh node kick` 及 `mesh revoke` 严格区分——排空期间节点保留身份、mTLS 证书、正常心跳续约及原直出策略（不会因无可用上游而误翻开直出），仅从其他入口的集群上游与订阅路由中摘除；`publishGuard` 不会将维护排空视为安全撤权，若排空导致启用了 `publishGuard` 的订阅可用线路跌破阈值，`action: hold` 会正常暂缓远端推送以保护客户端不断流。
- **受控备份隔离与 CRL 防回滚**：`mesh backup create` 拒绝在存在 `.pending` 未决事务时创建，并**默认排除** `static-vault.json`、`static-vault.key`、`static.key` 等静态凭据，仅在显式传入 `--include-static-secrets` 并完成解密自检后才以 root-only `0600` 纳入（若 `cluster.yaml` 引用了 `mesh/` 之外的外部 `credentialsFile`，会提示单独归档）。`mesh backup restore-preview` 须先通过完整 `backup verify`，并核对宿主机状态、Control-over-REALITY 入口参数以及**同集群 CRL 防回滚**（若宿主机现行 `revoked.json` 包含备份之后新增的吊销节点，将标记冲突并阻止误覆盖复活已吊销成员）；当前仅提供只读恢复预览，自动执行恢复留待后续版本评估。

`mesh versions --json` 按 CLI、运行中的 Agent 及已部署的核心版本分组。成员的 CLI 信息来自最近一次协调，`agent` 来自常驻进程心跳，两者分别列出版本、构建编号和 Git 提交。离线节点单独标记，旧 Agent 未上报的字段显示 `unknown`。出现 `agent_version_mismatch` 时，在对应节点运行 `mesh status` 核对进程，升级后重启 `xrayctl-mesh.service`。本机 `version --json` 的 `core_version` 是内置核心版本，本地开发构建编号为 `dev`。

同一节点目标首次下发后，再连续三次心跳仍未确认，控制机会提示 `spec_not_acknowledged`。若成员连续三次明确上报该目标的摘要校验失败，则提示 `spec_digest_mismatch`。在成员机用 `mesh events --level error` 核对错误，并检查升级兼容性。目标变更或节点已确认时，旧告警自动清除。集群 gen 保持递增，未受影响的节点可以在较低代数收敛。

`mesh alerts --json` 列出离线（附带受影响入口、线路和订阅汇总）、协调失败、降级、节点证书过期或 7 天内到期、确认故障线路（`route_unhealthy`）、多线路共享目标证书异常（`shared_target_certificate`）、订阅相对修订基准覆盖下降、订阅发布保护暂缓（`subscription_publish_held`）、撤权绕过保护（`subscription_guard_bypassed`）、非空订阅大幅缩减（`subscription_shrinkage`）、本地订阅快照偏离（`subscription_snapshot_drifted`）、订阅全部匹配线路确认故障、观测摘要不完整、订阅发布失败、空内容保护和发布元数据异常。有活动告警时退出码非零，正常等待收敛与未开启轮巡时的 `Unknown`/`Stale` 不触发误报。停用订阅不计入同步比例。

`mesh metrics` 默认向标准输出写一次 Prometheus 文本。显式执行 `mesh metrics --listen 127.0.0.1:9108` 后，前台进程提供 `GET /metrics`，仅允许回环 IP 与 1024–65535 端口，按 Ctrl+C 停止。采集失败返回 HTTP 503。指标按节点、订阅和有限状态枚举聚合（含 `xrayctl_mesh_routes`、`xrayctl_mesh_route_stale`、`xrayctl_mesh_node_route_probe_enabled`、`xrayctl_mesh_node_route_oldest_check_age_seconds`、`xrayctl_mesh_subscription_baseline_routes`、`xrayctl_mesh_subscription_missing_baseline_routes`、`xrayctl_mesh_subscription_route_health`、`xrayctl_mesh_subscription_publish_held`、`xrayctl_mesh_subscription_guard_state`、`xrayctl_mesh_subscription_available_routes`、`xrayctl_mesh_subscription_reference_routes`、`xrayctl_mesh_subscription_availability_ratio`、`xrayctl_mesh_subscription_snapshot_synced` 与 `xrayctl_mesh_route_observations_incomplete`），不含地址、完整线路名、凭据和错误原文。可用 `xrayctl_mesh_alert == 1` 区分告警目标，用 `xrayctl_mesh_converged == 0` 观察持续未收敛。通知由已有监控系统发送。

### 集群配置修订

以下命令均支持 `--json`。离线校验只读取指定文件，无需 root。模拟节点文件是只含 `nodes` 列表的 YAML，每项需有唯一的 `name` 和合法的 `role`，可选 `tags`、`staticUpstreams` 字符串列表。模拟仅计算期望线路，不推断实际可用性。

| 命令 | 用途 |
| --- | --- |
| `xrayctl mesh validate --file FILE [--nodes FILE]` | 校验声明和模拟选择器 |
| `xrayctl mesh diff --file FILE` | 预览目标、上游和订阅差异，检查零匹配与空内容保护 |
| `xrayctl mesh history` | 倒序查看控制机修订，星号标出当前声明 |
| `xrayctl mesh diff --from A --to B` | 对比提交时记录的配置及拓扑摘要 |
| `xrayctl mesh rollback --revision N --dry-run` | 使用当前成员、角色与吊销表预览恢复影响 |
| `xrayctl mesh rollback --revision N --apply [--wait] [--timeout 2m]` | 显式恢复历史声明，重新签发目标并协调 |

修订号与集群代数独立。升级后首次正式应用会先归档现有声明。重复应用相同配置仍检查本地偏离和失败订阅，已收敛时不增加代数。恢复不同的声明会追加新修订，不会复活退役节点、恢复旧凭据或改写外部源文件。下一次应用前请用 `mesh diff` 检查源文件。

历史存于控制机 `mesh/spec-history/`，仅 root 可读。若提交中断，保留 `spec.pending`，等待定时协调或重试原命令。若报告摘要冲突，请先检查现行声明、历史完整性和集群归属。发布失败后已提交的修订仍保留，可修复原因后重新应用并加 `--wait` 确认收敛。

### 托管上游与退群

使用 `xrayctl upstream list --json` 区分来源。

| `source` | 配置来源 | 变更方式 |
| --- | --- | --- |
| `static` | 入口手工添加，可用 `relay.includeStatic` 纳入订阅 | 本机 `upstream add / update / remove` |
| `mesh` | `kind: relay` 引用集群出口 | 调整声明，也可用 `upstream policy set --exclude-peer TW01` 排除或 `upstream detach --name TW01` 转为本机管理 |
| `cluster_static` | `kind: static` 引用控制机的 `staticUpstreams` | 在控制机修改声明或轮换凭据。本机禁止更新、删除和接管，`upstream clear`（含 `--include-managed`）及 `prune` 均跳过 |

- **直出保护与出口权限回收**：当节点被配置为禁止本机直出且所有上游预检不可用或已被吊销时，协调器默认拒绝回退直出（进入 `blocked` 模式或保持原无直出配置并上报 `Degraded`）；节点通过 `mesh node set-role` 降级丧失出口角色后，协调器与历史版本 `rollback` 都会强制回收旧 `exit_uuid`/`exit_hy2_auth` 凭据。
- **入群口令防泄露**：自动化场景推荐 `mesh token create --output /root/join.token --json`，指定 `--output` 时标准输出与 JSON 默认脱敏省略明文口令（`secret_redacted: true`），仅在显式追加 `--show-secret` 时回显明文并输出告警。
- **Sub-Store 发布状态与全网收敛**：每份订阅独立追踪 `LocalOnly` / `Pending` / `Publishing` / `Verified` / `Held` / `Failed` / `Disabled` 状态并绑定远端目标指纹 `target_id`；只有已启用的远端订阅均处于 `Verified` 且版本与目标一致时，整体 `rollout status` 与 `mesh apply --wait` 才判定收敛。可通过 `publishGuard` 配置最低可用数量/比例以在非空缩减时暂缓推送（撤权优先绕过），并通过 `mesh sub diff` 只读核对远端与本地差异。
- 集群分配的上游使用公网 IPv4。域名至少要解析到一个公网 IPv4，全部解析结果都须通过公网地址校验。入口固定实际拨号地址。
- `upstream clear` 默认仅清理本机手工上游，`--include-managed` 还会清理来源为 `mesh` 的上游。
- `list --cluster [--subscription 订阅名] [--node 编号] [--role 角色]` 与 `export --cluster [--subscription 订阅名] [--format 格式]` 在控制机按订阅查看或导出已验证生效的集群线路。
- 踢出/清理节点：控制机执行 `/usr/local/bin/xrayctl mesh node kick <节点编号> --apply`（或简写 `mesh kick <节点编号> --apply`）立即吊销其 mTLS 证书、移除节点记录并同步更新全网入口与 Sub-Store（`--json` 输出含 `local_committed`、`service_healthy`、`permissions_verified`、`cluster_converged`、`subscription_synced`、`partial_failure` 字段）；执行 `/usr/local/bin/xrayctl mesh node prune --apply` 一键清理已离线/已移除的僵尸节点记录（超过 `tombstoneTTL` 默认 168h 的记录也会自动清理）。
- 在成员机用 `mesh leave` 预览，确认后加 `--apply`。退群会恢复并验证单机配置，移除托管上游、相关历史修订及集群服务。遇到中断可重试。控制机退群会保留 `0700` 灾备目录，需限制访问。涉及第三方凭据时，请按[退群与轮换步骤](cluster-static.md#7-撤销分配轮换和退群)核对清理回执、共享入口及供应商停用状态。

## 独立选参

仅需要在部署前选参时使用 `select`。默认会放行选中的端口，预览请加 `--dry-run`。已有部署时请使用 `up`。自定义 `--state` 路径必须由 root 管理，路径及父目录不能是符号链接，也不能允许其他用户写入。

独立选参若使用了 `--state`，请在 `recover` 或 `uninstall` 时传入相同的路径。自定义路径仅处理相应选参文件、中断记录（支持 `--resolve-pending` 与 `--json`）和托管规则，不能用于 `--purge`、`--remove-core`、`--force` 或卸载全局服务。
