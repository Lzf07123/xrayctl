package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xrayctl/internal/mesh"
	"xrayctl/internal/probe"
)

const meshHelp = `xrayctl mesh · 集群自动发现、协议编排与声明式上游维护
  mesh init [--role entry|exit|relay|none] [--name 编号] [--control-host 公网IPv4] [--dry-run] [--json]
  mesh token create [--role auto|exit|entry|relay] [--name 编号] [--ttl 30m] [--uses 1] [--print-join-command] [--output 文件] [--show-secret] [--json]
  mesh token list [--json]
  mesh token revoke --id 令牌编号 [--json]
  mesh join [--token-stdin | --file 文件] [--role 角色] [--name 编号] [--dry-run] [--json]
  mesh leave [--apply] [--force] [--json]
  mesh backup list [--json]
  mesh backup create [--include-static-secrets] [--json]
  mesh backup verify --name 备份目录名 [--json]
  mesh backup restore-preview --name 备份目录名 [--json]
  mesh backup destroy --name 备份目录名 [--apply] [--json]
  mesh static import --ref 版本标识 --file 私有链接文件 [--json]
  mesh static key [--json]
  mesh static bind --node 节点编号 --key 接收公钥 [--json]
  mesh static retire --ref 版本标识 [--apply] [--json]
  mesh validate --file cluster.yaml [--nodes nodes.yaml] [--json]
  mesh diff (--file cluster.yaml | --from N --to N) [--json]
  mesh apply --file cluster.yaml [--dry-run] [--wait] [--timeout 2m] [--json]
  mesh history [--json]
  mesh rollback --revision N [--dry-run | --apply [--wait] [--timeout 2m]] [--json]
  mesh spec show [--effective] [--json]
  mesh spec init-template [--secret] [--output 文件]
  mesh rollout status [--json]
  mesh routes [--issues | --unhealthy] [--node 编号] [--exit 目标] [--protocol 协议] [--source 来源] [--subscription 订阅名] [--json]
  mesh explain (--subscription 订阅名 | --route 线路ID) [--json]
  mesh versions [--json]                       全网 CLI、运行中 Agent 与已部署核心版本分布
  mesh upgrade preflight [--target-version vX.Y.Z] [--json]  预检混合版本兼容性与单向迁移风险
  mesh upgrade plan [--target-version vX.Y.Z] [--node 编号] [--json]  生成逐台升级波次计划与排空影响
  mesh upgrade verify [--node 编号] [--target-version vX.Y.Z] [--allow-core-skew] [--wait] [--timeout 2m] [--json]  单步核验升级后收敛与版本对齐
  mesh alerts [--json]                         列出当前故障，有告警时返回非零
  mesh metrics [--listen 127.0.0.1:9108]       输出 Prometheus 指标，可选回环 /metrics
  mesh nodes [--json]
  mesh node describe <节点编号> [--impact] [--json]
  mesh node set-role --node 节点编号 --role 角色 [--json]
  mesh node drain <节点编号> [--reason 原因] [--apply] [--wait] [--timeout 2m] [--json]
  mesh node undrain <节点编号> [--apply] [--wait] [--timeout 2m] [--json]
  mesh node kick <节点编号> [--apply] [--json]
  mesh node prune [--apply] [--json]
  mesh kick <节点编号> [--apply] [--json]
  mesh events [--node 节点编号] [--level info|warn|error] [--since 1h] [--json]
  mesh status [--json]
  mesh policy local [--freeze-protocols | --unfreeze-protocols] [--enable-route-probe | --disable-route-probe] [--json]
  mesh sub set --file substore.secret.yaml [--json]
  mesh sub test [--subscription 订阅名] [--json]
  mesh sub diff [--subscription 订阅名] [--check] [--json]
  mesh sub status [--json]
  mesh sub sync [--subscription 订阅名] [--apply] [--force] [--json]
  mesh sub clear [--apply] [--json]
  mesh sub retire --subscription 订阅名 --target-id 旧目标指纹 [--apply] [--json]
  mesh rotate-exit [--apply] [--json]
  mesh revoke --node 节点编号 [--apply] [--json]`

// meshRuntime holds injectable dependencies for testing mesh CLI commands
// end-to-end without requiring root, systemd, or public network access.
type meshRuntime struct {
	statePath      string
	dep            deployment
	systemd        meshSystemd
	subClient      *mesh.SubStoreClient
	issuerSocket   string
	detectPublicIP func(context.Context) (string, error)
	dialOverride   func(ep mesh.ControlPlaneEndpoint) (mesh.DialFunc, func(), error)
	stdin          io.Reader
	stdout         io.Writer
	skipPlatform   bool
}

func defaultMeshRuntime(d deployment, statePath string) meshRuntime {
	return meshRuntime{
		statePath:      statePath,
		dep:            d,
		systemd:        defaultMeshSystemd(),
		subClient:      &mesh.SubStoreClient{},
		issuerSocket:   mesh.DefaultIssuerSocket,
		detectPublicIP: probe.DetectPublicIPv4,
		stdin:          os.Stdin,
		stdout:         os.Stdout,
	}
}

type meshCLIOptions struct {
	role                 string
	name                 string
	controlHost          string
	ttl                  string
	uses                 int
	printJoinCommand     bool
	showSecret           bool
	out                  string
	file                 string
	nodesFile            string
	from, to, revision   uint64
	tokenStdin           bool
	id                   string
	node                 string
	sub                  string
	level                string
	since                string
	timeout              string
	dryRun               bool
	apply                bool
	force                bool
	wait                 bool
	effective            bool
	secret               bool
	jsonOutput           bool
	freezeProto          bool
	unfreezeProto        bool
	enableRouteProbe     bool
	disableRouteProbe    bool
	issues               bool
	unhealthy            bool
	impact               bool
	check                bool
	exit                 string
	protocol             string
	source               string
	route                string
	socket               string
	idleTimeout          string
	listen               string
	targetVersion        string
	allowCoreSkew        bool
	includeStaticSecrets bool
	reason               string
}

func buildMeshFlagSet(subAction string, opts *meshCLIOptions) (*flag.FlagSet, bool) {
	fs := newLongFlagSet("mesh " + subAction)
	subscriptionFlag := func(usage string) {
		fs.Func("subscription", usage, func(name string) error {
			if strings.TrimSpace(name) == "" || opts.sub != "" {
				return errors.New("请指定一个非空的订阅名")
			}
			opts.sub = name
			return nil
		})
	}
	revisionFlag := func(name string, dst *uint64) {
		fs.Func(name, "集群配置修订号（正十进制整数）", func(value string) error {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil || n == 0 {
				return errors.New("修订号须为正十进制整数")
			}
			*dst = n
			return nil
		})
	}
	switch subAction {
	case "static import", "static key", "static bind", "static retire":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
		if subAction == "static bind" {
			fs.StringVar(&opts.node, "node", "", "目标入口节点编号")
			fs.StringVar(&opts.name, "key", "", "入口的静态凭据接收公钥")
		}
		if subAction == "static import" || subAction == "static retire" {
			fs.StringVar(&opts.id, "ref", "", "凭据版本标识")
		}
		if subAction == "static import" {
			fs.StringVar(&opts.file, "file", "", "含一条 URI 的私有文件")
		}
		if subAction == "static retire" {
			fs.BoolVar(&opts.apply, "apply", false, "确认供应商已停用此凭据，删除未被引用的本地副本")
		}
	case "init":
		fs.StringVar(&opts.role, "role", mesh.RoleEntry, "控制机兼任的数据面角色: entry|exit|relay|none")
		fs.StringVar(&opts.name, "name", "", "显式指定集群识别编号（如 HK01）")
		fs.StringVar(&opts.controlHost, "control-host", "", "显式指定控制机公网 IPv4（默认自动探测本机外部公网 IPv4）")
		fs.BoolVar(&opts.dryRun, "dry-run", false, "仅预览初始化结果，不写入文件或服务")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "token create":
		fs.StringVar(&opts.role, "role", mesh.RoleAuto, "允许角色边界: auto|entry|exit|relay 或逗号分隔列表")
		fs.StringVar(&opts.name, "name", "", "为单个节点预指定集群识别编号（uses 必须为 1）")
		fs.StringVar(&opts.ttl, "ttl", "30m", "加入口令有效期（如 30m、2h）")
		fs.IntVar(&opts.uses, "uses", 1, "口令最大使用次数")
		fs.BoolVar(&opts.printJoinCommand, "print-join-command", false, "输出可直接复制粘贴的 heredoc 加入口令")
		fs.StringVar(&opts.out, "output", "", "将加入口令保存至 0600 新文件")
		fs.BoolVar(&opts.showSecret, "show-secret", false, "配合 --output 时显式允许标准输出回显明文口令（慎用）")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出口令元数据")
	case "token list":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 列出令牌元数据（绝不回显 secret）")
	case "token revoke":
		fs.StringVar(&opts.id, "id", "", "要作废的令牌 ID")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "join":
		fs.BoolVar(&opts.tokenStdin, "token-stdin", false, "从标准输入读取紧凑加入口令（不在 ps 暴露）")
		fs.StringVar(&opts.file, "file", "", "从 0600 私有文件读取加入口令")
		fs.StringVar(&opts.role, "role", mesh.RoleAuto, "请求加入角色: auto|entry|exit|relay")
		fs.StringVar(&opts.name, "name", "", "显式请求集群识别编号（如 TW01）")
		fs.BoolVar(&opts.dryRun, "dry-run", false, "仅预览加入参数，不连接控制机或写入文件")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "backup list", "backup destroy", "backup create", "backup verify", "backup restore-preview":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
		switch subAction {
		case "backup create":
			fs.BoolVar(&opts.includeStaticSecrets, "include-static-secrets", false, "显式纳入加密静态凭据库 (static-vault.json 与密钥，仅 root 0600)")
		case "backup verify", "backup restore-preview":
			fs.StringVar(&opts.name, "name", "", "单个受控备份目录名")
		case "backup destroy":
			fs.StringVar(&opts.name, "name", "", "单个受控备份目录名")
			fs.BoolVar(&opts.apply, "apply", false, "确认不再需要恢复，删除受控备份")
		}
	case "leave":
		fs.BoolVar(&opts.apply, "apply", false, "执行退群与清理，默认仅预览")
		fs.BoolVar(&opts.force, "force", false, "忽略控制机失联并强制清理本机集群状态")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "history":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出修订历史")
	case "validate", "diff":
		fs.StringVar(&opts.file, "file", "", "ClusterSpec YAML 配置文件路径")
		if subAction == "validate" {
			fs.StringVar(&opts.nodesFile, "nodes", "", "离线模拟节点 YAML 文件路径")
		} else {
			revisionFlag("from", &opts.from)
			revisionFlag("to", &opts.to)
		}
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "apply", "rollback":
		if subAction == "apply" {
			fs.StringVar(&opts.file, "file", "", "ClusterSpec YAML 配置文件路径")
		} else {
			revisionFlag("revision", &opts.revision)
			fs.BoolVar(&opts.apply, "apply", false, "按当前成员和吊销状态执行回滚，默认仅预览")
		}
		fs.BoolVar(&opts.dryRun, "dry-run", false, "预览全网协议派生、上游与订阅切片，不应用")
		fs.BoolVar(&opts.wait, "wait", false, "阻塞等待全网节点收敛与外部 Sub-Store 推送完成")
		fs.StringVar(&opts.timeout, "timeout", "2m", "配合 --wait 使用的收敛超时时间")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "spec show":
		fs.BoolVar(&opts.effective, "effective", false, "显示编译后的生效 NodeSpec / 集群拓扑")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出配置")
	case "spec init-template":
		fs.BoolVar(&opts.secret, "secret", false, "输出 substore.secret.example.yaml 凭据模板")
		fs.StringVar(&opts.out, "output", "", "保存至新文件，默认输出至标准输出")
	case "rollout status":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出全网收敛进度与订阅缺口")
	case "routes":
		fs.BoolVar(&opts.issues, "issues", false, "仅列出可疑、故障、离线、过期或受阻线路")
		fs.BoolVar(&opts.unhealthy, "unhealthy", false, "仅列出确认故障 (Unhealthy) 线路")
		fs.StringVar(&opts.node, "node", "", "按入口节点编号过滤")
		fs.StringVar(&opts.exit, "exit", "", "按出口节点编号或上游名称过滤")
		fs.StringVar(&opts.protocol, "protocol", "", "按入口或出口协议过滤 (vless|hy2|socks|http|direct)")
		fs.StringVar(&opts.source, "source", "", "按线路来源过滤 (direct|mesh|static|cluster_static)")
		fs.StringVar(&opts.sub, "subscription", "", "按关联订阅名过滤")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出线路列表")
	case "explain":
		subscriptionFlag("解释指定订阅的基准覆盖、聚合与线路缺失原因")
		fs.StringVar(&opts.route, "route", "", "解释指定 ROUTE_ID 的三维状态、验证证据与排查建议")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出解释详情")
	case "versions", "alerts":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出集群观测结果")
	case "upgrade preflight":
		fs.StringVar(&opts.targetVersion, "target-version", "", "目标 CLI 版本（如 v1.12.0，默认当前控制机版本）")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出兼容性预检报告")
	case "upgrade plan":
		fs.StringVar(&opts.targetVersion, "target-version", "", "目标 CLI 版本（如 v1.12.0，默认当前控制机版本）")
		fs.StringVar(&opts.node, "node", "", "仅规划指定节点编号")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出逐台升级计划")
	case "upgrade verify":
		fs.StringVar(&opts.node, "node", "", "目标集群节点编号（省略时核验全网在管节点）")
		fs.StringVar(&opts.targetVersion, "target-version", "", "目标 CLI 版本（如 v1.12.0，默认当前控制机版本）")
		fs.BoolVar(&opts.allowCoreSkew, "allow-core-skew", false, "允许已部署 Xray 核心版本暂不等于控制机内置核心版本")
		fs.BoolVar(&opts.wait, "wait", false, "轮询等待节点完成重启与配置收敛")
		fs.StringVar(&opts.timeout, "timeout", "2m", "配合 --wait 使用的核验超时时间")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出核验结果")
	case "metrics":
		fs.StringVar(&opts.listen, "listen", "", "可选回环地址和端口（如 127.0.0.1:9108），默认仅输出一次")
	case "nodes":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出全网节点列表")
	case "node describe":
		fs.StringVar(&opts.node, "node", "", "目标集群节点编号（也可作为位置参数传入）")
		fs.BoolVar(&opts.impact, "impact", false, "附加评估维护该节点对入口、线路和订阅的影响范围")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出节点 6 项 Conditions 与关联事件")
	case "node set-role":
		fs.StringVar(&opts.node, "node", "", "目标集群节点编号")
		fs.StringVar(&opts.role, "role", "", "新角色: entry|exit|relay|none")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "node drain", "node undrain":
		fs.StringVar(&opts.node, "node", "", "目标集群节点编号（也可作为位置参数传入）")
		if subAction == "node drain" {
			fs.StringVar(&opts.reason, "reason", "", "可选维护排空原因（脱敏记录至审计事件）")
		}
		fs.BoolVar(&opts.apply, "apply", false, "提交可逆维护排空变更，默认仅预览影响")
		fs.BoolVar(&opts.wait, "wait", false, "配合 --apply 阻塞等待全网收敛")
		fs.StringVar(&opts.timeout, "timeout", "2m", "配合 --wait 使用的收敛超时时间")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "node kick", "kick":
		fs.StringVar(&opts.node, "node", "", "要踢出的集群节点编号（也可作为位置参数传入）")
		fs.BoolVar(&opts.apply, "apply", false, "执行踢出节点（吊销证书并移除记录），默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "node prune":
		fs.BoolVar(&opts.apply, "apply", false, "执行清理全部已移除/离线节点记录，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "events":
		fs.StringVar(&opts.node, "node", "", "按节点编号过滤")
		fs.StringVar(&opts.level, "level", "", "按级别过滤: info|warn|error")
		fs.StringVar(&opts.since, "since", "", "仅显示最近时长内的事件（如 1h、30m）")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出事件流")
	case "status":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出本机集群状态")
	case "policy local":
		fs.BoolVar(&opts.freezeProto, "freeze-protocols", false, "冻结本机协议变更（逃生开关）")
		fs.BoolVar(&opts.unfreezeProto, "unfreeze-protocols", false, "解除本机协议冻结")
		fs.BoolVar(&opts.enableRouteProbe, "enable-route-probe", false, "开启本机低频线路轮巡（独立 systemd timer，默认关闭）")
		fs.BoolVar(&opts.disableRouteProbe, "disable-route-probe", false, "关闭本机低频线路轮巡并停用轮巡任务")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出本机策略")
	case "sub set":
		fs.StringVar(&opts.file, "file", "", "0600 私有 substore.secret.yaml 凭据文件")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出导入结果（不含凭据）")
	case "sub test":
		subscriptionFlag("仅测试指定订阅名，默认测试全部启用订阅")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出只读契约检测结果")
	case "sub diff":
		subscriptionFlag("仅核对指定订阅名，默认核对全部启用订阅")
		fs.BoolVar(&opts.check, "check", false, "发现任意订阅未与远端及本地记录一致时返回非零退出码")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出零凭据远端与本地差异报告")
	case "sub status":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出各订阅推送与指纹状态")
	case "sub sync":
		subscriptionFlag("仅同步指定订阅名")
		fs.BoolVar(&opts.apply, "apply", false, "执行无损推送，默认仅预览")
		fs.BoolVar(&opts.force, "force", false, "忽略 sub_revision 相同跳过优化，强制推送")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "sub retire":
		subscriptionFlag("已核实的旧订阅名")
		fs.StringVar(&opts.id, "target-id", "", "旧订阅目标指纹")
		fs.BoolVar(&opts.apply, "apply", false, "登记管理员已确认旧内容失效")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "sub clear":
		fs.BoolVar(&opts.apply, "apply", false, "移除本地 Sub-Store 凭据与推送状态，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "rotate-exit":
		fs.BoolVar(&opts.apply, "apply", false, "执行轮换本机集群专用出口凭据，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "revoke":
		fs.StringVar(&opts.node, "node", "", "要吊销的节点编号")
		fs.BoolVar(&opts.apply, "apply", false, "执行证书吊销并全网摘除，默认仅预览")
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出结果")
	case "_static-check", "_static-guard":
	case "_route-probe":
		fs.BoolVar(&opts.jsonOutput, "json", false, "以 JSON 输出本次轮巡结果")
	case "_agent":
		fs.StringVar(&opts.socket, "issuer-socket", mesh.DefaultIssuerSocket, "按需根签发器 Unix Socket 路径")
	case "_issuer":
		fs.StringVar(&opts.socket, "socket", mesh.DefaultIssuerSocket, "Unix Socket 监听路径")
		fs.StringVar(&opts.idleTimeout, "idle-timeout", "30s", "空闲退出超时时间")
	default:
		return nil, false
	}
	return fs, true
}

func runMeshCommand(args []string, rt meshRuntime) error {
	if rt.stdout == nil {
		rt.stdout = os.Stdout
	}
	if rt.stdin == nil {
		rt.stdin = os.Stdin
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "help" {
		_, err := fmt.Fprintln(rt.stdout, meshHelp)
		return err
	}
	if isSingleDashOption(args[0]) {
		return rejectShortOption(args[0])
	}

	// Resolve 1-level or 2-level mesh subcommand.
	twoLevelParents := map[string]bool{
		"token": true, "spec": true, "rollout": true, "node": true, "policy": true, "sub": true, "static": true, "backup": true, "upgrade": true,
	}
	subAction := args[0]
	flagArgs := args[1:]
	if twoLevelParents[args[0]] {
		if len(args) < 2 || args[1] == "--help" {
			_, err := fmt.Fprintln(rt.stdout, meshHelp)
			return err
		}
		if isSingleDashOption(args[1]) {
			return rejectShortOption(args[1])
		}
		subAction = args[0] + " " + args[1]
		flagArgs = args[2:]
	}

	var opts meshCLIOptions
	fs, ok := buildMeshFlagSet(subAction, &opts)
	if !ok {
		return errors.New(meshHelp)
	}
	// Allow positional NODE_NAME before flags in `mesh node describe|kick|drain|undrain NODE_NAME ...`.
	positionalNodeCmd := subAction == "node describe" || subAction == "node kick" || subAction == "kick" || subAction == "node drain" || subAction == "node undrain"
	if positionalNodeCmd && len(flagArgs) > 0 && !strings.HasPrefix(flagArgs[0], "-") {
		opts.node = flagArgs[0]
		flagArgs = flagArgs[1:]
	}
	if err := parseLongFlags(fs, flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if positionalNodeCmd && opts.node == "" && fs.NArg() == 1 {
		opts.node = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return errors.New("参数无效，请使用子命令 --help 查看说明")
	}

	switch subAction {
	case "validate":
		return rt.cmdValidate(opts)
	case "diff":
		if (opts.file == "" && (opts.from == 0 || opts.to == 0)) || (opts.file != "" && (opts.from != 0 || opts.to != 0)) {
			return errors.New("请指定 --file 或同时指定 --from 和 --to，不能混用")
		}
	case "apply", "rollback":
		if subAction == "rollback" {
			if opts.revision == 0 {
				return errors.New("回滚须指定 --revision")
			}
			if opts.dryRun && opts.apply {
				return errors.New("--dry-run 与 --apply 互斥")
			}
			opts.dryRun = !opts.apply
		} else if opts.file == "" {
			return errors.New("请用 --file 指定 ClusterSpec YAML 文件路径")
		}
		if opts.wait && opts.dryRun {
			return errors.New("预览不能使用 --wait")
		}
		var explicitTimeout bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "timeout" {
				explicitTimeout = true
			}
		})
		if d, err := time.ParseDuration(opts.timeout); err != nil || d <= 0 || (explicitTimeout && !opts.wait) {
			return errors.New("--timeout 仅可与 --wait 一起使用，须为正时长")
		}
	case "node drain", "node undrain":
		if opts.wait && !opts.apply {
			return errors.New("预览不能使用 --wait")
		}
		var explicitTimeout bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "timeout" {
				explicitTimeout = true
			}
		})
		if d, err := time.ParseDuration(opts.timeout); err != nil || d <= 0 || (explicitTimeout && !opts.wait) {
			return errors.New("--timeout 仅可与 --wait 一起使用，须为正时长")
		}
	case "upgrade verify":
		var explicitTimeout bool
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "timeout" {
				explicitTimeout = true
			}
		})
		if d, err := time.ParseDuration(opts.timeout); err != nil || d <= 0 || (explicitTimeout && !opts.wait) {
			return errors.New("--timeout 仅可与 --wait 一起使用，须为正时长")
		}
	}

	// `mesh spec init-template` works anywhere without root/RHEL.
	if subAction == "spec init-template" {
		content := mesh.ClusterExampleYAML
		mode := os.FileMode(0644)
		if opts.secret {
			content = mesh.SubStoreSecretExampleYAML
			mode = 0600
		}
		if opts.out == "" {
			_, err := io.WriteString(rt.stdout, content)
			return err
		}
		if err := os.MkdirAll(filepath.Dir(opts.out), 0700); err != nil {
			return fmt.Errorf("创建模板目录失败，%w", err)
		}
		return writeAtomic(opts.out, []byte(content), mode, false)
	}

	if rt.statePath == "" {
		rt.statePath = defaultState
	}
	if subAction == "_static-check" {
		return checkStaticStart(rt.statePath)
	}
	if subAction == "_static-guard" {
		return rt.dep.guardStatic(rt.statePath, true)
	}
	if subAction == "_route-probe" {
		outcome, err := rt.runRouteProbe(time.Now().UTC())
		if opts.jsonOutput {
			_, werr := rt.stdout.Write(asJSON(outcome))
			return errors.Join(err, werr)
		}
		return err
	}
	if !rt.skipPlatform && subAction != "_agent" {
		if err := checkPlatform(); err != nil {
			return err
		}
		if err := preparePath(rt.statePath, true); err != nil {
			return err
		}
	}

	if subAction == "token create" || subAction == "node set-role" || (opts.apply && slices.Contains([]string{"node kick", "kick", "node prune", "node drain", "node undrain", "revoke", "sub sync", "leave", "rotate-exit", "sub clear", "sub retire"}, subAction)) || subAction == "sub set" {
		unlock, err := rt.lockControlMutation()
		if err != nil {
			return err
		}
		defer unlock()
	}
	switch subAction {
	case "backup list", "backup destroy", "backup create", "backup verify", "backup restore-preview":
		return rt.cmdBackup(subAction, opts)
	case "static import", "static bind", "static key", "static retire":
		return rt.cmdStatic(subAction, opts)
	case "init":
		return rt.cmdInit(opts)
	case "token create":
		return rt.cmdTokenCreate(opts)
	case "token list":
		return rt.cmdTokenList(opts)
	case "token revoke":
		return rt.cmdTokenRevoke(opts)
	case "join":
		return rt.cmdJoin(opts)
	case "leave":
		return rt.cmdLeave(opts)
	case "apply", "rollback", "diff":
		return rt.cmdSpecChange(subAction, opts)
	case "history":
		return rt.cmdHistory(opts)
	case "spec show":
		return rt.cmdSpecShow(opts)
	case "rollout status":
		return rt.cmdRolloutStatus(opts)
	case "routes":
		return rt.cmdRoutes(opts)
	case "explain":
		return rt.cmdExplain(opts)
	case "versions", "alerts", "metrics":
		return rt.runObserver(subAction, opts)
	case "upgrade preflight":
		return rt.runUpgradePreflight(opts.targetVersion, opts.jsonOutput)
	case "upgrade plan":
		return rt.runUpgradePlan(opts.targetVersion, opts.node, opts.jsonOutput)
	case "upgrade verify":
		return rt.runUpgradeVerify(opts.node, opts.targetVersion, opts.allowCoreSkew, opts.wait, opts.timeout, opts.jsonOutput)
	case "nodes":
		return rt.cmdNodes(opts)
	case "node describe":
		return rt.cmdNodeDescribe(opts)
	case "node set-role":
		return rt.cmdNodeSetRole(opts)
	case "node drain":
		return rt.runNodeDrain(opts.node, opts.reason, true, opts.apply, opts.wait, opts.timeout, opts.jsonOutput)
	case "node undrain":
		return rt.runNodeDrain(opts.node, "", false, opts.apply, opts.wait, opts.timeout, opts.jsonOutput)
	case "node kick", "kick":
		return rt.cmdNodeKick(opts)
	case "node prune":
		return rt.cmdNodePrune(opts)
	case "events":
		return rt.cmdEvents(opts)
	case "status":
		return rt.cmdStatus(opts)
	case "policy local":
		return rt.cmdPolicyLocal(opts)
	case "sub set":
		return rt.cmdSubSet(opts)
	case "sub test", "sub sync", "sub diff":
		return rt.runSelectedSubscriptions(subAction, opts)
	case "sub status":
		return rt.cmdSubStatus(opts)
	case "sub clear":
		return rt.cmdSubClear(opts)
	case "sub retire":
		return rt.cmdSubRetire(opts)
	case "rotate-exit":
		return rt.cmdRotateExit(opts)
	case "revoke":
		return rt.cmdRevoke(opts)
	case "_agent":
		return rt.cmdRunAgent(opts)
	case "_issuer":
		return rt.cmdRunIssuer(opts)
	default:
		return errors.New(meshHelp)
	}
}

func (rt meshRuntime) meshDir() string {
	return meshDirForState(rt.statePath)
}

func (rt meshRuntime) cmdPolicyLocal(opts meshCLIOptions) error {
	if opts.freezeProto && opts.unfreezeProto {
		return errors.New("--freeze-protocols 与 --unfreeze-protocols 互斥")
	}
	if opts.enableRouteProbe && opts.disableRouteProbe {
		return errors.New("--enable-route-probe 与 --disable-route-probe 互斥")
	}
	meshDir := rt.meshDir()
	pPath := filepath.Join(meshDir, "local_policy.json")
	pol, err := mesh.LoadLocalPolicy(pPath)
	if err != nil {
		return err
	}
	changed := false
	if opts.freezeProto {
		pol.FreezeProtocols = true
		changed = true
	} else if opts.unfreezeProto {
		pol.FreezeProtocols = false
		changed = true
	}
	if opts.enableRouteProbe {
		if _, _, spec, sErr := loadVerifiedMeshTrustAndSpec(meshDir, time.Now().UTC()); sErr == nil {
			if spec.NoProxy || spec.Role == mesh.RoleNone {
				return errors.New("纯控制机（role=none）不承载代理线路，无需开启低频轮巡")
			}
		} else if id, idErr := mesh.LoadAgentIdentity(meshDir); idErr == nil && id.Role == mesh.RoleNone {
			return errors.New("纯控制机（role=none）不承载代理线路，无需开启低频轮巡")
		}
		pol.RouteProbeEnabled = true
		changed = true
	} else if opts.disableRouteProbe {
		pol.RouteProbeEnabled = false
		changed = true
	}
	if changed {
		prevPol, _ := mesh.LoadLocalPolicy(pPath)
		if opts.enableRouteProbe {
			if err := rt.systemd.enableRouteProbe(); err != nil {
				return err
			}
		} else if opts.disableRouteProbe {
			if err := rt.systemd.disableRouteProbe(); err != nil {
				return err
			}
		}
		if err := mesh.SaveLocalPolicy(pPath, pol); err != nil {
			if opts.enableRouteProbe && !prevPol.RouteProbeEnabled {
				_ = rt.systemd.disableRouteProbe()
			}
			return err
		}
		if sel, sErr := load(rt.statePath); sErr == nil && sel.Revision != "" {
			if curNode, rErr := readNode(filepath.Dir(rt.statePath), sel.Revision); rErr == nil {
				syncLocalRouteObservations(rt.statePath, curNode, time.Now().UTC())
			}
		}
		if err := fixMeshOwnership(meshDir); err != nil {
			return err
		}
	}
	if opts.jsonOutput {
		_, err = rt.stdout.Write(asJSON(pol))
		return err
	}
	_, err = fmt.Fprintf(rt.stdout, "本机策略 · 自动同步 %t · 协议冻结 %t · 低频轮巡 %t\n", pol.AutoEnabled(), pol.FreezeProtocols, pol.RouteProbeEnabled)
	return err
}
