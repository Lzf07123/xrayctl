# 📖 集群静态上游与纯静态订阅

> 控制机保存第三方代理凭据，按 YAML 中的节点编号加密分发。客户端只获得连接入口的链接。纯静态订阅只含 `kind: static` 规则，无需集群 `exit` 节点。

## 🎯 目标读者

本指南面向已完成[集群初始化](operations.md#集群自动发现与声明式编排)的管理员。示例中 CN01 只负责控制，HK01 和 SG01 是入口。两台入口共用美国代理，只有 SG01 可以使用日本代理。

| 入口 | 客户端到入口 | 静态上游 | 入口到供应商 | 线路数 |
| --- | --- | --- | --- | ---: |
| HK01 | VLESS | US-ISP | SOCKS5 | 1 |
| SG01 | VLESS | US-ISP | SOCKS5 | 1 |
| SG01 | VLESS、Hy2 | JP-ISP | HTTPS | 2 |

## 📋 前置条件

- [ ] 控制机和目标入口已[升级至 v1.9 或更高版本](installation.md#升级已有节点)。以下命令使用 root 执行，未标明主机时均在控制机执行。
- [ ] 入口角色为 `entry` 或 `relay`，控制机兼任这些角色时也可作为入口。请用实际节点编号替换示例值。需要 Hy2 时，请放行入口实际监听的 UDP 端口。
- [ ] 上游使用公网 IPv4 或可解析到公网 IPv4 的域名。所有解析结果都要通过公网地址检查。供应商若限制来源 IP，请放行相应入口的公网 IP。

## 🚀 操作步骤

### 1. 确认节点并绑定接收公钥

```bash
xrayctl version
xrayctl mesh versions
xrayctl mesh nodes
xrayctl mesh node describe HK01
xrayctl mesh node describe SG01
```

`exit` 和 `none` 不能接收静态上游。若确实要把 HK01 改为纯入口，先确认它没有承担其他出口业务，再在控制机执行 `xrayctl mesh node set-role --node HK01 --role entry`。已有 `entry` 或 `relay` 无需调整。

v1.9 新入群的节点自动绑定接收公钥。**旧版升级的成员**在各自入口机执行一次以下命令。

```bash
xrayctl mesh static key
```

输出为节点编号和公钥。通过可信渠道核对后，仅将第二列公钥填入控制机上的对应命令。接收私钥留在入口机。

```bash
xrayctl mesh static bind --node HK01 --key 'HK01_PUBLIC_KEY'
xrayctl mesh static bind --node SG01 --key 'SG01_PUBLIC_KEY'
```

### 2. 在控制机导入两条上游

每个文件只放一条 URI，文件须为 root 所有的普通文件，权限 `0600`，大小不超过 64 KiB。用编辑器填写，避免把密码写入命令历史。用户名和密码中的保留字符按 URL 规则编码。

| 私有文件 | 内容示例（请替换） | 导入引用 |
| --- | --- | --- |
| `/root/xrayctl-upstreams/us-isp.txt` | `socks5://USER:PASSWORD@us-proxy.example.com:1080` | `us-isp-v1` |
| `/root/xrayctl-upstreams/jp-isp.txt` | `https://USER:PASSWORD@jp-proxy.example.com:443` | `jp-isp-v1` |

```bash
umask 077
mkdir -p /root/xrayctl-upstreams
chmod 700 /root/xrayctl-upstreams
vi /root/xrayctl-upstreams/us-isp.txt
vi /root/xrayctl-upstreams/jp-isp.txt
chmod 600 /root/xrayctl-upstreams/us-isp.txt /root/xrayctl-upstreams/jp-isp.txt
xrayctl mesh static import --ref us-isp-v1 --file /root/xrayctl-upstreams/us-isp.txt
xrayctl mesh static import --ref jp-isp-v1 --file /root/xrayctl-upstreams/jp-isp.txt
```

核对导入返回的引用和协议。支持 `socks5`、`http`、`https`、`vless`、`hy2`，具体 URI 限制见[服务端中转](operations.md#服务端中转)。SOCKS5 和 HTTP 的上游认证本身不加密。HTTPS 代理仅转发 TCP，即使客户端使用 Hy2 入口也不提供 UDP 出口。

建议每个入口使用独立的供应商账号。v1.9.1 将控制机凭据库加密到 `static-vault.json`，独立密钥 `static-vault.key` 仅限 root 读取。密钥与库默认在同一主机，获得两者的完整快照仍能解密。分开保管备份，限制入口运行配置、历史修订、导出文件和快照的访问。原始 URI 文件由管理员保管，退群或停用版本都不会删除这些文件。

### 3. 编写集群声明

**已有集群先查看当前声明。** `mesh apply` 提交整份配置。已应用过 YAML 时，可用 `xrayctl mesh spec show > /root/cluster-before-static.yaml` 保存到新的备份文件。保留现有 `nodes`、`substore` 和需要继续使用的订阅，把上游加入顶层 `staticUpstreams`，把 `static-only` 追加到原有 `subscriptions` 列表。不要重复定义顶层键，也不要直接编辑运行目录里的文件。

```bash
xrayctl mesh spec show
mkdir -p /etc/xrayctl
vi /etc/xrayctl/cluster.yaml
```

首次编写配置可以直接使用下面的完整 YAML。也可用 `xrayctl mesh spec init-template --output /etc/xrayctl/cluster.example.yaml` 生成新文件，按模板末尾示例 5 的说明启用静态配置，编辑后另存为 `/etc/xrayctl/cluster.yaml`。已发布的旧二进制若未包含示例 5，直接使用下方配置即可。

```yaml
apiVersion: xrayctl/v1
kind: ClusterSpec

staticUpstreams:
  - name: US-ISP
    protocol: socks5
    secretRef: us-isp-v1
  - name: JP-ISP
    protocol: https
    secretRef: jp-isp-v1

subscriptions:
  - name: static-only
    enabled: true
    targetKind: sub
    format: uri
    emptyGuard: true
    routes:
      - kind: static
        entry:
          nodes: [HK01, SG01]
          protocol: vless
        upstreams: [US-ISP]
      - kind: static
        entry:
          nodes: [SG01]
          protocols: [vless, hy2]
        upstreams: [JP-ISP]
```

- `secretRef` 必须与 `import --ref` 一致。`upstreams` 引用上游的 `name`。名称区分大小写，避开保留名 `default` 和已有同名上游。即使订阅停用，声明中的引用也要有效。
- `entry.nodes` 必须逐一列出，不能改用地区、角色、标签或通配符。`protocol` 和 `protocols` 二选一。静态规则不填 `exit`、`excludeCombos` 或 `includeStatic`。自签 Hy2 入口使用 `format: uri` 保留证书指纹。
- **仅让这份订阅包含静态线路**时可保留其他订阅。**同时禁止入口直出**时，还需检查其他启用的 `direct` 规则，包括默认模板的 `direct-nodes`。停用整份直出订阅也会影响它匹配的其他节点，先检查差异。

| 其他分配方式 | 修改上面的示例 |
| --- | --- |
| 单入口、单上游 | 只保留第一条规则，将 `nodes` 改为 `[HK01]`，移除不再使用的 JP-ISP 定义 |
| 单入口、多上游 | 只保留第一条规则，使用 `nodes: [HK01]` 和 `upstreams: [US-ISP, JP-ISP]` |
| 两台入口共享两个上游 | 只保留一条规则，指定两个节点、两个上游及 `protocols: [vless, hy2]`，共 8 条线路 |
| 各入口独享一个上游 | 第一条规则只列 HK01，第二条只列 SG01 |
| 按出口拆分订阅 | 将两条规则分别放入 `static-us` 与 `static-jp` 的 `routes`，按名称独立导出或推送 |

### 4. 校验并应用

如果已接入 Sub-Store，先在对应后端创建名为 `static-only`、来源为“本地”的单条订阅。控制机应用后会自动尝试推送。只在本机导出时无需设置后端凭据。

```bash
xrayctl mesh validate --file /etc/xrayctl/cluster.yaml
xrayctl mesh diff --file /etc/xrayctl/cluster.yaml
xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --dry-run
```

离线校验检查结构和引用关系。控制机预览还会核对节点、角色、公钥和凭据版本。可在 `--dry-run` 后加 `--json` 查看各节点的编译结果。确认没有意外撤销或新增直出后提交。

```bash
xrayctl mesh apply --file /etc/xrayctl/cluster.yaml --wait --timeout 5m
```

### 5. 查看并导出纯静态订阅

```bash
xrayctl mesh rollout status
xrayctl list --cluster --subscription static-only
xrayctl list --cluster --subscription static-only --node SG01
xrayctl export --cluster --subscription static-only --format uri --output /root/static-only.txt
```

`--subscription static-only` 限定导出范围。省略时可能合并其他启用的订阅。需要分协议导出时，选择相应命令。

```bash
xrayctl export --cluster --subscription static-only --protocol vless --output /root/static-vless.txt
xrayctl export --cluster --subscription static-only --protocol hy2 --output /root/static-hy2.txt
```

导出只包含已验证的线路。文件含客户端访问凭据，请妥善保管。再次导出需使用新文件名。

### 6. 按需同步到 Sub-Store

已配置后端可直接测试和同步。首次使用默认后端时，先在 Sub-Store 建好同名本地订阅，再生成私有模板，填写真实的 HTTPS 后端地址和可选鉴权头。已有配置应保留其他后端，使用自定义 `credentialsFile` 时直接维护该文件。

```bash
xrayctl mesh spec init-template --secret --output /root/substore.secret.yaml
vi /root/substore.secret.yaml
chmod 600 /root/substore.secret.yaml
xrayctl mesh sub set --file /root/substore.secret.yaml
```

先测试后端并预览待推送的线路。确认目标和数量后再加 `--apply`，最后检查状态。

```bash
xrayctl mesh sub test --subscription static-only
xrayctl mesh sub sync --subscription static-only
xrayctl mesh sub sync --subscription static-only --apply
xrayctl mesh sub status
```

客户端使用 Sub-Store 提供的订阅地址。不要分发后端管理地址。`emptyGuard: true` 会阻止空结果覆盖已有内容，停用或清空订阅后请单独核查远端残留。

停用订阅、切换远端目标或清理本地凭据后，用 `mesh sub status` 查看旧目标指纹。核实旧内容已删除或替换后，运行 `mesh sub retire --subscription 订阅名 --target-id 旧目标指纹` 预览，加 `--apply` 登记确认。该命令不删除远端内容，客户端下载过的链接需另行核查。

### 7. 撤销分配、轮换和退群

只撤销 HK01 时，把第一条规则改为 `nodes: [SG01]`，按步骤 4 重新提交。最后一份授权移除后，入口清理对应出站、客户端身份及含旧凭据的受管修订。其他订阅仍在使用的出站会保留。没有独立直出授权时，静态线路失效或被撤销不会自动开放直出。

更换供应商密码时，按步骤 2 准备新文件并导入新版本。

```bash
xrayctl mesh static import --ref us-isp-v2 --file /root/xrayctl-upstreams/us-isp-v2.txt
```

保持 `name: US-ISP` 不变，将 `secretRef` 改为 `us-isp-v2`，重新应用并核对所有共享入口。**先在供应商处停用旧凭据并断开旧会话**，再预览并登记停用。`retire --apply` 删除控制机的旧副本，不会调用供应商接口。旧版本仍被 YAML 引用或同一凭据仍在分发时会拒绝操作。

```bash
xrayctl mesh static retire --ref us-isp-v1
xrayctl mesh static retire --ref us-isp-v1 --apply
```

| 事件 | 如何处理 |
| --- | --- |
| 主动退群 | 成员先运行 `xrayctl mesh leave` 预览，确认后加 `--apply`。清理托管业务凭据、历史修订、临时备份和接收私钥后发送签名回执，随后清理本机身份。手工上游保留。中断后重试同一命令 |
| 失联强制退群 | `mesh leave --force --apply` 仍执行本机清理。控制机可能未收到通知，恢复管理后核实原节点是否已吊销 |
| 踢出或吊销 | 控制机先用 `xrayctl mesh node kick HK01` 预览，确认后加 `--apply`。撤权后管理员还需从 YAML 中移除该节点并重新应用。`mesh rollout status` 分别列出回执、待停用版本和共享入口 |
| 授权到期 | `nodes.maintenance.offlineGrace` 默认 15 分钟。入口无法续期时，协调程序停用相关出站并清理受管业务副本。失控主机可能不执行清理，仍需轮换供应商凭据 |
| 控制机退群 | 预览持有凭据的成员，核对未确认清理项。保留的灾备目录含 CA 等敏感材料，排除静态凭据库和接收私钥，需另行保管原始凭据 |

### 8. 核对清理结果

- `mesh rollout status --json` 分别报告业务收敛和 `security_cleanup`。检查 `static_cleanup` 中的旧授权、回执、共享入口和供应商确认时间。签名回执证明节点作出了报告，无法证明失控主机上所有副本已销毁。旧库未记录的授权编号或时间留空。
- 独立定时器在上次检查结束后 10 秒再检查，调度精度 1 秒。授权无效时先停用本机 Xray，再由协调程序移除失效线路并恢复允许的业务。正常调度下的目标为 11 秒内发起停用，系统阻塞和服务停止耗时另计。通过 `mesh status --json` 的 `static_safety` 核对最近观测到的截止时间、停用确认和磁盘清理时间。
- `uninstall --purge --apply` 会删除整个托管部署，包括本机手工上游。若中断，重试同一命令。退群或卸载后检查状态目录中的 `mesh-retirement-*.json`，核实未确认事项，文件仅保留退役元数据。
- 控制机退群后用 `mesh backup list` 查看灾备清单，30 天到期提醒复核，不自动删除。用 `mesh backup destroy --name 备份目录名` 预览，确认不再需要后加 `--apply`。工具的查看和销毁操作记入 `mesh-backup-audit.jsonl`。系统直接访问需另行审计。目录删除不保证介质擦除，外部备份须单独处理。

## ✅ 验证

在两台入口分别执行 `xrayctl upstream list --json`，核对 `source` 为 `cluster_static` 的上游。控制机执行以下命令。

```bash
xrayctl mesh rollout status
xrayctl list --cluster --subscription static-only
xrayctl mesh sub status
```

| 检查项 | 本例全部生效时 |
| --- | --- |
| HK01、SG01 | 分别为 1/1、2/2 个集群静态上游。HK01 没有 JP-ISP |
| static-only | 4/4 条线路，其中 VLESS 3 条、Hy2 1 条。SG01 不会生成 Hy2 → US-ISP |
| 发布状态 | 本地导出为 `LocalOnly`，配置后端并确认推送后为 `Verified` |

## ⚠️ 常见问题

### 为什么入口不能直接修改这条上游？

`cluster_static` 由控制机分配，本机 `update`、`remove` 和 `detach` 会拒绝修改，`clear` 与 `prune` 会跳过它。`relay.includeStatic` 仅引用入口手工维护的 `static` 上游。集群成员派生的上游来源为 `mesh`。

### 为什么应用超时或线路不足？

先检查 `xrayctl mesh rollout status`。等待超时可能发生在声明提交之后。用 `xrayctl mesh node describe SG01`、`xrayctl mesh events --node SG01 --since 1h` 和 `xrayctl doctor --cluster` 定位问题。依次核对实际编号、角色、公钥、同名冲突、凭据协议、公网解析、供应商白名单及 UDP 端口。远端未同步时再核对 Sub-Store 的目标名称、来源和凭据。

### 踢出成功能证明远端已删除密码吗？

不能。清理回执只代表成员报告的业务清理结果。“远端未确认”不能靠证书吊销或授权到期消除。对无法核实的主机，应轮换所有受影响的供应商凭据，并检查手工导出、备份及远端订阅。

## 🔗 相关资源

- [集群 YAML 模板](../cluster.example.yaml) · [Sub-Store 凭据模板](../substore.secret.example.yaml)
- [集群配置修订与回滚](operations.md#集群配置修订) · [安装与升级](installation.md) · [首页](../README.md)
