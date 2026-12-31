# 安全公告与内置核心依赖治理台账

[首页](../README.md) · [安装与升级](installation.md) · [命令与故障处理](operations.md)

本文档用于独立管理 `xrayctl` 源码依赖与内置 `Xray-core` 第三方二进制的已知安全公告（SEC-11）、可达性评估、例外记录与定期复核机制。

## 1. 依赖基线与当前版本

| 组件 | 当前版本 | 固定校验方式 | 源码/官方来源 |
| --- | --- | --- | --- |
| `xrayctl` | `v1.12.6` | 仓库 `SHA256SUMS` + 发布清单 + GitHub Artifact Attestations | 本仓库 |
| `gopkg.in/yaml.v3` | `v3.0.1` | `go.sum` + `go mod verify` | 直接且唯一的零传递依赖 |
| 内置 `Xray-core` | `v26.12.31` | `internal/core/archive.go` ZIP 与解压后 ELF 双重 SHA-256 固定 | [XTLS/Xray-core v26.12.31](https://github.com/XTLS/Xray-core/releases/tag/v26.12.31) |
| 历史兼容 `Xray-core` | `v26.12.22`、`v26.11.9` | 保留双架构摘要，用于已有节点迁移、失败恢复与卸载校验。未记录版本的旧修订沿用 `LegacyVersion`（`26.11.9`） | [v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)、[v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) |

### 1.1 `Xray-core v26.12.31` 固定摘要

| 架构 | 官方 ZIP 文件 | ZIP SHA-256 | 解压后 `xray` ELF SHA-256 |
| --- | --- | --- | --- |
| `amd64` | `bin/Xray-linux-64.zip` | `0bbcb82064445b3bac014f36769a5edb0450572648663980b37348c4ecd2b6dd` | `ef3092f3fd22a027102a4bada7119a5e4741f8eccc3f182be44d30490cb8d956` |
| `arm64` | `bin/Xray-linux-arm64-v8a.zip` | `4ec39fc76592cc756f213157852600e2b973721367f84cae63015ddffa8b3b03` | `baa3c10832fd2c53b7a0c113c7130c3db373b7b1b9804bef9f82159cd9e76673` |

`v26.12.31` 的两个官方二进制均由 Go `1.27.5` 构建，仍包含 `github.com/pion/dtls/v3 v3.1.5`。两种架构的扫描结果均为下表所列的 6 条公告，与 `v26.12.22` 相同。

升级自 `v26.11.9`（Go 1.27.3）至 `v26.12.22`（Go 1.27.5、`x/net v0.65.0`、`x/crypto v0.61.0`、`klauspost/compress v1.20.4`）后，已消除 9 条第三方依赖公告命中（`GO-2026-7052`、`GO-2026-7051`、`GO-2026-7049`、`GO-2026-7039`、`GO-2026-7038`、`GO-2026-7037`、`GO-2026-6865`、`GO-2026-6859`、`GO-2026-5932`）。

## 2. 内置核心剩余已知公告评估与例外台账

CI 在每次提交、PR 及每周定时巡检中均会安装固定版本的扫描器（`golang.org/x/vuln/cmd/govulncheck@v1.11.0`，避免 `@latest` 浮动引入供应链漂移，并与 CI 的 Go `1.27.5` 工具链及内置 Go 1.27 二进制保持一致），对 `xrayctl` 源码（默认构建与 `externalcore` 构建）执行零容忍 `govulncheck` 扫描，并同时解压两份官方 ZIP 对 `amd64` 与 `arm64` 的 `xray` ELF 二进制执行 `govulncheck -mode=binary` 扫描。

任何未登记在 `.github/core-vuln-allowlist.txt` 中的新增公告、扫描器执行异常、空报告或格式错误报告都会立即阻断 CI（由 `.github/scripts/check-govuln-report.py` 严格校验 `govulncheck` JSON 协议头与记录结构）。同时，CI 仓库卫生门禁与 `.gitattributes`（`export-ignore`）同步禁止跟踪或导出运行期敏感状态、密钥、锁文件与安全审计日志（含 `security-audit.jsonl`、`security-audit.lock`、`route_observe*.json`、`route_observe*.lock`、`route_probe.lock` 等）。

| 公告编号 | 涉及上游组件 | 风险类型 | 上游修复版本参考 | `xrayctl` 可达性评估 | 当前处置与复核周期 |
| --- | --- | --- | --- | --- | --- |
| [GO-2026-7069](https://pkg.go.dev/vuln/GO-2026-7069) | `github.com/pion/dtls/v3` (`v3.1.5`) | DTLS 客户端认证异常 | `v3.1.14` | **不可达**：`xrayctl` 生成的 Xray 配置仅使用 VLESS+REALITY (TCP/TLS 1.3)、Hysteria2 (QUIC/TLS 1.3)、SOCKS5/HTTP(S) 与 `freedom`/`blackhole`，不启用任何 DTLS/WebRTC 传输层 | 登记为上游追踪例外；待 `XTLS/Xray-core` 升级 `pion/dtls` 至 `>= v3.1.14` 后立即跟进升级并移除例外 |
| [GO-2026-7068](https://pkg.go.dev/vuln/GO-2026-7068) | `github.com/pion/dtls/v3` (`v3.1.5`) | DTLS 客户端认证异常 | `v3.1.14` | **不可达**：同上，未启用 DTLS 协议栈 | 同上，每两周及每次上游新版本发布时复核 |
| [GO-2026-7066](https://pkg.go.dev/vuln/GO-2026-7066) | `github.com/pion/dtls/v3` (`v3.1.5`) | DTLS 握手 CPU 消耗 | `v3.1.13` | **不可达**：同上，未启用 DTLS 协议栈 | 同上 |
| [GO-2026-7057](https://pkg.go.dev/vuln/GO-2026-7057) | `github.com/pion/dtls/v3` (`v3.1.5`) | DTLS 处理 CPU 消耗 | `v3.1.13` | **不可达**：同上，未启用 DTLS 协议栈 | 同上 |
| [GO-2026-7056](https://pkg.go.dev/vuln/GO-2026-7056) | `github.com/pion/dtls/v3` (`v3.1.5`) | DTLS 处理内存消耗 | `v3.1.13` | **不可达**：同上，未启用 DTLS 协议栈 | 同上 |
| [GO-2026-7040](https://pkg.go.dev/vuln/GO-2026-7040) | `github.com/pion/dtls/v3` (`v3.1.5`) | DTLS 对端身份认证风险 | `v3.1.13` | **不可达**：同上，未启用 DTLS 协议栈 | 同上 |

> Hysteria2 底层采用 QUIC（基于 TLS 1.3），不使用 DTLS 协议栈。上述评估最近复核日期为 `2026-12-31`，下次强制复核不晚于 `2027-01-14` 或 `XTLS/Xray-core` 下一正式版发布时。

## 3. 核心升级与回滚流程

1. 下载目标版本 `XTLS/Xray-core` 官方双架构 ZIP 及 `.dgst` 摘要文件，核对 `SHA2-256`。
2. 在 [internal/core/archive.go](../internal/core/archive.go) 中保留历史版本的 `LegacyVersion` 与 `releases` 摘要记录（支持已有节点可信迁移与中断回滚），新增新版本双架构 ZIP 与 ELF 摘要并更新 `Version`。
3. 替换 `bin/Xray-linux-64.zip` 与 `bin/Xray-linux-arm64-v8a.zip`，运行 `bash scripts/release.sh --update-checksums`。
4. 使用目标核心二进制执行全量 `-race` 测试（含 `TestRealXray*`、`TestPinnedAssets`）与 `govulncheck -mode=binary` 扫描，并更新本文档及 `.github/core-vuln-allowlist.txt`。
5. 生产已有节点升级新版 `xrayctl` 后，先执行 `xrayctl status` 对比 `version` 与 `bundled_version`，再用 `sudo xrayctl plan` 与 `sudo xrayctl up --upgrade-core` 受控迁移。

## 4. SBOM、构建证明与独立签名校验

每次正式发布均随附以下供应链证明产物：

- `xrayctl-sbom-<version>.spdx.json`（及 `.sha256`）：SPDX 2.3 JSON 软件物料清单，记录 `xrayctl` 版本、Go 工具链版本、Go 模块依赖以及双架构内置 `Xray-core` 版本与摘要。
- `xrayctl-<version>-SHA256SUMS`（配置发布 GPG 密钥时附带 `xrayctl-<version>-SHA256SUMS.asc` 独立签名，RPM 同时包含 GPG 签名）。
- GitHub Artifact Attestations（SLSA Build Provenance）：可通过 GitHub CLI 独立校验下载产物确由官方仓库工作流从对应提交构建：

```bash
gh attestation verify xrayctl-linux-amd64 --repo Lzf07123/xrayctl
gh attestation verify xrayctl-rhel-v1.12.6.tar.gz --repo Lzf07123/xrayctl
```
