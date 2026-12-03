# bbkr

`bbkr`（bind broker）是跑在**每台 BIND 主机上**的单功能、令牌鉴权 HTTPS daemon，
把控制器管理该 BIND 所需的一切操作 API 化：zone 生命周期（`addzone`/`delzone`/reload）、
事务性记录变更（nsupdate 等价原子性）、AXFR dump、按 zone 的 DNSSEC（原生
`dnssec-policy` + inline signing）、主机状态，以及 append-only 审计。

- 设计与威胁模型：[`DESIGN/DESIGN.md`](../../DESIGN/DESIGN.md)
- 完整 API 契约：[`docs/api-reference.md`](../api-reference.md)
- 配置样例：[`example.config.yaml`](../../example.config.yaml)
- English deployment guide: [`README.md`](../../README.md)

## 前置要求

- Linux 主机 + **BIND ≥ 9.18**（9.20 实测通过）、systemd
- 内置部署脚本（`scripts/`）面向 Debian/Ubuntu；其他发行版可手工部署
  （RHEL 系在路线图上）
- `bbkr` 二进制（release tarball 或源码构建，Go ≥ 1.26）

## 部署

### 一键部署

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh | sudo bash
```

`install.sh` 会下载对应架构的最新 release（sha256 校验）、执行下述主机初始化、安装
`/usr/local/bin/bbkr` + `bbkr.service` 并启动；若无任何 token 则创建首个 admin
token（明文只打印一次），最后输出待 pin 的 TLS 指纹。幂等、可重复执行即升级。
环境变量覆盖（写在 `sudo` 后面）：

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh \
  | sudo VERSION=v0.0.1 MGMT_CIDR=100.64.0.0/12 bash
# 仓库内用本地构建的二进制：
sudo BBKR_BIN=./bin/bbkr bash scripts/install.sh
```

以下是脚本所做事情的手动等价步骤：

### 1. 初始化 BIND 主机

`scripts/init-named.sh` 幂等、可重复执行。以 root 运行：

```bash
sudo bash scripts/init-named.sh
# 或者不拉仓库：
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/init-named.sh \
  -o /tmp/init-named.sh && sudo bash /tmp/init-named.sh
```

它会（缺 bind9 时先安装）：

- 若 systemd-resolved stub 占用 53 端口则关闭（`DNSStubListener=no`），并把主机
  `resolv.conf` 指向上游解析器（**绝不指向本机 BIND**——它是纯权威服务器）
- 确保 `named.conf.options` 含 `allow-new-zones yes;`、`recursion no;`、
  `key-directory`，以及仅回环的 rndc `controls` 通道（+ `rndc.key`）
- 创建 `zones_dir`（`/etc/bind/zones`，`root:bind` 2775）、系统用户 `bbkr`
  （编入 `bind` 组）、`/etc/bbkr`、`/var/lib/bbkr`（0700）、`/var/log/bbkr`（0750）
- 生成 `/etc/bbkr/config.yaml`，`rndc` 路径为自动探测值——**已存在的配置绝不覆盖**
- 设置了 `MGMT_CIDR` 且 ufw 启用时配置防火墙（53 放行、9477 仅管理网段、953 对外拒绝）
- 用 `named-checkconf`、`rndc status`、本机 `dig` 自检

可用环境变量覆盖：`MGMT_CIDR=100.64.0.0/12 LISTEN=100.64.0.1:9477 sudo -E bash init-named.sh`。

### 2. 安装二进制与 systemd unit

```bash
sudo install -m 0755 bbkr /usr/local/bin/bbkr
sudo tee /etc/systemd/system/bbkr.service >/dev/null <<'EOF'
[Unit]
Description=bbkr - BIND zone management broker
After=network-online.target bind9.service named.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/bbkr serve
ExecReload=/bin/kill -HUP $MAINPID
User=bbkr
Group=bbkr
Restart=on-failure
RestartSec=2

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadWritePaths=/etc/bind/zones /var/lib/bbkr /var/log/bbkr

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now bbkr.service
```

注意：

- 若你在 `config.yaml` 里改了 `zones_dir` / `store_dir` / `log_dir`，
  `ReadWritePaths` 要同步改。
- unit 依赖 `bbkr` 用户在 `bind` 组里（init 脚本已处理），才能读
  `/etc/bind/rndc.key`、写 `zones_dir`。
- 首次启动会在 `store_dir` 自动生成自签 TLS 证书，并把 SHA-256 指纹打进日志。

### 3. 签发首个 admin token

离线子命令请以 **`bbkr` 用户**执行，保证 `tokens.json` 属主正确：

```bash
sudo -u bbkr bbkr token create --id admin --role admin --zones '*'
# token created: id=admin role=admin zones=[*]
# bb_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx   <- 明文只出现这一次
# warning: this plaintext is shown exactly once; store it now
```

daemon 会自动加载新 token（子命令会发 `SIGHUP`；`systemctl reload bbkr`
同样会重读 config + tokens）。

### 4. 客户端 pin 证书指纹

```bash
sudo -u bbkr bbkr fingerprint
# 88c417ac…（DER 证书的 SHA-256）
```

通过带外渠道把这个值交给客户端做指纹 pin，不要首次见到即信任（TOFU）。

### 5. 验证

```bash
curl -sk https://127.0.0.1:9477/health
# {"code":0,"message":"ok","ts":"…","request_id":"…","data":{"status":"ok",…}}

curl -sk https://127.0.0.1:9477/rzovr/v1/status -H "Authorization: Bearer $TOKEN"
```

对真机的全链路验证（zone 生命周期、记录事务、DNSSEC、adopt、RBAC、幂等、审计）
用 `tools/e2e.sh`：

```bash
sudo TOKEN=bb_xxx DNS=127.0.0.1 bash tools/e2e.sh   # 退出码非零即红
```

## 建第一个 zone

```bash
curl -sk -X POST https://127.0.0.1:9477/rzovr/v1/zones \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"example.com","dnssec":true,
       "records":[{"name":"ns1","type":"A","ttl":3600,"rdata":"203.0.113.1"},
                  {"name":"ns2","type":"A","ttl":3600,"rdata":"203.0.113.2"}]}'
```

BIND ≥ 9.20 会拒绝加载"区内 NS 没有 A/AAAA glue"的 zone，所以创建时要么像上面一样
带上 glue `records`，要么 `ns` 传区外名字。之后用 `records:apply` / `records`
做原子变更（见 [API 参考](../api-reference.md)）。

## 日常运维

| 事项 | 做法 |
|---|---|
| 结构化日志 | journald（`journalctl -u bbkr`），slog JSON |
| 审计 | `/var/log/bbkr/audit.jsonl`；每日轮转为 `audit-YYYYMMDD.jsonl.tar.gz`，保留 `logging.audit_keep_days` 天 |
| 重载配置/令牌 | `systemctl reload bbkr`（SIGHUP） |
| 轮换 token | `bbkr token create` 新 → 下发 → `bbkr token revoke --id 旧` |
| 换证书 | 替换 `store_dir` 里的 `broker.crt`/`broker.key` → `systemctl restart bbkr` → 客户端重新 pin |
| 升级 | `sudo bash scripts/update.sh`（只换二进制 + 重启，失败自动回滚；config/tokens/zones 不受影响）——若需同时刷新 systemd unit 则重跑 `install.sh` |
| 坏变更回滚 | 自动：任何失败的变更都会恢复 `<zone>.db.prev` 并重新 reload |

## 源码构建

```bash
go vet ./... && gofmt -l .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X main.Version=$(git describe --tags --always)" \
  -o bin/bbkr ./bbkr
```

务必带 `-trimpath`，避免构建机路径泄漏进运行时 panic 输出。
CI（`.github/workflows/ci.yml`）强制 gofmt/vet/build 并扫描二进制中的 Windows 路径。
发布全自动：push 到 `main` 后 `auto-tag.yml` 按 conventional commits 推断版本
（`feat` → minor，`fix`/`chore`/… → patch，`!`/`BREAKING CHANGE` → major；纯文档或
不符合约定的提交不发版），然后**直接调用** `release.yml` 发布 tarball
（GITHUB_TOKEN 推的 tag 不会触发 `on: push` —— GitHub 防递归规则，故用
 workflow_call 串联）；产物：linux amd64/arm64 + `init-named.sh` + `install.sh` +
 `update.sh` + checksums。手动 `v*` tag 依旧有效；`release.yml` 也可手动 dispatch 补发任意 tag。

## 许可

私有仓库，保留所有权利。
