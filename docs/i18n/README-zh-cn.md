# bbkr

`bbkr`（bind broker）是跑在每台 BIND DNS 服务器上的小型 daemon，提供一个带 token 鉴权的
HTTPS API 来管理 DNS zone：创建/删除 zone、原子地增改删记录、导出 zone、开关 DNSSEC、
查看主机状态——并带审计。省得你 SSH 上去手改 zone 文件或手敲 `rndc` / `nsupdate`。

- 完整 API 参考：[`docs/api-reference.md`](../api-reference.md)
- 设计与安全模型：[`DESIGN/DESIGN.md`](../../DESIGN/DESIGN.md)
- English：[`README.md`](../../README.md)

## 环境要求

- 运行 **BIND 9.18+**（在 9.20 上验证过）且带 **systemd** 的 Linux 主机
- 一键安装脚本支持 **Debian / Ubuntu**（其他发行版需手动部署）
- 该主机上的 **root** 权限

## 安装

在 BIND 主机上执行下面这一条命令，它会安装并启动 `bbkr`，并创建你的第一个 admin token：

```bash
curl -fsSL https://raw.githubusercontent.com/Peregrinek/bind_broker/main/scripts/install.sh | sudo bash
```

需要走代理？在 `bash` 前传 `PROXY=http://host:port` 并追加 `-s -- --with-proxy`，
GitHub 下载和 apt 都会走代理（详见 [`docs/install.md`](../install.md)）。

结束后会打印一个 `deployment complete` 框，里面有你的 **admin token——只显示一次，
请立刻复制**：

```
[bbkr-install]  deployment complete
[bbkr-install]    listen : https://127.0.0.1:9477
[bbkr-install]    initial admin token (plaintext shown ONCE — copy it now):
[bbkr-install]      token created: id=admin role=admin zones=[*]
[bbkr-install]      bb_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

此时 `bbkr` 已监听在 `https://127.0.0.1:9477`。

## 试一下

```bash
# 是否存活
curl -sk https://127.0.0.1:9477/health

# 创建一个 zone（把 token 换成你自己的）
TOKEN=bb_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
curl -sk -X POST https://127.0.0.1:9477/rzovr/v1/zones \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"example.com","records":[
        {"name":"ns1","type":"A","rdata":"203.0.113.1"},
        {"name":"ns2","type":"A","rdata":"203.0.113.2"}]}'
```

## 更多

- [`docs/install.md`](../install.md) — 手动安装步骤、主机初始化、第一个 zone
- [`docs/operations.md`](../operations.md) — 升级、轮换 token、日志、审计
- [`docs/api-reference.md`](../api-reference.md) — 完整 HTTP API
- [`docs/reverse-proxy.md`](../reverse-proxy.md) — 经 nginx / Caddy / Apache 反代
- [`DESIGN/DESIGN.md`](../../DESIGN/DESIGN.md) — 设计与安全模型

## 许可

[MIT](../../LICENSE) © 2026 PeregrineK
