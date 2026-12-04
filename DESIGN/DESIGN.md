# bind_broker — 设计文档

> v0.0.1 范围冻结文档。**先设计后代码**：本文定稿后才动代码。
> 仓库约定见 `AGENTS.md`；给 BIND 主机运维看的安装手册将来放 `docs/`（v0.0.1 实现时补）。

## 0. 定位

跑在每台 BIND 主机上的**单功能 daemon**：把"对这台 BIND 能做的一切管理操作"
暴露成鉴权 HTTP API。控制器（任何 HTTP 客户端：脚本、CI）推意图，broker 本地执行
（写 zone 文件 + rndc）。

### 0.1 为什么存在（实测依据，BIND 9.20.30）

1. **DNS 协议面没有"写文件"动词**：`rndc addzone` 要求 master file 先存在；
   `allow-update` / `update-policy` / `dynamic yes` / 省掉 `file` 选项——对照实验全部
   `file not found`。纯远程 nsupdate/rndc 闭不上 zone bootstrap 的环。
2. **文件渲染 + rndc 只在同机成立**：异机时控制器的写路径没有落点。
3. **发 TSIG key / 暴露 953 给管理网**的安全面，比"单一、可审计、最小权限的 HTTPS
   端点"更宽：TSIG 一旦发出即长期有效、可离线使用、难按 zone 收权。

结论：commissioning 时预置一个单功能 broker，bootstrap 缺口与远程写路径一次解决；
此后建 zone / 改记录 / 删 zone 全远程，**包括没有任何终端可用的那天**。

### 0.2 主从关系

broker 与 named 同主机、同命运：broker 是 named 的"手"（唯一写者），控制器是"脑"。
broker 不含业务判断：diff 可以是机械的（desired-set 对比），但"该不该这么改"永远在控制器。

## 1. 目标 / 非目标

### 1.1 v0.0.1 目标

- **API 化一切管理动作**：zone 创建/删除/状态/reload、记录事务（nsupdate 等价原子性）、
  记录 dump、主机状态（§3）。
- **安全令牌**：bearer token、角色 + zone glob 白名单、静态只存 SHA-256、创建时明文
  仅打印一次；强制 TLS + 客户端 pin 指纹；append-only 审计日志（§4）。
- **单写者 + 原子性**：broker 是 `zones_dir` 唯一写者；文件 temp+rename+fsync；
  reload 失败自动回滚；变更 verb 支持幂等键（§5/§7）。
- **独立校验**：broker 不信任控制器——所有记录/name 自己按白名单规则校验（§3.4）。
- **DNSSEC**：per-zone `dnssec-policy` + inline-signing，named 自动管密钥；DS 与签名
  状态经 API 暴露（§5.6）。
- **主机初始化**：`scripts/init-named.sh` 幂等装好 named 与目录/权限/resolved 冲突（§5.7）。

### 1.2 非目标（永远或长期不做）

- 递归/缓存 DNS、Web UI、多租户业务授权。
- TSIG 分发、nsupdate 网络写（v0.0.1 写路径只有本地文件+reload；passthrough 见 §10）。
- 管理 named.conf 主体（只管 addzone/delzone 的 managed 条目）。

## 2. 架构

```
controller(s) ──HTTPS+Bearer token──▶ bind_broker :9477 (loopback / WG)
                                          │  写: temp+rename+fsync → <zones_dir>/<zone>.db
                                          │  结构: rndc addzone|delzone|reload (loopback 953, stock key)
                                          │  读: AXFR/dig @127.0.0.1:53
                                          ▼
                                       named :53 (public) / :953 (loopback only)
```

组件（仓库根级包）：

| 包 | 职责 | 绝不 |
|----|------|------|
| `api` | HTTP 路由、鉴权中间件、信封/错误码、幂等键 | 碰磁盘、exec |
| `bindexec` | 文件渲染/原子写/回滚、rndc exec（带超时）、AXFR dump | 解析 HTTP、鉴权 |
| `registry` | managed zones 状态（state.json 原子写）、adopt | 业务判断 |
| `token` | 签发（`bbkr token` 子命令，离线）/校验（常量时间）/scope glob | 存明文 |
| `audit` | JSONL append | 记明文 token |
| `config` | YAML 加载 + env 覆盖 | 读数据库（没有数据库） |

并发模型：每 zone 一把 mutex 串行化变更；读 verb 无锁。单实例部署（每主机一个），
不做多副本。

`bbkr` 单二进制形态：默认子命令 `serve` 跑 daemon；`token create|revoke|list` 与
`fingerprint` 是**离线管理子命令**——直接读写 config/证书文件，不要求 daemon 在跑
（首次启动前即可发 bootstrap token），明文永不出主机。
adopt 是 API verb 而非子命令（§5.4），以保单写者/审计/幂等语义。

## 3. API v0.0.1

### 3.1 约定

- health 用 `/health`；其余 verb 前缀 `/rzovr/v1`；JSON 统一响应信封：
  - 成功：`{"code":0,"message":"ok","ts":"<RFC3339 UTC>","request_id":"<hex>","data":{…}}`
  - 失败：`{"code":<HTTP状态>,"message":"<english>","error":"<stable_code>","ts":…,"request_id":…}`，
    `data` 省略；`error` 为稳定字符串码，message 一律英文。
  HTTP 状态码与信封 `code` 同步（成功时信封 `code` 恒为 0，含 201）。
- 变更 verb 接受 `Idempotency-Key` 头：重复提交返回首次结果（内存 dedup + 审计标记，
  保留窗口 = 进程生命周期；v0.0.1 不持久化 dedup）。
- 认证：`Authorization: Bearer <token>`；无/错 → 401；scope 不足 → 403；zone 不在
  token 的 glob 白名单 → 403（不泄露 zone 存在性：统一 `forbidden_zone`）。
- 列表无分页需求（单主机 zone/记录量级小）；dump 全量返回。

### 3.2 verb 表

| Verb | scope | 语义 |
|------|-------|------|
| `GET /health` | 无 | liveness（不鉴权，供 systemd/防火墙自检） |
| `GET /rzovr/v1/status` | reader | broker/named 版本、uptime、managed zone 数、`rndc status` 尾部 |
| `GET /rzovr/v1/zones` | reader | 全部 zone：managed 标记、served serial、status |
| `POST /rzovr/v1/zones` | admin | `{name, soa?:{mname,rname,refresh,retry,expire,minimum}, ns?:[], default_ttl?, dnssec?:bool, records?:[]}` → 渲染初始文件 → `rndc addzone` → reload；已存在 409；`dnssec:true` 启用 inline 签名（§5.6）；创建前过**可加载性校验**（§5.2），不满足 400 `invalid_zone` |
| `POST /rzovr/v1/zones/{zone}:adopt` | admin | 接管存量 zone：AXFR 读当前 → 渲染写文件 → 登记 managed（§5.4） |
| `GET /rzovr/v1/zones/{zone}` | reader | zonestatus、served serial、managed、文件 mtime/sha256 |
| `DELETE /rzovr/v1/zones/{zone}` | admin | `rndc delzone` + 删 managed file/journal；`?keep_file=true` 可选；非 managed 403 `not_managed`；named 侧已不存在 → 视为已删，仍清理文件/登记（幂等）；非 managed 但 `zones_dir` 仍存其 master 文件（上次 `keep_file` 遗留）→ 再次 DELETE 清除该文件（幂等），二者皆无才 403 |
| `POST /rzovr/v1/zones/{zone}/reload` | admin | `rndc reload <zone>` |
| `GET /rzovr/v1/zones/{zone}/records` | reader | 本地 AXFR → `[{name,type,ttl,rdata,priority?}]` 规范化 JSON；签名 zone 默认滤掉 DNSSEC 类型，`?signed=true` 保留（§5.6） |
| `POST /rzovr/v1/zones/{zone}/records:apply` | admin | `{ops:[{op:"add"\|"del", name,type,ttl?,rdata,priority?}]}` 单事务原子应用 |
| `PUT /rzovr/v1/zones/{zone}/records` | admin | `{records:[…]}` desired-set：broker 与当前集合 diff 后原子应用；无差异 → `changed:false` |
| `GET /rzovr/v1/zones/{zone}/dnssec` | reader | DNSSEC 状态：policy、keys、signed serial、DS/CDS/CDNSKEY（§5.6） |
| `POST /rzovr/v1/zones/{zone}/dnssec` | admin | `{enabled:bool}` 切换 inline 签名（§5.6） |
| `POST /rzovr/v1/zones/{zone}/dnssec:checkds` | admin | 向全局 `resolver` 核对父区实际发布的 DS，与本 zone 派生的 DS 匹配才 `rndc dnssec -checkds published`（§5.6） |
| `GET /rzovr/v1/logs/stream` | admin | SSE（`text/event-stream`）长连接，实时推送 daemon 的 slog 日志，供远程调试；仅推**实时**日志不 replay 历史，客户端断开即止（§8） |

### 3.3 记录事务语义（nsupdate 等价）

- `records:apply` 的 ops 列表在**一个**应用单元里生效：读当前文件模型 → 内存中按序
  应用 ops（del 不存在的记录 = no-op 不报错；add 与现有完全相同 = no-op）→ 渲染 →
  原子换文件 → reload。任一步失败 = 整体失败，磁盘保持原状（§5.3 回滚）。
- `del` 语义对齐 nsupdate：`{op:del, name, type}` 删该 name+type 全部；带 `rdata` 则只删匹配行。
- serial 由 broker 在内容真变化时自增（`YYYYMMDDNN`，同日 NN 递增），**任何请求不可指定**；
  响应回带新 serial 与 `changed` 布尔。

### 3.4 独立校验（不信任控制器）

- 类型白名单：`A AAAA CNAME MX NS TXT SRV CAA`。
- name 标签规则：RFC1035 + `_` 前缀标签 + 仅最左 `*` 通配符；总长 ≤253。
- 按类型 rdata 校验（A=IPv4、AAAA=IPv6、CNAME/NS=单 FQDN、MX=priority+FQDN、
  SRV=`weight port target`+priority、CAA=`flags tag value`、TXT 自动加引号转义）。
- zone 名校验 + 可选 `zone_guard.allowed_suffixes`（配置级白名单，空=不限）。
- 校验失败 400 `invalid_record` / `invalid_zone`，附字段级 message。

## 4. 安全模型

### 4.1 传输

- TLS 强制（无明文降级开关）。首启自动生成自签证书（10 年），**指纹打印到日志与
  `bbkr fingerprint`**；客户端 commissioning 时 pin。换证书 = 替换文件 + 重启。mTLS = §10。
- 默认监听 `127.0.0.1:9477`；被管异机时配置为本机管理网地址（如 Wireguard IP）。
  防火墙责任在主机侧：9477 只认回环 + 管理网段（§4.5）。

### 4.2 令牌

- 格式 `bb_` + base64url(32B 随机)。存 `<store_dir>/tokens.json`（JSON，不放 config
  YAML），每 token 一条 `{id, sha256, role, zones, created_at}`，权限（role + zones
  glob）随记录走；**明文永不落盘/落日志**（审计只记 id + sha 前 8 位）。
- 角色：`admin`（全部 verb）/ `reader`（GET 类）。`zones` 为 glob 白名单（默认 `["*"]`），
  如 `["*.example.com", "dev.example.net"]` 收爆炸半径。
- 签发：`bbkr token create --id <id> --role admin --zones '*'` → 明文**仅打印一次**，
  SHA-256 追加进 tokens.json（原子重写）。吊销 = `bbkr token revoke --id <id>`（同机制删除）；
  `bbkr token list` 只列 id/role/zones/创建时间。子命令离线操作 tokens.json，daemon 在跑时
  需 `SIGHUP` 重载（broker 支持）或重启生效。
- 校验：常量时间比较；失败按源 IP 指数退避（1s→60s 封顶，5 次触发），审计记 `auth_fail`。

### 4.3 审计

`<log_dir>/audit.jsonl`（JSONL append）：
`{ts, request_id, token_id, token_sha8, verb, zone, payload_sha256, changed, result, duration_ms, rndc_tail}`。
所有变更 verb 与 auth_fail 必记；读 verb 默认不记（配置可开）。

轮转内置（不依赖外部 logrotate）：每日本地 0 点把 `audit.jsonl` rename 为
`audit-YYYYMMDD.jsonl` → 立即重开新文件继续写（同目录 rename，审计不中断）→
后台打包为 `audit-YYYYMMDD.jsonl.tar.gz` 并删散文件；保留 `logging.audit_keep_days`
天（默认 30，0 = 不删）。打包失败只记日志，不阻断审计写入。

### 4.4 单写者与文件安全

- broker 用户编入 `bind` 组：写 `<zones_dir>`、读 `/etc/bind/rndc.key`（loopback rndc）。
- `store_dir`（0700，owner bbkr）收拢 broker 全部自有数据：cert/key、tokens.json、
  state.json；日志（audit.jsonl）按 FHS 归 `log_dir`（`/var/log/bbkr`）。
  两处内部文件名均固定，不逐项配路径。
- `zones_dir` 之外不写；named.conf 主体不碰（addzone/delzone 走 rndc 的 managed 条目）。
- 写盘 = 同目录 temp + fsync + rename；保留上一代 `<zone>.db.prev` 供回滚。
- DNSSEC 私钥由 named 在 `key_directory` 生成/轮换；broker 不读写、不经过 broker 进程。

### 4.5 网络放置与防火墙

| 方向 | 端口 | 对端 | 用途 |
|------|------|------|------|
| in | 53 udp/tcp | 任意 | named 权威应答 |
| in | 9477 tcp | 回环 + 管理网段（如 `100.64.0.0/12`） | broker 唯一写通道 |
| in | 953 tcp | **仅回环** | rndc（broker 本地执行） |
| out | 53 | 从服务器（如有） | notify/AXFR |

### 4.6 威胁模型摘要

| 失陷 | 后果 | 缓解 |
|------|------|------|
| reader token 泄露 | zone dump（多为公开数据） | glob 白名单、轮换 |
| admin token 泄露 | glob 内 DNS 全控制 | glob 收半径、审计可追溯、轮换 |
| 传输被窃听 | — | TLS + pin |
| 重放 | — | TLS + 幂等键 + 审计 |
| broker 主机失陷 | 游戏结束 | 超出本项目边界（主机安全的事） |
| 暴力猜 token | — | 256-bit 随机 + 源 IP 退避 |

## 5. BIND 集成细节

### 5.1 前提（主机侧，由 `scripts/init-named.sh` 负责，§5.7）

- BIND ≥ 9.18；`named.conf.options` 有 `allow-new-zones yes;`。
- `<zones_dir>`（默认 `/etc/bind/zones`）对 broker 用户可写（bind 组）。
- stock `controls`（回环 + stock rndc-key）保持原样；**不配 TSIG、不开 953 外曝**。
  控制通道没有 Unix IPC 替代：`controls` 的 `unix` 变体在 BIND 语法中标为
  `unsupported; # not implemented`，回环 TCP + rndc-key 已是主机本地等价物。

### 5.2 addzone stanza（broker 固定模板生成）

```conf
zone "<zone>" {
	type master;
	file "<zones_dir>/<zone>.db";
	check-integrity no;
	allow-transfer { 127.0.0.1; <dns_addr host>; <config: mgmt_cidr>; };
};
```

`check-integrity no` 不够（9.20 实测压不住 NS glue 检查），还必须满足**可加载性**：
至少一条 apex NS；区内（in-bailiwick）NS 目标必须在同一文件里有 A/AAAA glue，否则
`not loaded due to errors`。broker 在 create 前自己校验（`CheckLoadable`），不满足直接
400 `invalid_zone`（附目己可读的 message），不把模糊的 rndc 失败丢给控制器；因此
create 支持可选 `records`（与 nsupdate 同一套校验）一次性带入 NS+glue。

`allow-transfer` 放行回环、`dns_addr` 主机（bbkr 的 AXFR/SOA 查询源地址）与管理网段
供控制器直连 AXFR 做复核/诊断（IP 白名单，不要密钥）。
启用签名的 zone（§5.6）stanza 追加两行：

```conf
	dnssec-policy "<config: dnssec.policy>";
	inline-signing yes;
```

### 5.3 原子写与回滚

```
render → temp(<zone>.db.tmp) → fsync → rename 覆盖 <zone>.db → rndc reload <zone>
reload 失败 → rename .prev 回 <zone>.db → rndc reload → 返回 failed(rndc 输出尾部)
```

落盘前还有一道**可加载性校验**（§5.2 的 NS/glue 规则）：变更后的 zone 若不可被
named 加载（如 desired-set 删掉了区内 NS 的 glue）→ 400 `invalid_zone`，磁盘不动，
不走回滚路径。

### 5.4 managed / foreign

- `registry`（`<store_dir>/state.json`，原子写）记录 broker 创建的 zone（name/created_at/last_serial）。
- 变更 verb 作用于非 managed zone → 403 `not_managed`（读 verb 允许，AXFR 本来就可读）。
- 接管存量 zone：`POST …/zones/{zone}:adopt`（admin，过幂等键）——daemon 进程内执行
  （AXFR 读当前 → 渲染写文件 → 登记），走与其他变更 verb 同一套单写者/mutex/审计路径；
  用于把历史 zone 纳管，不丢数据。

### 5.5 serial

broker 自增 `YYYYMMDDNN`（内容真变化才递增），写进文件 SOA；`GET` 类回带 served serial
（以 named 应答为准，与文件不一致 = drift，status 里标出）。
签名 zone（inline-signing）的 served serial 由 named 独立维护，**领先于**未签名文件
serial（9.20 实测）：因此 reload 后校验与 drift 判定对签名 zone 用 `served ≥ file`，
未签名 zone 用 `served == file`。

### 5.6 DNSSEC（dnssec-policy + inline-signing）

- **选型**：BIND 原生 `dnssec-policy` + inline-signing。broker 永远只写**未签名** master
  file；named 维护签名副本并自动管密钥（生成/轮换；CDS/CDNSKEY 是否发布取决于策略，BIND 内置 `default` 不发布）。理由：零新增
  依赖；私钥永不离开 named；§5.3 原子写/回滚语义不变（回滚的仍是未签名文件，reload
  后 named 重签）。
- **启用**：create zone 参数 `dnssec:true` → stanza 加 `dnssec-policy "<policy>";
  inline-signing yes;`。policy 名来自 config（默认引用 BIND **内置** `default`；实测 9.20 为单 **CSK**
  ECDSA P-256 + NSEC，且不发布 CDS/CDNSKEY。`default`/`insecure`/`none` 是内置名，
  不可自定义同名策略；要改算法/NSEC3 就自建策略再改 config）。
- **切换**：`POST …/dnssec {enabled}` 经 `rndc modzone` + **全量** `rndc reload`（9.20 实测：
  modzone 只改配置文本，zone 级 reload 不会应用 dnssec-policy/新 file 路径）；以
  `rndc zonestatus` 的 `secure:` 字段做运行时验证，失败自动回退原 stanza 并报 502。
  目标 named 不支持 modzone → 501 `unsupported_verb`。关闭需等既有签名过 TTL 才真正
  无签名，响应语义是 accepted。
- **观测**：`GET …/dnssec`（及启用成功后的 `POST`）回 policy 状态、keys、signed serial、
  `delegation_records`（原始 DS/CDS/CDNSKEY/DNSKEY）与 broker 派生的 `ds[]`（优先取 CDS，
  无则由 KSK/CSK 的 DNSKEY 走 SHA-256 派生，等价 `dnssec-dsfromkey`，无需手动建键）。
  **DS 提交父区是控制器的事**，broker 只负责算好并暴露。
- **父区 DS 核对（checkds）**：`POST …/dnssec:checkds` 先向全局 `resolver`
  （上游递归解析器）查父区**实际发布**的 DS，与本 zone 派生的 `ds` 逐条比对；**匹配才**
  执行 `rndc dnssec -checkds <state> <zone>`（默认 published）推进 policy 状态机
  （ds: hidden→published）；不匹配则不改 named 状态，只回 `matched:false` + expected/observed。
- **前提（重要）**：inline-signing 要 named 能**写** `zones_dir`（生成 `.signed.jnl`/`.jbk`/
  临时 dump）。Ubuntu 的 AppArmor `usr.sbin.named` profile 是 `/etc/bind/** r`（只读）、
  `/var/lib/bind/** rw`，故 `zones_dir` 默认 `/var/lib/bind/zones`；若放在 `/etc/bind` 下，
  未签名 zone 能读但一开 DNSSEC 就 `permission denied`（`secure:` 永远 no）。create 带
  `dnssec:true` 与 `POST …/dnssec` 都会等 `secure:yes`，不达则 502 并回滚/清理（不假成功）。
- **dump**：签名 zone 的 AXFR 含 RRSIG/NSEC/DNSKEY 及 BIND 内部保留类型（实测见
  TYPE65534）；broker 只建模固定记录类型，AXFR 遇未建模/保留类型**跳过**而非整体失败。
  `GET …/records` 默认滤掉 DNSSEC 类型（未签名视图），`?signed=true` 原样保留。
- 密钥与签名副本在 named 私有目录（`key_directory`），在 broker 单写者边界之外（§4.4）。

### 5.7 主机初始化脚本（scripts/init-named.sh）

- 幂等、可重复执行；英文输出；任一步失败即非零退出。v0.0.1 目标 Debian/Ubuntu（apt），
  RHEL 系 v0.1。
- 职责清单：
  1. 安装 bind9（unit 名适配 `bind9.service` / `named.service`，不写死）。
  2. systemd-resolved stub 冲突：`DNSStubListener=no` + resolv.conf 指向上游（绝不指本机）。
  3. `named.conf.options`：确保 `allow-new-zones yes;`、`recursion no;`、`key-directory`。
  4. 目录/权限：`zones_dir`（root:bind，2775）、keys 目录、`bbkr` 系统用户 +
     `/etc/bbkr`（config）、`/var/lib/bbkr`（store_dir，0700）、`/var/log/bbkr`
     （log_dir，0750，均 owner bbkr）。
  5. rndc：校验/生成 `rndc.key`，controls 仅回环。
  6. 可选防火墙（有 ufw 且给了 `MGMT_CIDR` 才动）：53 放行、9477 仅管理网段、953 外拒。
  7. 自检：`named-checkconf` + 启动 + `rndc status` + 本机 `dig`。
  8. 环境探测 + 生成 config：定位 `named`/`rndc` 实际路径（`command -v`，兼容
     Debian/RHEL 系包布局）与 unit 名，按 §6 模板生成 `/etc/bbkr/config.yaml`
     （填入探测值；**已存在则不覆盖**，只报告差异）。
- 不安装 bbkr 本体：二进制 + unit + 首个 token 由一键脚本 `scripts/install.sh` 负责
  （拉 GitHub release + 调 init-named.sh + 装 unit + bootstrap，见 README）。
  init-named.sh 只管 BIND 主机侧，职责不交叉。

## 6. 配置参考（`/etc/bbkr/config.yaml`，0600；由 `scripts/init-named.sh` 探测生成，§5.7）

```yaml
listen: "127.0.0.1:9477"          # 异机被管：改本机管理网地址
dns_addr: "127.0.0.1:53"          # 本机 named 查询地址（SOA 复核 + AXFR）；
                                  # loopback:53 不可用的环境（如 WSL mirrored）改实地址
resolver: "system"                # broker 自身出站查询的上游解析器（checkds 核对父区 DS）；
                                  # "system" = 用 /etc/resolv.conf，或填 "host:port"
store_dir: "/var/lib/bbkr"        # broker 自有数据，布局见下（§4.4）
log_dir: "/var/log/bbkr"          # 日志（audit.jsonl）；slog 走 stdout/journal
zones_dir: "/var/lib/bind/zones"   # 必须在 named 可写处：Ubuntu AppArmor 令 /etc/bind
                                  # 对 named 只读，而 inline-signing 要在此写
                                  # .signed.jnl/.jbk，故默认放 /var/lib/bind 下
mgmt_cidr: "100.64.0.0/12"        # 写进 addzone 的 allow-transfer
rndc:
  path: "/usr/sbin/rndc"
  timeout_s: 10
zone_guard:
  allowed_suffixes: []             # 建 zone 白名单，空=不限
dnssec:
  policy: "default"                # BIND 内置 default 策略（9.20 实测：单 ECDSA P-256 CSK + NSEC）
  key_directory: "/var/lib/bind/keys"  # named 职责；broker 不读写
logging:
  level: "info"
  audit_keep_days: 30              # audit-*.jsonl.tar.gz 保留天数；0 = 不删（§4.3）
```

`store_dir` 内部布局（文件名固定，不单独配路径）：

```
/var/lib/bbkr/                     # 0700 owner bbkr
  broker.crt / broker.key          # 首启自动生成自签（0600）；§4.1
  tokens.json                      # 令牌库（0600）；`bbkr token` 子命令维护；§4.2
  state.json                       # managed zones 登记；§5.4

/var/log/bbkr/                     # 0750 owner bbkr
  audit.jsonl                      # append-only 审计；§4.3
  audit-YYYYMMDD.jsonl.tar.gz      # 每日轮转打包；保留 audit_keep_days 天
```

tokens.json 示例：

```json
{
  "tokens": [
    {"id": "admin-prod", "sha256": "<hex>", "role": "admin",
     "zones": ["*"], "created_at": "2025-01-01T00:00:00Z"},
    {"id": "viewer", "sha256": "<hex>", "role": "reader",
     "zones": ["*.example.com"], "created_at": "2025-01-01T00:00:00Z"}
  ]
}
```

env 覆盖前缀 `BB_`（`BB_LISTEN`、`BB_LOGGING_LEVEL`…）；密钥类不接受 env 明文以外的
长期存储（token 明文只存在于签发那一刻的 stdout）。

## 7. 失败语义

| 场景 | 行为 |
|------|------|
| rndc 超时/非零 | 变更回滚（§5.3），502 `rndc_failed` + 输出尾部 |
| reload 后 served ≠ 意图 | 回滚 + 502 `drift_after_reload` |
| 磁盘满/写失败 | 不留 temp 残片，500 `write_failed` |
| AXFR 失败（named 有该 zone，dump/复核传输失败） | 502 `axfr_failed` |
| dump/detail/dnssec 目标既非 managed 也未被 named 服务 | 404 `zone_not_found` |
| 记录/name 校验失败 | 400 `invalid_record` / `invalid_zone`（字段级 message） |
| zone 已存在（create） | 409 `zone_exists` |
| 非 managed zone 的变更 | 403 `not_managed` |
| DELETE 非 managed 但 `zones_dir` 有其 master 文件（keep_file 遗留） | 清除文件，视为已删（幂等，200） |
| DNSSEC policy 不存在 / modzone 不可用 | 400 `invalid_dnssec_policy` / 501 `unsupported_verb` |
| adopt：zone 不可 AXFR / 已是 managed | 502 `axfr_failed` / 409 `zone_exists` |
| token scope/zone glob 不足 | 403 `forbidden` / `forbidden_zone` |
| 幂等键重放 | 返回首次结果 + 审计 `idempotent_replay` |
| named 未运行 | status 标 degraded；变更 502 `named_unreachable` |

## 8. 可观测性

- `/health` 无鉴权 liveness；`GET /rzovr/v1/status` 含 named 可达性、managed 数、signed zone 数、drift 标记。
- 结构化日志（slog，JSON）；审计独立文件（§4.3）。
- 实时日志：`GET /rzovr/v1/logs/stream`（admin，SSE）把 daemon 的 slog 输出实时推给远程
  调试端（无需登机 `journalctl -f`）；无订阅者时零额外开销，慢消费者丢帧不阻日志主路。
  经反代时需 `proxy_buffering off` 与足够长的 read timeout（见 `docs/reverse-proxy.md`）。
- Prometheus metrics = §10。

## 9. 验证与调试

- **仓库不留单元测试**（无 `*_test.go`）：仓库有且只有一种版本的代码；唯一例外是
  `tools/e2e.sh`（对着真 BIND 的全链路验证脚本，退出码非零即红）。
- **debug 一律走日志**：slog JSON（stderr → journald）+ `audit.jsonl`（变更 verb 必记，
  失败带 `rndc_tail`）。
- 集成验证：真 BIND（容器/VM，9.18/9.20）用 `scripts/init-named.sh` 初始化后跑
  `tools/e2e.sh`：§3.2 全表 + §7 失败场景 + 安全矩阵（错 token/reader 变更/glob 外/
  幂等重放/审计无明文）。
- 提交门槛：`gofmt -l` 空 + `go vet` + 交叉编译通过；CI 见 `.github/workflows/`。

## 10. 路线图

- **v0.0.1**（本冻结范围）：§3 全表（含 adopt/DNSSEC verb）+ §4 安全 + §5 集成 +
  `scripts/init-named.sh`（§5.7）+ `bbkr` 离线子命令（token/fingerprint）。
- v0.1：config/token SIGHUP 热重载已含？→ 明确：v0.0.1 含 SIGHUP；v0.1 加 mTLS、
  nsupdate passthrough（对**非 managed 的动态 zone** 透传事务，服务"别人家的动态区"）、
  Prometheus metrics、audit 查询 verb。
- v0.2：dial-out 模式（broker 反向拨出控制器队列）——NAT/防火墙后 BIND 的答案；
  契约不变，只反传输方向。
- 永远不做：递归、Web UI、业务逻辑。

## 11. 开放问题

- 默认端口 9477 是否与其他内部服务冲突（部署表登记）。
- state.json vs sqlite：v0.0.1 用 state.json（单文件、原子写、可读）；zone 数过千再议。
- adopt 带 journal 的存量动态 zone：v0.0.1 拒绝并提示先 `rndc freeze`+dump 手工迁移，v0.1 再自动化。
- 多 view（split-horizon）：v0.0.1 明确不支持，status 里检测并报 `unsupported_views`。
- 自定义 dnssec-policy（NSEC→NSEC3、算法轮换）的时机：v0.0.1 用内置 `default`，v0.1 再议。
- init-named.sh 不安装 bbkr 本体（已定）：一键部署走 `scripts/install.sh`，
  手动步骤见 README.md / docs/i18n/README-zh-cn.md。
