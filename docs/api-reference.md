# bbkr API Reference — v0.0.2

跑在每台 BIND 主机上的 zone 管理 broker。本文档描述其 HTTP API 的完整契约；
设计背景与安全模型见 [`DESIGN/DESIGN.md`](../DESIGN/DESIGN.md)。

- **Base URL**：`https://<host>:9477`（默认监听 `127.0.0.1`，被管异机时为管理网地址）
- **传输**：强制 TLS（自签证书，客户端应 pin `bbkr fingerprint` 输出的 SHA-256 指纹）
- **前缀**：liveness 用 `/health`；其余全部在 `/rzovr/v1` 之下
- **Content-Type**：请求与响应均为 `application/json`（UTF-8）

---

## 1. 认证与授权

所有 `/rzovr/v1/*` 端点要求 `Authorization: Bearer <token>`；`/health` 不鉴权。

- 令牌格式 `bb_` + base64url(32 字节随机)；服务端只存 SHA-256，明文仅创建时出现一次。
- 角色：`admin`（全部 verb）/ `reader`（仅 GET）。reader 调变更 verb → `403 forbidden`。
- 每个 token 携带 zone glob 白名单（如 `["*.example.com"]`，`*` 跨点匹配）；
  路径或请求体中的 zone 不在白名单内 → `403 forbidden_zone`（统一码，不泄露 zone 存在性）。
- 认证失败按源 IP 指数退避：连续 5 次失败后锁定 1s，逐次翻倍封顶 60s；
  锁定期内任何请求（含合法 token）→ `429 auth_backoff`（带 `Retry-After` 头）。

令牌由主机上的离线子命令管理（不经 HTTP）：

```bash
bbkr token create --id ci-deploy --role admin --zones '*.example.com,dev.example.net'
bbkr token revoke --id ci-deploy
bbkr token list
```

## 2. 响应信封

所有端点（含 `/health`）返回统一信封。

**成功**（HTTP 200/201；`code` 恒为 `0`）：

```json
{
  "code": 0,
  "message": "ok",
  "ts": "2026-12-03T18:10:06Z",
  "request_id": "8a81a563e5c7a302",
  "data": { }
}
```

**失败**（`code` = HTTP 状态码；`error` 为稳定字符串码，客户端按它分支；`data` 省略）：

```json
{
  "code": 404,
  "message": "zone \"nope.test.\" is not served by this named",
  "error": "zone_not_found",
  "ts": "2026-12-03T18:10:29Z",
  "request_id": "f4534eb1faac2e2b"
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `code` | int | `0` 成功；失败时等于 HTTP 状态码 |
| `message` | string | `"ok"` 或英文错误描述 |
| `error` | string | 仅失败时出现；稳定错误码（见 §3） |
| `ts` | string | 服务器时间（RFC 3339 UTC） |
| `request_id` | string | 请求追踪 ID（16 hex），与审计日志对应 |
| `data` | object | 成功时的业务数据 |

## 3. 错误码表

| `error` | HTTP | 含义 |
|---|---|---|
| `bad_request` | 400 | body 缺失 / JSON 非法 / 字段不可解析 |
| `invalid_zone` | 400 | zone 名不合法、超出 `zone_guard` 白名单，变更后 zone 不可被 named 加载（NS/glue 规则，见 §6.2），或（启用 `validation.named_checkzone` 时）写盘前 `named-checkzone` 预检失败（不碰盘，错误信息含 checker 输出） |
| `invalid_record` | 400 | 记录校验失败（类型白名单 / name 规则 / rdata 格式），message 带字段级原因 |
| `invalid_token` | 401 | 缺失或无效的 Bearer token |
| `forbidden` | 403 | reader 角色调用变更 verb |
| `forbidden_zone` | 403 | zone 不在 token 的 glob 白名单内 |
| `not_managed` | 403 | 变更 verb 作用于非 broker 管理的 zone |
| `zone_not_found` | 404 | zone 既非 managed 也未被 named 服务 |
| `not_found` | 404 | 无此端点 |
| `method_not_allowed` | 405 | 端点存在但方法不支持 |
| `zone_exists` | 409 | create 时 zone 已存在（registry / named / 磁盘文件任一）；adopt 已 managed 的 zone |
| `idempotency_conflict` | 409 | 同一 `Idempotency-Key` 携带了不同 payload |
| `write_failed` | 500 | 磁盘写入失败（不留 temp 残片） |
| `internal_error` | 500 | 未预期内部错误（如 managed zone 的文件不可读） |
| `rndc_failed` | 502 | rndc 调用失败/超时（message 带输出尾部）；变更已自动回滚 |
| `drift_after_reload` | 502 | reload 后 served serial 与意图不符；已回滚上一代文件并再次 reload |
| `axfr_failed` | 502 | 对本地 named 的 AXFR / SOA 查询失败 |
| `zone_load_failed` | 502 | addzone 后 zone 未按预期开始服务（已清理） |
| `unsupported_verb` | 501 | 目标 named 不支持 `rndc modzone`（DNSSEC 切换 / adopt 迁移需要它） |
| `auth_backoff` | 429 | 源 IP 处于认证退避锁定期 |
| `dnssec_not_enabled` | 409 | `dnssec:checkds` 作用于未签名 zone |
| `ds_lookup_failed` | 502 | 解析器不可用或向 `resolver` 查父区 DS 失败 |

## 4. 幂等键

所有变更 verb（POST/PUT/DELETE）接受 `Idempotency-Key` 头（可选）：

- 同 key + 同 payload 重复提交 → 返回首次结果，响应带 `X-Idempotent-Replay: true`，审计记 `idempotent_replay`。
- 同 key + 不同 payload → `409 idempotency_conflict`。
- 去重表在内存中（进程生命周期内有效），按 token 隔离，容量满时 FIFO 淘汰。

## 5. 通用约定

- **zone 名**：大小写不敏感，服务端规范化为带尾点的 FQDN（`example.com` → `example.com.`），响应中一律带尾点。
- **记录 name**：接受 `@`（apex）、相对名（`www`、`sub.www`）或区内 FQDN（`www.example.com[.]`）；
  区外 FQDN 拒绝。响应/dump 中输出为绝对 FQDN（带尾点）。
- **类型白名单**：`A AAAA CNAME MX NS TXT SRV CAA`。
- **rdata 格式**：A/AAAA 为 IP；CNAME/NS/MX 为单个域名；SRV 为 `"weight port target"`；
  CAA 为 `flags tag value`（tag ∈ issue/issuewild/iodef）；TXT 为原始文本（服务端负责引号转义）。
  MX/SRV 的 preference/priority 用独立的 `priority` 字段（0–65535）。
- **TTL**：`ttl` 缺省时用 zone 的 `default_ttl`；TTL 参与记录同一性判定（desired-set 与幂等 no-op）。
- **serial**：由 broker 独家管理（`YYYYMMDDNN`，内容真变化才递增），任何请求不可指定。
  签名 zone（inline-signing）的 served serial 由 named 独立维护、领先于文件 serial，属正常现象。
- **CNAME 互斥**：CNAME 不得与同名其他记录共存（add 时校验）。
- **del 语义**（对齐 nsupdate）：`{op:"del",name,type}` 删该 name+type 全部；带 `rdata` 只删匹配行；删不存在的记录 = no-op 不报错。
- **审计**：所有变更 verb 与 auth 失败必记 `audit.jsonl`（request_id / token id+sha8 / verb / zone /
  payload sha256 / changed / result / duration / rndc 输出尾部）；读 verb 默认不记。

---

## 6. 端点

### 6.1 `GET /health`

无鉴权 liveness（供 systemd / 防火墙自检）。

```json
{"code":0,"message":"ok","ts":"...","request_id":"...",
 "data":{"status":"ok","version":"0.0.2","uptime_s":123}}
```

### 6.2 `POST /rzovr/v1/zones` — 创建 zone（admin）

请求：

```json
{
  "name": "example.com",
  "soa": {"mname":"ns1.example.com.","rname":"hostmaster.example.com.",
          "refresh":3600,"retry":900,"expire":1209600,"minimum":300},
  "ns": ["ns1.example.com.", "ns2.example.com."],
  "default_ttl": 3600,
  "dnssec": false,
  "records": [
    {"name":"ns1","type":"A","ttl":3600,"rdata":"203.0.113.1"},
    {"name":"ns2","type":"A","ttl":3600,"rdata":"203.0.113.2"}
  ]
}
```

除 `name` 外全部可选。`soa` 各字段可部分给出（缺省用括号内默认值）；`ns` 缺省为
`ns1.<zone>` / `ns2.<zone>`；`records` 为初始记录（与 records:apply 同一套校验）。

**可加载性校验**（BIND ≥ 9.20 实测约束）：zone 必须至少有一条 apex NS；区内
（in-bailiwick）NS 目标必须在初始记录集里带 A/AAAA glue，否则 named 拒绝加载 →
返回 `400 invalid_zone`。使用默认 ns1/ns2 时请随 `records` 提供 glue，或改用区外 NS。

流程：渲染初始文件 → `rndc addzone`（先写文件再 addzone）→ 确认 SOA 开始服务。
`dnssec:true` 时 stanza 附 `dnssec-policy`（配置项）+ `inline-signing yes`，密钥全由 named 管理；
并额外等待 zone 真正进入 `secure` 状态，否则 `502 zone_load_failed` 并清理（避免 named 写不了
`zones_dir`、如 AppArmor 只读 `/etc/bind` 时假成功）。

响应 `201`：

```json
{"code":0,"message":"ok","ts":"...","request_id":"...",
 "data":{"zone":"example.com.","created":true,"serial":2026120300,"dnssec":false}}
```

错误：`409 zone_exists`、`400 invalid_zone`、`403 forbidden_zone`、`502 rndc_failed`、`502 zone_load_failed`。

### 6.3 `GET /rzovr/v1/zones` — 列表（reader）

只列 broker 管理的 zone。响应 `data.zones[]`：

```json
{"zones":[{"name":"example.com.","managed":true,"dnssec":false,
           "created_at":"2026-12-03T18:00:00Z","serial":2026120301,
           "served_serial":2026120301,"status":"ok"}]}
```

`status` ∈ `ok` / `drift`（served 与文件不符；签名 zone 用 `served ≥ file` 判定）/ `not_served`。

### 6.4 `GET /rzovr/v1/zones/{zone}` — 详情（reader）

managed zone 返回 registry + 文件 + 运行时信息；foreign zone（named 服务但非 broker 管理）
返回 `managed:false`；两边都不存在 → `404 zone_not_found`。

```json
{"data":{"name":"example.com.","managed":true,"dnssec":true,
         "created_at":"2026-12-03T18:00:00Z","serial":2026120301,
         "file_mtime":"2026-12-03T18:05:00Z",
         "file_sha256":"ab34…","zonestatus":"…rndc zonestatus 尾部…",
         "served_serial":2026120302}}
```

### 6.5 `DELETE /rzovr/v1/zones/{zone}` — 删除（admin）

`rndc delzone` + 删 master 文件 / `.prev` / journal + 注销 registry。
查询参数 `?keep_file=true` 保留 master 文件。幂等：named 侧已不存在时视为已删，仍清理文件与登记；
若 zone 已非 managed 但 `zones_dir` 下仍存其 master 文件（上次 `?keep_file=true` 遗留），再次
DELETE（不带 `keep_file`）会清除该文件并返回 200，以免遗留文件既不能重建（`409 zone_exists`）
又不能删除。仅当既非 managed、`zones_dir` 下也无其文件时才返回 `403 not_managed`。

```json
{"data":{"zone":"example.com.","deleted":true,"keep_file":false}}
```

错误：`403 not_managed`、`502 rndc_failed`。

### 6.6 `POST /rzovr/v1/zones/{zone}:reload` — 重载（admin）

`rndc reload <zone>` 并校验 served serial 到达文件 serial（签名 zone 用 `≥`）。内容不变，无 serial 递增。

```json
{"data":{"zone":"example.com.","reloaded":true,"serial":2026120301}}
```

### 6.7 `POST /rzovr/v1/zones/{zone}:adopt` — 接管存量 zone（admin）

把 named 已在服务的历史 zone 纳入 broker 管理，不丢数据：

1. 本地 AXFR 读当前内容 → 按 broker 格式渲染写入 `zones_dir`（保留原 serial）；
2. 若 named 当前 master file 路径不同 → `rndc modzone` 指到 broker 文件 + **全量** `rndc reload`，
   并以 `rndc zonestatus` 的 `files:` 字段做运行时确认（失败自动回退原 stanza）；
3. 若 named 尚未加载该 zone → 直接 `rndc addzone`；
4. 登记 registry（含 DNSSEC 状态）。

```json
{"data":{"zone":"legacy.example.com.","adopted":true,"serial":2024010101,"dnssec":false}}
```

错误：`409 zone_exists`（已 managed / broker 文件已存在）、`502 axfr_failed`、
`502 rndc_failed`、`501 unsupported_verb`（named 不支持 modzone 且需要迁移文件）。

### 6.8 `GET /rzovr/v1/zones/{zone}/records` — dump（reader）

本地 AXFR → 规范化 JSON。查询参数 `signed=true` 保留 DNSSEC 类型
（RRSIG/NSEC/NSEC3/NSEC3PARAM/DNSKEY/CDNSKEY/CDS/DS）；默认（未签名视图）滤除。
foreign zone 也可读（要求 named 的 `allow-transfer` 放行 broker 查询源地址）。
zone 既非 managed 也未被 named 服务 → `404 zone_not_found`（与 zone 详情/dnssec 端点一致）；
named 有该 zone 但 AXFR 失败（如 `allow-transfer` 未放行）→ `502 axfr_failed`。

```json
{"data":{"zone":"example.com.","soa_serial":2026120301,"signed_view":false,
  "records":[
    {"name":"example.com.","type":"SOA","ttl":3600,"rdata":"…"},
    {"name":"example.com.","type":"NS","ttl":3600,"rdata":"ns1.example.com."},
    {"name":"www.example.com.","type":"A","ttl":300,"rdata":"203.0.113.10"},
    {"name":"mail.example.com.","type":"MX","ttl":300,"rdata":"mx.example.com.","priority":10}
  ]}}
```

（记录按 name/type/rdata 排序；SOA 不在 `records` 内、由 `soa_serial` 单独给出。）

### 6.9 `POST /rzovr/v1/zones/{zone}/records:apply` — 记录事务（admin）

nsupdate 等价原子性：ops 在内存中按序应用 → 渲染 → 原子换文件（temp+fsync+rename，留 `.prev`）
→ reload → 校验 served serial。任一步失败整体失败并自动回滚。

```json
{"ops":[
  {"op":"add","name":"www","type":"A","ttl":300,"rdata":"203.0.113.10"},
  {"op":"del","name":"old","type":"A"},
  {"op":"del","name":"mail","type":"MX","rdata":"mx.example.com.","priority":10},
  {"op":"add","name":"_sip._tcp","type":"SRV","ttl":300,"rdata":"5 5060 sip.example.com.","priority":10}
]}
```

响应（`changed:false` 时 serial 为当前值，不递增）：

```json
{"data":{"zone":"example.com.","changed":true,"serial":2026120302}}
```

错误：`400 invalid_record`（带 op 序号与字段原因）、`400 invalid_zone`（变更后 zone 不可加载，
如删掉了区内 NS 的 glue——此时磁盘不动）、`403 not_managed`、`502 rndc_failed` /
`drift_after_reload`（均已回滚）。

### 6.10 `PUT /rzovr/v1/zones/{zone}/records` — desired-set 同步（admin）

整体替换记录集（SOA 除外）：broker 与当前集合 diff（同一性 = name+type+ttl+rdata+priority）
后原子应用。无差异 → `changed:false`。请求体记录不允许重复。

```json
{"records":[
  {"name":"@","type":"NS","ttl":3600,"rdata":"ns1.example.com."},
  {"name":"@","type":"NS","ttl":3600,"rdata":"ns2.example.com."},
  {"name":"ns1","type":"A","ttl":3600,"rdata":"203.0.113.1"},
  {"name":"ns2","type":"A","ttl":3600,"rdata":"203.0.113.2"},
  {"name":"www","type":"A","ttl":300,"rdata":"203.0.113.10"}
]}
```

注意：desired-set 是**全量**语义——未列出的现有记录会被删除；删到 zone 不可加载
（如丢光 glue）会被 `400 invalid_zone` 拒绝。

### 6.11 `GET /rzovr/v1/zones/{zone}/dnssec` — DNSSEC 状态（reader）

未签名 zone：

```json
{"data":{"zone":"example.com.","enabled":false}}
```

签名 zone（`enabled:true` 时尽力附带以下字段）：

```json
{"data":{"zone":"example.com.","enabled":true,"policy":"default",
  "keys":[{"keytag":"33542","algorithm":"ECDSAP256SHA256","role":"CSK"}],
  "dnssec_status":"…rndc dnssec -status 输出尾部…",
  "signed_serial":2026120302,"served_serial":2026120302,
  "ds":[{"name":"example.com.","keytag":33542,"algorithm":13,"digest_type":2,"digest":"64C9…"}],
  "delegation_records":[
    {"name":"example.com.","type":"DNSKEY","ttl":300,"rdata":"257 3 13 …"}
  ]}}
```

**DS 提交到父区是控制器的事**，broker 负责把要发布的 DS 算好放进 `ds[]`：优先取
 zone 里的 CDS；BIND 内置 `default` 策略**不发布 CDS/CDNSKEY**（实测 9.20），此时由
 KSK/CSK 的 DNSKEY 用 SHA-256 派生（等价于 `dnssec-dsfromkey`，无需手动建键）。
 `ds[]` 的四个字段就是写到父区的 DS 记录（keytag / algorithm / digest_type / digest）；
 `delegation_records[]` 是签名 AXFR 里的原始 DS/CDS/CDNSKEY/DNSKEY。

### 6.12 `POST /rzovr/v1/zones/{zone}/dnssec` — 切换签名（admin）

```json
{"enabled": true}
```

经 `rndc modzone` + **全量** `rndc reload` 生效，并以 `rndc zonestatus` 的 `secure:` 字段做
运行时确认；失败自动回退原 stanza。密钥生成/轮换/CDS 发布全部由 named 的 `dnssec-policy` 负责。

```json
{"data":{"zone":"example.com.","enabled":true,"changed":true,
  "ds":[{"name":"example.com.","keytag":33542,"algorithm":13,"digest_type":2,"digest":"64C9…"}],
  "delegation_records":[{"name":"example.com.","type":"DNSKEY","ttl":300,"rdata":"257 3 13 …"}],
  "signed_serial":2026120302}}
```

启用成功后尽力附带 `ds` / `delegation_records` / `signed_serial`（named 刚签发时可能
还没 ready，`ds` 为空时稍后 `GET …/dnssec` 复核）；已处于目标状态 → `changed:false`（若
目标为启用仍回 `ds`）。关闭签名后，既有 RRSIG 要等 TTL 过期才真正消失（响应语义是
accepted）。错误：`403 not_managed`、`501 unsupported_verb`、`502 rndc_failed`。

### 6.13 `POST /rzovr/v1/zones/{zone}/dnssec:checkds` — 核对父区 DS 并标记已发布（admin）

控制器把 DS 提交到父区后调用本端点：broker 向全局 `resolver`（上游递归解析器，
`system` 或指定 host:port）查询父区**实际发布**的 DS，与本 zone 派生的 DS（§6.11 的 `ds`）逐条比对：

- **匹配** → 执行 `rndc dnssec -checkds <state> <zone>`（默认 `state=published`），推进
  named 的 dnssec-policy 状态机（`ds: hidden → published`），返回 `matched:true, published:true`。
- **不匹配**（父区尚无 DS / DS 不同 / 未传播）→ **不改 named 状态**，返回
  `matched:false, published:false` 并带 `expected_ds` 与 `observed_ds` 供排查。

请求体（可选）：`{"state":"published"}`（或 `"withdrawn"`，用于撤 DS 的轮换场景）。

```json
{"data":{"zone":"example.com.","state":"published","matched":true,"published":true,
  "resolver":"1.1.1.1:53",
  "expected_ds":[{"name":"example.com.","keytag":33542,"algorithm":13,"digest_type":2,"digest":"…"}],
  "observed_ds":[{"name":"example.com.","keytag":33542,"algorithm":13,"digest_type":2,"digest":"…"}],
  "checkds":"…rndc 输出尾部…"}}
```

需 broker 主机能出站 DNS（`resolver` 默认 `system`，即 /etc/resolv.conf）。错误：`403 not_managed`、
`409 dnssec_not_enabled`（zone 未签名）、`400 bad_request`（state 非法）、
`502 ds_lookup_failed`（解析器不可用 / 查父区失败）、`502 axfr_failed`、`502 rndc_failed`。

### 6.14 `GET /rzovr/v1/status` — 主机状态（reader）

```json
{"data":{"broker_version":"0.0.2","uptime_s":3600,
         "named_reachable":true,"degraded":false,
         "named_version":"BIND 9.20.30 …","rndc_status_tail":"…",
         "zones_managed":3,"zones_signed":1,"drift":[]}}
```

`named_reachable:false` / `degraded:true` 表示 rndc 不可达；此时变更 verb 会以 `502` 失败。
`drift` 列出 served serial 与文件不符的 managed zone。

> `zones_managed` 以 broker registry 为准，是唯一权威计数。`rndc_status_tail` 里 named 自报的
> `number of zones` 在「删除→重建同名 zone」后可能瞬时偏高 1（BIND NZD 会短暂保留一条
> tombstone，下次 `delzone` 才清掉），属命名服务内部计数、不影响解析与 `zones_managed`，
> 监控请勿直接拿它跟 `zones_managed` 做等值断言。

### 6.15 `GET /rzovr/v1/logs/stream` — 实时日志流（admin，SSE）

Server-Sent Events（`Content-Type: text/event-stream`）**长连接**，实时推送 daemon 的
slog 日志（每条一个 `data:` JSON 行），用于远程调试——无需登录主机 `journalctl -f`。
**仅 admin token** 可连；只推**实时**日志，不 replay 历史；客户端断开即结束。
流里携带**全部级别**（debug 及以上）的日志，与 `logging.level`（stderr 阈值）**解耦**：
即使 stderr 只记 info，连上流也能看到 debug——包括每个 API 请求的一行 debug
breadcrumb（method / path / status / 耗时 / token id / zone）。无订阅者时，低于阈值的
日志不会进入处理路径，零额外开销。
本端点**不用**统一响应信封（是流，不是单次 JSON）。

响应头：`Content-Type: text/event-stream`、`Cache-Control: no-cache, no-transform`、
`Connection: keep-alive`、`X-Accel-Buffering: no`（提示 nginx 等反代不要缓冲）。
事件流形如：

```
retry: 5000
: bbkr log stream connected (live tail; no history replay)

data: {"time":"2026-12-04T05:40:00.123Z","level":"INFO","msg":"bbkr serving","listen":"127.0.0.1:9477"}

data: {"time":"2026-12-04T05:40:03.901Z","level":"INFO","msg":"zone created","zone":"example.com."}
```

消费示例（`-N` 关闭 curl 缓冲）：

```bash
curl -N -H "Authorization: Bearer $TOKEN" https://<host>/rzovr/v1/logs/stream
```

经反向代理时需 `proxy_buffering off` 且 `proxy_read_timeout` 足够长（否则空闲流会被代理
按超时切断）；详见 [`reverse-proxy.md`](reverse-proxy.md)。无订阅者时该机制对 daemon
零额外开销；慢消费者会**丢帧**而非阻塞日志主路。

错误：`403 forbidden`（非 admin token）。

---

## 7. 版本与兼容

- API 版本在前缀中（`/rzovr/v1`）；破坏性变更升主版本并保留旧前缀一个版本。
- `error` 码集合只增不改；message 文本不保证稳定，客户端不得解析它做分支。
- 响应 `data` 中的字段只增不删；客户端应忽略未知字段。
