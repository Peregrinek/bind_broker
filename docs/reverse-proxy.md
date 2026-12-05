# bbkr 反向代理部署（nginx / Caddy / Apache / Traefik）

bbkr 默认在管理网/回环上以**自签证书**直接提供 HTTPS，客户端 pin `bbkr fingerprint`
输出的 SHA-256 指纹（见 [`DESIGN/DESIGN.md`](../DESIGN/DESIGN.md) §4）。若你想用一个
公网入口、CA 签发的证书、或把多台 broker 汇聚到统一域名后面，可以在 bbkr 前面放一层
反向代理（nginx / Caddy / Apache / Traefik / 云 LB）。本文记录**必要配置**与**必须知道的
坑**。

> 本文的配置形态已在真实环境验证（nginx + Let's Encrypt 证书，反代到本机
> `127.0.0.1:9477`）：`/health`、`/rzovr/v1/status`、zone 生命周期、各类记录事务、
> 幂等键、删除/重建全部通过，公网可正常解析。下文一律用占位域名 `ns.yourserver.net`。

---

## 1. 代理必须满足的条件（对任意代理通用）

1. **到后端必须走 HTTPS。** bbkr 只讲 TLS（`ListenAndServeTLS`）。`proxy_pass http://…`
   会在握手阶段失败（表现为 502）。后端一律 `https://127.0.0.1:9477`。
2. **跳过或 pin 后端自签证书校验。** bbkr 首次启动生成 10 年自签证书：
   `CN=bbkr`，`SAN = localhost, bbkr, 127.0.0.1, ::1`（外加 `listen` 里的 IP/主机名）。
   代理默认不信任它 → 需要 `verify off`，或用 `proxy_ssl_trusted_certificate`/`rootCAs`
   pin 住 `store_dir` 下的 `broker.crt`（回环链路上 `off` 已足够，pin 是可选的纵深防御）。
3. **透传 `Authorization` 与 `Idempotency-Key`。** 这两个头都带**连字符**，主流代理默认
   转发。（注意：nginx 默认丢弃带**下划线**的头，本 API 不涉及。）不要开启会吃掉
   `Authorization` 的代理端 basic-auth。
4. **HTTP/1.1 + 足够大的读超时。** 变更 verb 的内部预算：`rndc reload`（≤ `rndc.timeout_s`，
   默认 10s）→ served-serial 等待（未签名 zone 5s / 签名 zone 30s）→ 失败重试一次
   reload → 回滚，**最坏 ~90s**。代理读超时请给 **≥ 120s**（nginx `proxy_read_timeout`、
   Apache `ProxyTimeout`、Traefik `responseHeaderTimeout`）；用默认 60s 会在慢请求上
   先行断开回 504（此时 broker 往往仍在执行甚至已成功完成，见 §9）。SSE 日志流另要求
   读超时 > 15s 心跳间隔（见第 8 条）。
5. **请求体上限 ≥ 2 MiB。** bbkr 自身 `maxBodyBytes = 2 MiB`，更大的 body 会被截断 →
   JSON 解析失败 → `400 bad_request`。代理端设 ≥ 2 MiB（如 10 MiB）即可。
6. **路由 `/rzovr/`（API 前缀）与 `/health`（免鉴权探活）。** zone 动作路径含冒号
   （`:reload` / `:adopt` / `records:apply`），是合法 URI 字符，各代理前缀匹配均正常。
7. **代理侧用受信任 CA 证书**（Let's Encrypt 等）。此时客户端信任的是**代理的 CA 链**，
   不再 pin bbkr 指纹——信任边界从 bbkr 移到了代理。
8. **SSE 日志流 `/rzovr/v1/logs/stream`（v0.0.3+）不缓冲、不被超时切断。**
   需 `proxy_buffering off`（上面 nginx 的 `/rzovr/` 段已含；bbkr 也会回
   `X-Accel-Buffering: no`），且 `proxy_read_timeout` 要大于心跳间隔。bbkr 每 **15s**
   发一次 SSE 心跳注释（`: ping`），所以默认 60s 读超时足够；若把它调到 < 15s
   会误切空闲流。Caddy/Apache/Traefik 同理：关缓冲 + read/idle timeout > 15s。

---

## 2. ⚠️ 必读：源 IP、认证退避与审计（截至 v0.0.2 的限制）

bbkr（截至 v0.0.2）的 `clientIP()` **只取 TCP `RemoteAddr`，不解析 `X-Forwarded-For` /
`X-Real-IP`**（`api/server.go`）。经反向代理后，bbkr 看到的所有请求源 IP 都变成
**代理地址**（通常 `127.0.0.1`）。两个后果：

- **认证退避变成全局。** 退避按源 IP 计数：连续 5 次错 token → 锁 1s，逐次翻倍封顶 60s
  （`429 auth_backoff`，带 `Retry-After`）。源 IP 塌缩成一个后，**任何**人连发 5 次错
  token 就会把**所有**客户端（包括你自己的管理员流量）一起锁到最长 60s → DoS 放大 /
  自锁。
- **审计失真。** `audit.jsonl` 里记的源是代理 IP，拿不到真实客户端来源。

**公网暴露时务必至少做其中一项缓解：**

- **代理侧限流**：nginx `limit_req`、Apache `mod_ratelimit`/`mod_evasive`、Caddy 限流插件、
  Traefik 中间件。可显著降低触发全局退避与 token 爆破的概率。
- **访问控制**：IP allowlist、VPN、或**客户端 mTLS**。管理面（控制平面）本就不应无差别
  暴露在公网——能用 allowlist/mTLS 就别裸奔。
- **（后续版本）代码侧**：让 bbkr 仅在直连对端属于**可信代理**时采信 `X-Forwarded-For`，
  取正确的客户端 hop 用于退避计数与审计。XFF 可伪造，只能信任可信代理、且取最右侧可信
  hop 左边那一跳。

> 说明：代理照常设置 `X-Real-IP` / `X-Forwarded-For` 是对的（为将来 bbkr 支持做准备），
> 但**当前版本 bbkr 不消费它们**，别指望它们已经生效。

---

## 3. nginx

`limit_req_zone` 与 `upstream` 定义在 `http {}` 上下文；`server {}` 放站点配置。

```nginx
# ---- http {} 上下文 ----
limit_req_zone $binary_remote_addr zone=bbkr_rl:10m rate=10r/s;

upstream bbkr-backend {
    server 127.0.0.1:9477;
    keepalive 16;                    # 复用到后端的连接
}

# ---- server {} ----
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;                        # nginx ≥ 1.25.1；旧版写 `listen 443 ssl http2;`
    server_name ns.yourserver.net;
    server_tokens off;

    ssl_certificate     /etc/nginx/cert/ns.yourserver.net/fullchain.cer;
    ssl_certificate_key /etc/nginx/cert/ns.yourserver.net/ns.yourserver.net.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    # 建议用 Mozilla intermediate 套件；过窄的 cipher 列表会降低兼容性
    # （TLS1.3 的套件不受 ssl_ciphers 控制，始终可用）
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 1d;
    # 可选：OCSP stapling（Let's Encrypt）
    # ssl_stapling on; ssl_stapling_verify on;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options    "nosniff"                         always;
    add_header X-Frame-Options           "SAMEORIGIN"                      always;
    add_header Referrer-Policy           "strict-origin-when-cross-origin" always;

    access_log /var/log/nginx/ns.yourserver.net.log;
    error_log  /var/log/nginx/ns.yourserver.net.error.log;

    proxy_http_version 1.1;
    proxy_set_header Connection        "";                    # 配合 upstream keepalive
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;          # 为将来 bbkr 支持预留
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_connect_timeout 5s;    # 回环后端：连不上 = bbkr 没起，快速失败
    proxy_send_timeout    60s;
    proxy_read_timeout    120s;  # 覆盖变更 verb 最坏 ~90s（§1 第 4 条）；
                                 # 默认 60s 会让慢 PUT/POST 变 504（§9）

    location /rzovr/ {
        limit_req zone=bbkr_rl burst=20 nodelay;   # 缓解全局认证退避 DoS
        proxy_pass https://bbkr-backend;           # 必须 https：bbkr 只讲 TLS
        proxy_ssl_verify off;                      # bbkr 自签；如需 pin 见下三行
        # proxy_ssl_verify on;
        # proxy_ssl_trusted_certificate /var/lib/bbkr/broker.crt;
        # proxy_ssl_name 127.0.0.1;  proxy_ssl_server_name on;   # 匹配自签证书 IP SAN
        proxy_buffering off;
        client_max_body_size 10m;                  # ≥ bbkr 的 2 MiB 上限
    }

    location = /health {                           # 精确匹配探活
        proxy_pass https://bbkr-backend;
        proxy_ssl_verify off;
        access_log off;
    }

    location ~ /\. { deny all; access_log off; log_not_found off; }
}
```

要点：`proxy_pass` 用 `https://` + `proxy_ssl_verify off`（自签）；`limit_req` 缓解退避
DoS；`client_max_body_size` ≥ 2 MiB；`proxy_read_timeout` ≥ 120s 覆盖变更 verb 最坏
耗时（§1 第 4 条 / §9）；其余（keepalive、HSTS）是加固项。

---

## 4. Caddy

Caddy 自动申请/续期 Let's Encrypt 证书，配置最简：

```caddyfile
ns.yourserver.net {
    # path 匹配器的多个参数是「或」；同一指令上并列多个 matcher 才是「与」
    @api path /rzovr/* /health
    # 管理面建议限制来源（示例：仅允许某网段）；启用后与 @api 一起 AND
    # @allowed remote_ip 203.0.113.0/24
    # request_body { max_size 10MB }          # ≥ bbkr 2 MiB

    reverse_proxy @api https://127.0.0.1:9477 {
        # 若同时限制来源： reverse_proxy @api @allowed https://127.0.0.1:9477 {
        transport http {
            tls_insecure_skip_verify          # bbkr 自签证书
            # 或 pin： tls_trusted_ca_certs /var/lib/bbkr/broker.crt
            #         tls_server_name localhost
        }
        header_up X-Real-IP {remote_host}     # Caddy 默认已追加 X-Forwarded-For / -Proto
    }

    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options    "nosniff"
        Referrer-Policy           "strict-origin-when-cross-origin"
    }
}
```

要点：后端写 `https://…`，`transport http { tls_insecure_skip_verify }` 跳过自签校验；
限流需装插件（Caddy 无内置）。若不用来源 matcher，删掉 `@allowed` 即可。

---

## 5. Apache

需要模块：`mod_proxy` `mod_proxy_http` `mod_ssl` `mod_headers`（限流另需
`mod_ratelimit` / `mod_evasive`）。

```apache
<VirtualHost *:443>
    ServerName ns.yourserver.net

    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/ns.yourserver.net/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/ns.yourserver.net/privkey.pem
    SSLProtocol           -all +TLSv1.2 +TLSv1.3

    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
    Header always set X-Content-Type-Options    "nosniff"

    # 到 bbkr 的 HTTPS 后端（自签）——必须开 SSL 代理并跳过校验（或 pin）
    SSLProxyEngine on
    SSLProxyVerify none              # 或: SSLProxyVerify require + SSLProxyCAFile /var/lib/bbkr/broker.crt
    SSLProxyCheckPeerName off
    SSLProxyCheckPeerCN   off

    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-Real-IP "%{REMOTE_ADDR}s"   # mod_proxy 自动追加 X-Forwarded-For
    ProxyTimeout 120                               # 覆盖变更 verb 最坏 ~90s（§1 第 4 条）

    ProxyPass        /rzovr/ https://127.0.0.1:9477/rzovr/
    ProxyPassReverse /rzovr/ https://127.0.0.1:9477/rzovr/
    ProxyPass        /health https://127.0.0.1:9477/health
    ProxyPassReverse /health https://127.0.0.1:9477/health

    LimitRequestBody 10485760                        # ≥ bbkr 的 2 MiB
</VirtualHost>
```

要点：`SSLProxyEngine on` + `SSLProxyVerify none` 才能反代到自签 HTTPS 后端；
`Authorization` 由 mod_proxy 默认透传。

---

## 6. Traefik（文件 provider 示例）

```yaml
http:
  routers:
    bbkr:
      rule: "Host(`ns.yourserver.net`) && (PathPrefix(`/rzovr`) || Path(`/health`))"
      entryPoints: [websecure]
      service: bbkr
      tls: { certResolver: letsencrypt }
      middlewares: [bbkr-ratelimit]
  services:
    bbkr:
      loadBalancer:
        servers:
          - url: "https://127.0.0.1:9477"     # 必须 https
        serversTransport: bbkr-insecure
  serversTransports:
    bbkr-insecure:
      insecureSkipVerify: true                # bbkr 自签；或用 rootCAs 指定 broker.crt
      forwardingTimeouts:
        responseHeaderTimeout: 120s           # 覆盖变更 verb 最坏 ~90s（§1 第 4 条）
  middlewares:
    bbkr-ratelimit:
      rateLimit: { average: 10, burst: 20 }
```

---

## 7. 客户端调用的变化

| 项 | 直连 bbkr | 经反向代理 |
|---|---|---|
| Base URL | `https://<host>:9477` | `https://<public-host>`（无端口） |
| 证书信任 | pin `bbkr fingerprint` 的 SHA-256 | 信任代理的 CA 证书（**不再 pin 指纹**） |
| 认证 | `Authorization: Bearer bb_…` | 同左 |

```bash
TOKEN=bb_xxx
curl -s https://ns.yourserver.net/health
curl -s https://ns.yourserver.net/rzovr/v1/status -H "Authorization: Bearer $TOKEN"
```

---

## 8. 上线校验清单

- [ ] `curl https://<host>/health` → `200` 且 `{"code":0,...,"data":{"status":"ok"}}`
- [ ] `curl -H "Authorization: Bearer $TOKEN" https://<host>/rzovr/v1/status` → `200`
      （若 `401`：`Authorization` 没透传；若 `502`：代理到后端多半用了 `http://` 而非 `https://`）
- [ ] 无 token → `401 invalid_token`（鉴权仍生效）
- [ ] 代理侧已配限流 / 访问控制（见 §2，公网暴露**必须**）
- [ ] 若 pin 后端证书：确认证链与 `proxy_ssl_name`/SNI 匹配自签证书 SAN

---

## 9. 504 排查（实测案例）

现象：客户端（CI/脚本）收到代理的 `504 Gateway Time-out` HTML 页，而同样的 PUT 平时
只需几十毫秒（例：每小时刷新 CDN IP 池的 workflow，desired-set PUT 偶发 504）。

504 = **代理先断开了连接**，broker 大概率仍在执行、且常常已成功完成。排查顺序：

1. **数据落地了吗**：`dig @<dns_addr> <zone> A | wc -l` 或 `GET …/records`；
2. **broker 侧的真实耗时与结果**：`journalctl -u bbkr` 找该请求的 `duration_ms`，
   `audit.jsonl` 看 `result`（`ok` 还是 `drift_after_reload`）；
3. **代理错误日志的超时类型**（以 nginx 为例）：`while reading response header` =
   后端慢 → 调大 `proxy_read_timeout` 到 ≥ 120s；`while connecting to upstream` =
   后端连不上 → 查 bbkr 存活（`systemctl status bbkr`）。

若 audit 显示 `drift_after_reload`：不是代理问题，是 served-serial 轮询不通——按
`/etc/bbkr/config.yaml` 的 `dns_addr` 在主机上验证 `dig @<dns_addr> <zone> SOA`。

**重试是安全的**（只要请求带了 `Idempotency-Key`）：broker 只把 status < 500 的结果
存入去重表，5xx/超时后同 key + 同 payload 重试是真重执行；若首次已成功，重试会
重放首次结果（`X-Idempotent-Replay: true`），不会重复应用。CI 脚本建议：验 HTTP
状态码（别直接拿 504 的 HTML 去解 JSON）+ 同 key 重试 2–3 次 + `curl -m` 大于代理
读超时。
