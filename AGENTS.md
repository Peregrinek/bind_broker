# bind_broker — Agent 配置

> **状态：已实现并发布**（当前 `v0.0.2`）。API 与安全面冻结在 `DESIGN/DESIGN.md`（v0.0.1 基线；补丁版本不改范围）。
> 动代码前先读 DESIGN §3（API）与 §4（安全模型），二者是冻结面，改动需先改 DESIGN 并升版本。

## 定位

跑在每台 BIND 主机上的单功能 daemon：zone 生命周期 / 记录事务 / dump / status 的
鉴权 HTTP API。

## Shell / 环境

- 使用 **bash**（Git Bash）作为默认 shell。
- Python / conda 命令前先 `source /c/ProgramData/miniconda3/etc/profile.d/conda.sh && conda activate LAB`。
- Go 在 Windows 侧（WSL 无 Go）：交叉编译 `GOOS=linux`。

## 语言规范

- 代码注释与 Markdown 可中文；**README.md 权威英文**，`docs/i18n/README-zh-cn.md` 为译本，
  两份同步维护。
- API `message`/`error`、日志、CLI 输出、audit 字段、git commit 一律**英文**。
- 品牌/项目名写作 `bind_broker`（仓库/模块名）；二进制只有 `bbkr`（daemon + 离线
  子命令 `token`/`fingerprint`），unit/用户名同 `bbkr`。

## 域名规范（公开内容 Fake-domain only）

发布内容（git 跟踪的所有文件：代码、注释、文档、脚本、workflow）**禁止出现
真实/特征域名**——任何示例、测试、文档、注释里的域名只允许来自以下 fake 集合：

- 项目 lab/文档域名：`*.mask`、`*.example`、`*.yourserver.net`
- RFC 2606 保留：`example.com` / `example.net` / `example.org`（含子域）、`*.test`、
  `*.invalid`、`localhost`；及 `version.bind`（chaos 探活名）
- IP 只用保留/文档段：`127.0.0.0/8`、`10/8`、`192.168/16`、`172.16/12`、`100.64/10`、
  `192.0.2/24`、`198.51.100/24`、`203.0.113/24`、`fc00::/7`、`2001:db8::/32`；
  公共解析器默认值（`1.1.1.1`、`9.9.9.9`）视同基础设施例外

唯一例外（构建/导航必需，非示例数据）：go.mod/go.sum 的模块路径
（`github.com/…`、`gopkg.in/…`、`golang.org/…`）、本仓库的 GitHub/raw/releases URL、
文档中第三方官方链接（debian.org、isc.org、readthedocs.io 等）。

附加约束：
- **特征主机名 label 同样泛化**（生产机器名/业务名不得出现在 fake 域下，
  如 `genesis.ns.example.com` → 改 `edge.ns.example.com`）；本地代理端口等
  环境指纹用中性占位（如 `:8080`）。
- 真实素材（事故域名、真 token、私网拓扑）只能进 `vc/`（已 gitignore）。
- 提交前自查：`git ls-files | xargs grep -InE '<特征词>'` 必须零命中；
  token 只允许 `bb_xxx…` 占位形式。

## 技术栈（v0.0.1 冻结）

- Go 1.26；**stdlib `net/http` + `log/slog`**，不引 web 框架。
- 依赖仅两个：`github.com/miekg/dns`（AXFR dump / 记录解析渲染）、`gopkg.in/yaml.v3`（配置）。
  新增依赖需要在 DESIGN 里说明理由。
- 无数据库：自有数据（cert/key、tokens.json、state.json）在 `store_dir` 下原子写，
  日志归 `/var/log/bbkr`（DESIGN §4.4/§6）。
- 布局：入口 `bbkr/`（不用 `cmd/`，Windows 下路径敲 `cmd` 会弹终端），仓库根级包
  `{api,bindexec,registry,token,audit,config}`；根目录另有 `example.config.yaml`
  （带注释的配置样例）；`scripts/` 放部署脚本（init-named.sh / install.sh），
  `tools/` 放验证脚本（e2e.sh）。

## 约定

- health 用 `/health`；其余 API 前缀 `/rzovr/v1`；semver tag；破坏性变更升主版本并保留旧前缀一个版本。
- 统一响应信封：成功 `{code:0,message:"ok",ts,request_id,data}`；错误
  `{code:<HTTP状态>,message,error:"<stable_code>",ts,request_id}`；`error` 为稳定字符串
  （`zone_exists` / `not_managed` / `invalid_record` / `rndc_failed` …），客户端按其分支。
- **令牌静态只存 SHA-256**；明文仅 `bbkr token create` 的 stdout 一次；日志/审计只记 id + sha 前 8 位。
- 常量时间比较 token；变更 verb 全部过幂等键中间件。
- 文件写一律 temp+fsync+rename；保留 `.prev` 一代供回滚（DESIGN §5.3）。
- exec rndc 一律带超时与输出截断（审计 `rndc_tail` ≤ 4KB）。
- 提交门槛：`gofmt -l` 空 + `go vet ./...` + 交叉编译通过（仓库无测试文件，见“验证与调试”）
  + 无真实/特征域名与 token（见「域名规范」）。
- CI/CD 与发布：见下方 **## CI/CD 与发布流程**（三个 workflow + 标准 PR/tag/release 流程）。
  提交信息一律**英文** + conventional commits，否则不触发发版。

## CI/CD 与发布流程

三个 workflow 位于 `.github/workflows/`：

- **`ci.yml`**（每次 push / PR）：`gofmt -l` 空 → `go vet ./...` → 交叉编译 linux
  amd64+arm64（`-trimpath`）→ 扫描二进制无构建机 Windows 路径 → `bash -n` +
  `shellcheck -S error`（`scripts/*.sh` `tools/*.sh`）→ `example.config.yaml` 可解析。任一红即失败。
- **`auto-tag.yml`**（仅 push `main`）：先过**路径门**——`git diff <last_tag>..HEAD` 全部落在
  `docs/ scripts/ tools/ DESIGN/ .github/ *.md LICENSE example.config.yaml` 则不发版
  （发版只跟踪 Go 产物；tarball 里的 scripts 是方便快照，允许滞后于 raw main）；
  再按 conventional commits 推断下一个 semver 并打 tag（见「版本推断」）；HEAD 已被
  release tag 指向则 no-op。用 `GITHUB_TOKEN` 推的 tag 不会再触发 `on: push`（GitHub
  防递归），故它**直接 `workflow_call` 调 `release.yml`**。
- **`release.yml`**（`v*` tag push / 被 auto-tag 调用 / 手动 dispatch）：过 gofmt+vet 门槛 →
  交叉编译并打包 `bbkr-<ver>-linux-{amd64,arm64}.tar.gz`（内含 `bbkr` + `init-named.sh` +
  `install.sh` + `update.sh`）+ `checksums.txt`（sha256）→ 建/更新 GitHub Release，
  **body 内联「上一 tag→本 tag」的完整 commit changelog**（每条带 commit 链接，不是裸 compare 链接）。

**版本推断（auto-tag.yml，取 `<last_tag>..HEAD` 中**触碰代码路径**的提交；docs/scripts/tools/
workflows-only 的提交不计入类型推断，`feat(scripts)` 不会抬 minor）**：`BREAKING CHANGE` 或类型带 `!`
→ major；含 `feat:` → minor；含 `fix|perf|refactor|revert|chore|build|ci|docs|style|test:`
→ patch；全是非约定提交 → 不发版。⚠️ **`feat:` 触发 minor（如 v0.1.0）；想发 patch（v0.0.x）
只能用 `fix/chore/ci/docs/...`。**纯文档/脚本改动建议走 `doc/*`、`scripts/*` 分支（人的约定，
不做 CI 强制），合入 main 后不产生新版本。

**标准贡献流程（每个改动都走这套）**：

1. 从最新 `main` 切分支（如 `v0.0.2`、`fix/xxx`）。
2. 本地过门槛：`gofmt -l` 空 + `go vet ./...` + 交叉编译 + `shellcheck -S error scripts/*.sh tools/*.sh`。
3. **英文 conventional commit**：`<type>(<scope>): <祇使句主题>`（≤72 字符），body 讲动机/影响。
4. push 分支 → `ci.yml` 在分支跑绿。
5. 开 **PR → `main`**，PR 的 CI 绿后合并（squash 或 merge）。
6. 合并后**删除分支**（远端 + 本地）。
7. push 进 `main` 触发 `auto-tag.yml` → 打 tag → `release.yml` 发 Release。
8. 校验 Release：两架构 tar.gz + checksums 齐、body 是内联 changelog。

**重发/补发某版本**：删远端 tag `git push origin :refs/tags/vX.Y.Z` + 删对应 Release，
再走上面流程；或手动 dispatch `release.yml` 指定 tag 补发。

**提交信息、日志、CLI 输出一律英文**（见「语言规范」）；仓库/模块名 `bind_broker`，二进制 `bbkr`。

## 构建与开发（代码里程碑启用）

```bash
go test ./... && go vet ./... && gofmt -l .
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o bin/bbkr ./bbkr
```

- 集成验证需要真 BIND：容器或 VM（版本矩阵 9.18 / 9.20）；部署走 `scripts/install.sh`
  一键（或 `scripts/init-named.sh` 初始化 + README 手动步骤）；`tools/e2e.sh` 是
  全链路验证脚本（退出码非零即红）。
- 默认端口 `9477`（loopback）；管理网绑定地址见配置 `listen`。

## 坑位备忘（BIND 侧实测）

- `rndc addzone` 要求 master file **先存在**（9.20 实测：allow-update/update-policy/
  dynamic/省 file 均不豁免）→ broker 的 create 流程必须**先写文件再 addzone**。
- `named.conf.options` 缺 `allow-new-zones yes;` 时 addzone 报
  `Not allowing new zones in view '_default'`。
- unit 名因镜像而异（`bind9.service` / `named.service`），文档与脚本不要写死。
- BIND ACL 语义：`listen-on { 0.0.0.0; }` 是 /32 单地址不是通配，通配写 `any`。
- Ubuntu 的 systemd-resolved stub（127.0.0.53:53）会与 named 抢端口：
  `DNSStubListener=no` 处理。
- 主机自己的 resolv.conf **不要**指向本机 BIND（recursion no → 日常解析全 REFUSED）。
- rndc 控制通道只有回环 TCP：`controls` 的 `unix` 变体在 BIND 语法里是
  `unsupported; # not implemented`，没有 Unix socket 路径可走。
- named 绑定接口是**整接口全有全无**：某接口上任一地址 bind 失败（如 WSL mirrored
  模式下 lo 的 `10.255.255.254/32`）会导致整个接口被忽略，127.0.0.1:53 也一并消失；
  用显式 `listen-on` 规避。
- BIND 9.20 实测：addzone 时区内 NS 没有 A/AAAA 地址记录 = **致命错误**
  （`not loaded due to errors`，不是警告）；新建 zone 的 stanza 必须带
  `check-integrity no;` 且附 glue，否则 bootstrap 必死；zone 完全没 NS 也拒载。
- `rndc modzone` 只改配置文本：zone 级 `rndc reload <zone>` 对已加载 zone 不会应用
  新 file 路径 / dnssec-policy（reload 报 `up-to-date` 跳过），必须配**全量**
  `rndc reload` 才生效；运行时验证用 `rndc zonestatus` 的 `files:` / `secure:` 字段
  （showzone 只反映配置，会说谎）。
- inline-signing 的 served serial 由 named 独立维护，**领先于**未签名文件 serial；
  reload 后校验对签名 zone 只能用 `served ≥ file`，相等判定会误报 drift。
- WSL mirrored 网络会拦截 **loopback:53** 的 DNS 流量（dns tunneling），named 在
  127.0.0.1:53 上对 WSL 内部也不可达（953/其他端口正常）；验证环境用实地址作
  `dns_addr`（如 docker0 的 172.17.0.1），生产主机不受影响。另外本机发出的查询
  在 named 看来源地址是 `10.255.255.254`（lo 上的特殊地址），AXFR 要能过
  allow-transfer 需把它配进 `mgmt_cidr`。

## 验证与调试

- **仓库不留单元测试**：无 `*_test.go`；仓库有且只有一种版本的代码。
  唯一例外：`tools/` 下对着真 BIND 的验证脚本（`e2e.sh` 全链路、
  `harsh-e2e.sh` 对抗性 soak、`netlab.sh` netns 实验室），不算代码的另一版本。
- **debug 一律走日志**：slog JSON（stderr → journald）+ `audit.jsonl`（含 `rndc_tail`）；
  日志/审计永不含明文 token。
- 集成验证：`scripts/init-named.sh` 初始化真 BIND（9.18 / 9.20）后跑 `tools/e2e.sh`
  全链路（含 §7 失败语义与安全项：错 token 401、reader 变更 403、glob 外 403、
  重放幂等、审计无明文 token）。
- 部署：systemd unit（`bbkr.service`，User=bbkr、ProtectSystem=strict +
  ReadWritePaths=zones_dir）真机起一遍 + health 通。
