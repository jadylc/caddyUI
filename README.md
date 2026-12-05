<p align="center">
  <img src="docs/readme-hero.png" alt="Caddy UI - 中文 Caddy Web 管理面板" width="860">
</p>

<h1 align="center">Caddy UI</h1>

<p align="center">
  一个面向个人服务器、家庭网关和轻量反代节点的中文 Caddy Web 管理面板。
</p>

<p align="center">
  <a href="https://github.com/jadylc/caddyUI"><img src="https://img.shields.io/badge/GitHub-jadylc%2FcaddyUI-181717?logo=github&logoColor=white" alt="GitHub repo"></a>
  <img src="https://img.shields.io/badge/Caddy-custom%20build-1F88C0?logo=caddy&logoColor=white" alt="Custom Caddy build">
  <img src="https://img.shields.io/badge/platform-amd64%20%7C%20arm64-3FB950" alt="amd64 and arm64">
  <img src="https://img.shields.io/badge/UI-Chinese-FFB020" alt="Chinese UI">
</p>

---

## 简介

**Caddy UI** 把定制版 Caddy、React 前端控制台和 Go 后端 API 打包到同一个容器中，用可视化方式管理反向代理、证书、动态 DNS、访问控制、通信规则、域名监控、推送通知和网络唤醒。

它更适合这类场景：

| 场景 | 你可以用它做什么 |
| --- | --- |
| 家庭服务器 | 管理 NAS、媒体服务、内网 Web 服务的公网入口 |
| 轻量反代网关 | 统一配置 HTTPS、证书、转发、访问控制和审计日志 |
| 动态公网 IP | 自动维护 DNS 记录，配合域名监控发现解析异常 |
| 免费域名托管 | 管理 DigitalPlat / DNSHE 域名提醒、续期和通知 |
| 局域网设备 | 保存设备 MAC 地址，一键发送 Wake-on-LAN 唤醒包 |

> [!IMPORTANT]
> 管理面板当前没有内置登录鉴权。生产环境请只允许内网/VPN 访问，或放在可信认证网关后面；不要把 Caddy Admin API `2019` 暴露到公网。

## 目录

- [功能亮点](#功能亮点)
- [界面预览](#界面预览)
- [快速开始](#快速开始)
- [端口说明](#端口说明)
- [核心功能](#核心功能)
- [持久化目录](#持久化目录)
- [环境变量](#环境变量)
- [从源码构建](#从源码构建)
- [本地开发验证](#本地开发验证)
- [安全建议](#安全建议)

## 功能亮点

| 模块 | 能力 |
| --- | --- |
| 站点管理 | 反向代理、重定向、404 站点、TCP/UDP Streams、多监听端口、审计日志 |
| 响应策略 | Header / CORS / CSP / 缓存 / 安全头策略模板，站点可直接绑定复用 |
| 错误处理 | 错误响应模板、上游响应拦截、按状态码或 Header 接管后端响应 |
| 证书管理 | Caddy 自动 HTTPS、HTTP-01、DNS-01、自定义证书、Caddy Internal、自定义 ACME |
| DNS-01 | 阿里云 DNS、Cloudflare、DNSPod，支持 DNSPod 委派 Zone |
| 动态 DNS | 基于 Caddy Dynamic DNS 插件生成配置，自动同步域名解析 |
| 访问控制 | Basic Auth 访问列表、IP allow/deny、Authelia / authentik forward_auth |
| Web 应用防火墙 | 基于 Coraza WAF 的站点防护，支持反向代理与静态站点、OWASP CRS 规则集、阻断/检测双模式、独立 WAF 审计页 |
| 通信规则 | 独立管理 TCP/UDP 转发规则，并关联到代理服务 |
| 域名监控 | DNS、SSL 证书到期、签发机构、域名注册到期、非 443 SSL 目标 |
| 运行观测 | 请求量、状态码、P95 延迟、上游健康、最近错误和访问日志 |
| 域名续期 | DNSHE 手动续期和自动续期，DigitalPlat 到期提醒 |
| 推送通知 | Webhook、Bark、Server酱、Gotify、Telegram、企业微信、钉钉、飞书 |
| 网络唤醒 | 保存唤醒设备，一键发送 Wake-on-LAN 魔术包 |
| 凭据复用 | DNS、ACME、域名商和推送凭据统一保存到 `/config` |
| 多架构镜像 | 支持 `linux/amd64` 和 `linux/arm64` |

## 界面预览

以下截图来自本面板实际运行界面（深色主题）：

### 仪表板与站点管理

<table>
  <tr>
    <td align="center"><b>仪表板</b><br><img src="docs/screenshot-dashboard.png" alt="仪表板" width="400"></td>
    <td align="center"><b>代理服务列表</b><br><img src="docs/screenshot-proxy.png" alt="代理服务列表" width="400"></td>
  </tr>
  <tr>
    <td align="center"><b>WAF 审计</b><br><img src="docs/screenshot-waf-audit.png" alt="WAF 审计" width="400"></td>
    <td align="center"><b>运行观测</b><br><img src="docs/screenshot-observability.png" alt="运行观测" width="400"></td>
  </tr>
</table>

## 快速开始

### 方式一：Host 网络模式

这是仓库内 `docker-compose.yml` 当前使用的模式，适合需要直接监听宿主机 `80/443` 和自定义端口的网关场景。

```yaml
services:
  caddy:
    image: lc121a/caddy-ui:latest
    container_name: caddy-ui
    network_mode: host
    environment:
      - TZ=Asia/Shanghai
    volumes:
      - caddy_data:/data
      - caddy_config:/config
    restart: unless-stopped

volumes:
  caddy_data:
  caddy_config:
```

启动：

```bash
docker compose up -d
```

访问管理面板：

```text
http://<服务器 IP>:8888/
```

### 方式二：桥接网络模式

如果你不想使用 Host 网络，可以显式发布端口。反代里配置了额外监听端口时，也要同步发布对应端口。

```yaml
services:
  caddy:
    image: lc121a/caddy-ui:latest
    container_name: caddy-ui
    ports:
      - "8888:8888"     # 管理面板和 API
      - "80:80"         # HTTP 业务流量和 ACME HTTP-01
      - "443:443"       # HTTPS 业务流量
      # - "11111:11111" # 自定义监听端口
    environment:
      - TZ=Asia/Shanghai
    volumes:
      - caddy_data:/data
      - caddy_config:/config
    restart: unless-stopped

volumes:
  caddy_data:
  caddy_config:
```

## 端口说明

| 端口 | 用途 | 是否建议公网暴露 |
| --- | --- | --- |
| `8888` | 管理面板和后端 API | 不建议，推荐仅内网/VPN 访问 |
| `80` | 业务 HTTP、ACME HTTP-01 验证 | 需要 HTTP-01 时必须公网可达 |
| `443` | 业务 HTTPS | 按业务需要 |
| `2019` | Caddy Admin API | 不建议公网暴露 |
| 自定义端口 | 反代多监听端口，例如 `11111`、`8443` | 按业务需要 |

反代页面里的「监听端口」是 Caddy 容器内监听端口。例如填写：

```text
443,11111
```

桥接网络模式下需要同步发布：

```yaml
ports:
  - "443:443"
  - "11111:11111"
```

如果宿主机把 HTTPS 映射到非标准端口，例如 `"8443:443"`，外部访问地址就是 `https://example.com:8443/`，容器内仍监听 `443`。HTTP-01 证书申请仍要求外部能访问映射到容器 `80` 的端口。

## 核心功能

### 反向代理与站点

- 可视化管理反向代理、重定向、404 站点、TCP/UDP Streams。
- 反向代理支持多个监听端口，例如 `443,11111`。
- 列表页会展示实际监听端口，域名链接会根据 HTTPS 状态和端口生成。
- Cloudflare Origin Rule、内网 DNS 直连等场景，需要让请求最终到达同一个反代监听端口。
- 「反代高级」支持重试、主动/被动健康检查、请求/响应头改写、上游连接超时和上游响应拦截。
- 主动健康检查的路径可点「测试健康检查」在保存前探测：路径返回非 2xx 时 Caddy 会把它判为不健康，
  并按检查间隔持续产生错误日志（长期可累积几十万条，拖垮日志与内存）。
- 未填检查路径时，渲染出的配置会显式写出 Caddy 默认路径 `/`，并在启动日志里给出告警，
  避免出现「配置实际生效、但界面看不出来」的隐形健康检查。
- 保存时会拦下会放大日志的探测配置：检查间隔不得小于 `1s`，检查超时必须小于检查间隔
  （否则探测重叠执行）。健康检查状态码支持精确值（`200`）与区间（`2xx`）。
- 「运行观测」页面会直接列出需要处理的配置问题：可疑的健康检查配置、以及 `caddy.log`
  体积超过 `64MB` 的告警。
- 观测页面还会把「主动健康检查持续失败」单独拎出来告警——这类信号通常意味着检查路径配错，
  而不是上游真的故障。

### 响应策略与错误处理

- 「策略模板」集中管理可复用响应头策略，适合 CORS、CSP、缓存策略和安全响应头。
- 内置预设包含 API 安全默认、静态站默认、下载站、禁止 iframe、宽松 CORS。
- 代理站和静态站可在「响应优化」中绑定策略模板，并可继续开启压缩、Cache-Control 和安全响应头。
- 站点级 Cache-Control / 安全响应头会覆盖模板里的同名 Header，便于在通用模板基础上做局部调整。
- 「错误响应模板」用于统一处理 Caddy 错误页，可按状态码输出静态文件、固定响应、重定向或反代到错误页服务。
- 「上游响应拦截」用于处理后端返回的 401/403/404/502 等响应，可按上游状态码或 Header 匹配，并执行错误页模板、重定向、固定响应或改 Header。

### 运行观测

- 「运行观测」面板展示请求量、2xx/3xx/4xx/5xx、P95 延迟、上游健康和最近错误趋势。
- 支持从站点详情查看运行态指标和最近错误，配合访问日志定位异常。
- 指标来自 Caddy 运行态和访问日志，不依赖前端静态假数据。

### 证书与 ACME

- 支持 Caddy 自动 HTTPS、HTTP-01、DNS-01、自定义证书、Caddy Internal、自定义 ACME Directory。
- 支持 Let's Encrypt、Let's Encrypt Staging、ZeroSSL、Google Trust Services、自定义 ACME。
- ZeroSSL / Google / 自定义 ACME 的 EAB 和 Directory 配置可复用。
- 多域名反代可以逐域绑定不同证书，避免一个域名的证书配置影响其它域名。
- 可为父域申请 DNS-01 通配符证书，多条反代可复用同一父域凭据。
- 证书列表展示状态、签发机构、CN、验证方式、DNS 凭据、关联站点，并支持重签、下载和删除。

证书列表会展示可读的签发机构和 CN，例如 `Let's Encrypt（R12）`、`Google Trust Services（WE1）`，避免只看到 `R12`、`YE2`、`WE1` 这类中间 CA 名称。

### 动态 DNS

- 基于 `github.com/mholt/caddy-dynamicdns` 生成 Caddy 全局动态 DNS 配置。
- 保存配置时会立即尝试检查当前公网 IP 和远端记录。
- 适合动态公网 IP、家庭宽带和云解析自动同步场景。
- 开启 Cloudflare 橙云代理时，远端 DNS 查询可能返回代理 IP；实际 DDNS 更新仍应以 DNS 提供商记录为准。
- 当前支持阿里云 DNS、Cloudflare、DNSPod、Hurricane Electric、华为云 DNS、RFC2136（自建 DNS）、DuckDNS、Dynu、Namecheap、Porkbun、deSEC、Route 53、Hetzner Cloud、Gandi、OVH、Scaleway、Linode、GoDaddy。
- 除阿里云 DNS、Cloudflare、DNSPod、Hurricane Electric 外的运营商，写入由 Caddy 侧 `caddy-dynamicdns` + 对应 `libdns` 模块完成，后端状态巡检退化为 DNS 解析比对。
- RFC2136 一份配置覆盖 BIND、Knot、PowerDNS、Windows DNS 等所有支持 TSIG 的自建权威服务器。

### 访问控制与认证

- 支持 Basic Auth 访问列表。
- 支持 IP allow/deny。
- 支持 Authelia / authentik forward_auth 集成。
- 未启用认证的站点不会被认证配置拦截。

### Web 应用防火墙

- 基于 `github.com/corazawaf/coraza-caddy/v2` 接入 OWASP Core Rule Set，为反向代理和静态站点提供应用层防护。
- 每个站点可在「安全」标签页独立开关 WAF，并选择两种模式：
  - **阻断模式**：命中规则即拦截请求并向客户端返回拒绝响应；
  - **检测模式**（Detection Only）：只记录违规请求，不拦截，便于先观察规则命中情况再上线。
- 拦截与违规请求写入独立 JSON 审计日志，「WAF 审计」页面支持按站点过滤查看明细。
- 重定向、404、TCP/UDP 等非代理/静态站点类型不参与 WAF 配置；关闭全部站点 WAF 后会自动移除全局 WAF 指令，还原没有 WAF 时的行为。

### 通信规则

- 可管理 TCP/UDP Streams。
- 通信规则可关联到代理服务。
- 适合非 HTTP 服务转发，例如 SSH、游戏服务、数据库内网入口等。

### 域名监控与续期

「域名监控」可以同时检查：

- DNS 解析结果；
- SSL 证书到期时间和签发机构；
- 域名注册到期时间；
- DigitalPlat / DNSHE API 是否可用；
- DNSHE 手动续期和自动续期结果。

SSL 检查目标支持非标准端口：

```text
example.com:8443
```

域名商 API 支持：

| 服务 | 支持域名 | 到期查询 | 续期 |
| --- | --- | --- | --- |
| DigitalPlat | `.us.kg`、`.dpdns.org`、`.qzz.io`、`.xx.kg`、`.qd.je` | ✓ | ✗ |
| DNSHE | `.cc.cd`、`.ccwu.cc`、`.bbroot.com` | ✓ | ✓ |
| Cloudflare Registrar | 账户下全部已注册域名 | ✓ | ✓ |
| Porkbun | 账户下全部已注册域名 | ✓ | ✓ |

Cloudflare Registrar 和 Porkbun 支持查询任意已注册域名的到期时间并续期，
无需限定特定后缀。Cloudflare 的 Account ID 可选，留空时后端会自动获取。

通用兜底（不需要域名商凭据）：对于非托管二级域，后端先通过 IANA RDAP bootstrap
查询 TLD 对应的 RDAP 服务器（多服务器 + rdap.org 兜底），RDAP 失败时回退到 WHOIS
（port 43，自动通过 IANA 查找 WHOIS 服务器）。支持 Verisign、PIR、CNNIC、DENIC、
RU 等常见 WHOIS 响应格式的到期时间解析。

不支持 API 的免费/托管二级域名会标记为「不可用」，不会强行识别成错误的根域名。

### 推送通知

推送渠道独立管理，支持：

| 类型 | 说明 |
| --- | --- |
| Webhook | 通用 HTTP 回调 |
| Bark | iOS Bark 推送 |
| Server酱 | 微信通知 |
| Gotify | 自建消息服务 |
| Telegram | Telegram Bot |
| 企业微信 | 群机器人 |
| 钉钉 | 群机器人 |
| 飞书 | 群机器人 |

每个渠道可以选择接收全部消息，也可以按分类或单个事件订阅：

| 分类 | 事件 |
| --- | --- |
| 域名与到期 | 域名即将到期、已过期、续期成功/失败、到期检查失败 |
| 证书 | 证书即将到期、已过期、检查失败、签发/续期成功/失败 |
| DNS 解析 | DNS 检查失败 |
| 域名监控 | 监控异常、监控恢复 |
| 上游健康 | 上游不健康、上游恢复、健康检查疑似配错 |
| 运行观测 | 配置重载失败、日志体积超限、错误率飙升、延迟飙升 |
| 系统 | 渠道测试消息 |

勾选「整类订阅」会接收该分类下的全部消息（含后续新增事件），
不勾选任何类型表示接收全部推送。

「上游健康」与「运行观测」两类事件中，错误率和延迟两条规则默认关闭，
渠道配置界面会把它们置灰，勾选时无法产生消息——需要先在弹窗内勾选并配置阈值。
上游、健康检查、重载、日志体积四条规则常开，检测始终运行。

### 观测告警

阈值配置在 **推送通知 → 编辑渠道**：勾选「上游健康」「运行观测」类事件时，
对应的阈值输入框会就地出现，不必去别处找。

| 规则 | 默认 | 说明 |
| --- | --- | --- |
| 上游不健康 | 常开 | 连续多次采样确认后才告警，抑制抖动 |
| 健康检查疑似配错 | 常开 | 健康检查持续失败，通常意味着路径配置错误 |
| 配置重载失败 | 常开 | Caddy 未能成功加载新配置 |
| 日志体积超限 | 常开 | `caddy.log` 超过设定体积 |
| 错误率飙升 | 关 | 5xx 占比超阈值，可设最小请求数避免小样本误报 |
| 延迟飙升 | 关 | P95 延迟超阈值 |

**检测与推送分离**：异常检测始终运行，「运行观测」页面随时能看到异常；
推送通知页的「发送观测告警推送」开关只控制是否发送通知。
因此关掉推送不会让系统「看起来没问题」，只是不发消息。

另有免打扰时段配置：开启后非「紧急」消息在时段内不推送，支持跨零点区间。

告警采用「边沿触发」：异常出现推一次、恢复推一次，持续异常不重复推送
（每 6 小时重提醒一次）。告警状态持久化，服务重启不会重复推送。

### 网络唤醒

网络唤醒位于一级菜单，默认放在「访问控制」和「系统管理」之间。设备配置支持：

| 字段 | 是否必填 | 说明 |
| --- | --- | --- |
| 设备名称 | 必填 | 列表展示名称 |
| MAC 地址 | 必填 | 目标设备网卡 MAC |
| 广播地址 | 选填 | 默认使用 `255.255.255.255` |
| 端口 | 选填 | 默认使用 `9` |
| SecureOn | 选填 | 部分网卡需要的 6 字节密码 |
| 主机名 | 选填 | 便于识别设备 |
| 备注 | 选填 | 记录用途或位置 |
| 启用状态 | 选填 | 禁用后不能发送唤醒包 |

### 凭据管理

- ACME DNS 凭据、域名商 API Key、推送渠道都保存到 `/config`。
- 凭据可在不同站点、监控项和证书申请流程中复用。
- 敏感字段默认隐藏，可通过小眼睛按钮临时查看明文。

## 扩展服务商（DNS / 域名商）

后端把 provider 的接入信息集中在一张注册表（`backend/providers.go`），
新增一家 DNS 服务商或域名商只需要在 `providerSpecs` 里加一条，并补齐它自己的 API 调用函数；
展示名、别名、字段校验、凭据复用分组、动态 DNS 配置渲染、ACME DNS-01 渲染、
域名商到期查询与续期都由注册表驱动，前端凭据表单按后端下发的字段 schema 渲染。

新增一家服务商的完整步骤：

1. `backend/providers.go`：在 `providerSpecs` 增加条目（`Fields`、`MissingErr`、`renderACMEDNS`、
   `renderDDNS`、`syncHost` / `syncTarget`、`fetchExpiry` / `renewDomain` 按需）。
2. `Dockerfile`：为 `xcaddy build` 增加对应的 `--with github.com/caddy-dns/<provider>` 模块。
3. API 客户端：新增该服务商的记录读写函数，base URL 使用包级变量以便测试注入。
4. 测试：`backend/providers_test.go` 的注册表守卫用例会自动覆盖新条目；
   记录读写按现有 `httptest` 模式补用例。
5. 前端无需改动 provider 分支，只需按需补充文案。

前端可通过 `GET /caddy/providers` 获取全部 provider 的字段 schema
（`id`、`name`、`dns`、`ddns`、`registrar`、`renewable`、`fields`、`credentials`），
`GET /caddy/certificates/dns-providers` 则只返回可用于 DNS 凭据的服务商。

## 持久化目录

| 容器路径 | 内容 |
| --- | --- |
| `/data` | Caddy 证书、私钥、ACME 账户、OCSP 缓存 |
| `/config` | 站点配置、凭据、证书元数据、域名监控、推送渠道、网络唤醒、Caddy 日志 |

常见文件：

| 文件 | 说明 |
| --- | --- |
| `/config/sites/*.conf` | Caddy 站点配置 |
| `/config/sites/*.json` | UI 站点元数据 |
| `/config/credentials.json` | DNS、DigitalPlat、DNSHE 等可复用凭据 |
| `/config/issuer-credentials.json` | ACME 签发机构凭据 |
| `/config/header-policy-templates.json` | Header / CORS / CSP / 缓存策略模板 |
| `/config/error-response-templates.json` | 错误响应模板 |
| `/config/domain-monitor.json` | 域名监控配置和检查结果 |
| `/config/notification-channels.json` | 推送渠道配置 |
| `/config/wake-devices.json` | 网络唤醒设备配置 |
| `/config/access-logs/*.log` | 站点访问日志 |
| `/config/caddy/caddy.log` | Caddy 和后端 API 日志 |
| `/etc/caddy/global.d/waf.conf` | WAF 全局指令（`order coraza_waf first`），有站点启用 WAF 时自动生成 |
| `/config/waf/audit/audit.json` | WAF 审计日志，按行追加 JSON 记录 |

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `TZ` | `Asia/Shanghai` | 容器时区 |
| `DIGITALPLAT_API_BASE_URL` | `https://domain-api.digitalplat.org/api/v1` | 测试或私有代理场景可覆盖 |
| `DNSHE_API_BASE_URL` | `https://api005.dnshe.com/index.php?m=domain_hub` | 测试或私有代理场景可覆盖 |

DigitalPlat / DNSHE API Key 不通过环境变量配置，请在界面的凭据管理中维护。

## 从源码构建

```bash
git clone https://github.com/jadylc/caddyUI.git
cd caddyUI
docker compose up -d --build
```

Dockerfile 分为四个阶段：

| 阶段 | 内容 |
| --- | --- |
| `ui-builder` | 使用 Node 构建前端 |
| `caddy-builder` | 使用 `xcaddy` 构建带 DNS 插件、L4、Dynamic DNS、Coraza WAF 的 Caddy |
| `api-builder` | 使用 Go 构建后端 API 静态二进制 |
| `runtime` | 合并到 Alpine 运行镜像 |

定制版 Caddy 当前包含：

- `github.com/caddy-dns/alidns`
- `github.com/caddy-dns/cloudflare`
- `github.com/caddy-dns/dnspod`（固定到 `fb7cc31c` 并打 `patches/dnspod-patched.go`）
- `github.com/caddy-dns/he`
- `github.com/caddy-dns/huaweicloud`
- `github.com/caddy-dns/rfc2136`
- `github.com/caddy-dns/duckdns`
- `github.com/caddy-dns/dynu`
- `github.com/caddy-dns/namecheap`
- `github.com/caddy-dns/porkbun`
- `github.com/caddy-dns/desec`
- `github.com/caddy-dns/route53`
- `github.com/caddy-dns/hetzner`
- `github.com/caddy-dns/gandi`
- `github.com/caddy-dns/ovh`
- `github.com/caddy-dns/scaleway`
- `github.com/caddy-dns/linode`
- `github.com/caddy-dns/godaddy`
- `github.com/mholt/caddy-l4`
- `github.com/mholt/caddy-dynamicdns`
- `github.com/corazawaf/coraza-caddy/v2`

## 本地开发验证

后端：

```bash
cd backend
go test ./...
```

前端：

```bash
cd ui
npm ci
npm run lint
npm run build
```

## 安全建议

- 管理面板没有内置登录鉴权，生产环境请仅暴露给内网、VPN，或在前面增加可信反代认证。
- 不要把 `2019` Caddy Admin API 暴露到公网。
- DNS、ACME、DigitalPlat、DNSHE、推送渠道等凭据都保存在 `/config`，请保护好该目录并定期备份。
- 使用 HTTP-01 时，确认 80 端口对外可达；无法开放 80/443 的环境建议使用 DNS-01。
- 桥接网络模式下，反代新增自定义监听端口后，需要同时更新 Docker 端口映射。
