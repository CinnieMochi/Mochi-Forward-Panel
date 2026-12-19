# Mochi Forward Panel

> 基于 nftables 的端口转发管理面板（**v2.0.21**）—— 多节点 Agent、WebSocket 长连接、实时流量/连接/延迟监控、全站管理与审计。

## 一键安装

面板机（Debian 12/13，root 执行；安装器会拉取最新 Release 并配置 systemd + Caddy）：

```bash
# 域名 + HTTPS（默认）
curl -fsSL -o /tmp/nfp-install.sh https://raw.githubusercontent.com/CinnieMochi/Mochi-Forward-Panel/main/install.sh \
  && sudo bash /tmp/nfp-install.sh --access https --domain panel.example.com --email you@example.com
```

```bash
# 纯 IP + HTTP（无域名）
curl -fsSL -o /tmp/nfp-install.sh https://raw.githubusercontent.com/CinnieMochi/Mochi-Forward-Panel/main/install.sh \
  && sudo bash /tmp/nfp-install.sh --access http --port 8108
```

```bash
# 非交互（预设管理员密码）
curl -fsSL -o /tmp/nfp-install.sh https://raw.githubusercontent.com/CinnieMochi/Mochi-Forward-Panel/main/install.sh \
  && sudo NFP_ADMIN_PASSWORD='YourPassword' bash /tmp/nfp-install.sh --non-interactive --access https --domain panel.example.com --email you@example.com --admin admin
```

常用选项：`--access https|http`、`--domain`、`--email`、`--port`、`--admin`、`--version TAG`（默认 latest）、`--lang zh|en`、`--uninstall [--purge] [--keep-rules]`。

安装后：管理员登录面板 →「节点管理 → 接入设置」生成一条命令（10 分钟有效）→ 在目标 VPS 的 root 终端执行，即可把节点接入（节点只需 `python3` + `python3-websockets` + `nftables`，不需要部署站点）。

---

## 功能一览

### 用户侧（只显示自己的数据）

| 页面 | 说明 |
|---|---|
| 概览 | 可用流量合计、本期剩余、叠加流量包、累计已用；实时下行/上行、今日流量、当前连接、带宽曲线、规则延迟与用量 |
| 转发规则 | 新建 / 编辑 / 启停 / 删除自己的规则；协议 TCP+UDP / TCP / UDP；入口节点只能选管理员已分配端口段的节点，选项不暴露 IP |
| 可用节点 | 管理员分配给自己且有端口段的节点卡片：倍率、可用端口、活跃连接、上下行速率、CPU/内存/负载（阈值配色） |
| 监控 · 带宽记录 | 实时 / 24 小时 / 7 天 / 30 天 / 60 天 趋势图与历史表（保留 60 天） |
| 监控 · 流量统计 | 区间流量柱状图、指标卡与历史明细 |
| 监控 · 实时连接 | 实时 TCP / UDP / 规则总数 / 当前连接 + 规则连接明细（每秒刷新） |
| 资产 · 我的流量包 | 叠加流量包、历史流量包 |
| 账户 | 个人中心、操作审计（仅本人） |

### 管理侧（仅管理员，普通用户访问全部 403）

| 页面 | 说明 |
|---|---|
| 全站概览 | 页签：概览 / 带宽记录 / 流量统计 / 实时连接（scope=all）；账户数、启用数、规则数、启用规则数、节点在线、累计/今日流量、活跃连接、用户用量、节点状态全部实时刷新 |
| 用户策略 | 账户创建、策略、流量包、启用/停用；本期流量每秒刷新 |
| 全站转发 | 全站规则，行内延迟/用量/实时连接每秒刷新；顶部 TCP/UDP 连接数与进度条（TCP ≤300 绿 / ≤500 蓝 / ≤700 黄 / >700 红，满刻度 1000；UDP ≤100 蓝 / ≤300 黄 / >300 红，满刻度 500） |
| 全站审计 | 全站操作记录 |
| 节点管理 | 「一键安装Agent」面板（10 分钟倒计时、复制、撤销授权）；节点卡片实时显示在线、倍率、可用端口范围、活跃连接、上下行/累计、CPU/内存/硬盘/TCP/UDP/负载（阈值配色：百分比 50/80、连接 5000/8000 满刻度 10000、负载 0.5/0.8）；卡片右下角图标：详情 / 编辑 / 分配用户 / 测试连通性 / 删除（需勾选 + 输入完整节点名） |

### 侧边栏

`转发`（概览 / 转发规则 / 可用节点）· `监控`（带宽记录 / 流量统计 / 实时连接）· `资产`（我的流量包）· `账户`（个人中心 / 操作审计）· `管理`（全站概览 / 用户策略 / 全站转发 / 全站审计 / 节点管理，仅管理员可见）

## 架构

```
浏览器 ──HTTPS──▶ Caddy ──┬─▶ 127.0.0.1:8108  Flask 面板 (gunicorn)
                           └─ /agent/ws ─▶ 127.0.0.1:8109  ws_agent.py
                                                      ▲
节点机 mochi-agent ── WSS (Authorization: Bearer token) ┘
   · 每秒 report：延迟、nft 计数、连接数、系统指标
   · 每 10 秒 heartbeat
   · 收到 rules 帧 → nft -c -f 校验 → 单事务原子应用
```

- 节点与面板之间所有上报、心跳、规则下发只走一条 WSS 长连接；TLS 严格校验；断线指数退避 1s→30s；WS ping/pong 10s
- 握手鉴权用 `Authorization: Bearer <token>`（不放在 URL，避免进入日志），服务端与 DB 的 SHA-256 比对；新节点授权 10 分钟有效，Agent 接入后长期有效
- `/api/agent/*` 公网由 Caddy 直接 404，Flask 侧只允许本机回环（ws_agent 内部调用）
- HTML 与 JSON/API 响应均 `Cache-Control: no-store`

## 实时数据口径

| 指标 | 采集方式 | 频率 |
|---|---|---|
| 规则延迟 | Agent 在节点本机对目标 IP:端口 TCP connect 计时 | 随 report，1 秒 |
| 每规则连接数 | conntrack 中 `dst=本机 & dport=规则端口`，TCP/UDP 均不过滤状态 | 1 秒 |
| 每规则流量 | nftables 计数器差值 → 上下行速率与累计 | 1 秒 |
| 系统指标 | CPU、内存、硬盘、负载、网卡速率、在线时长 | 1 秒 |
| 整机 TCP/UDP 连接 | conntrack 全量 tcp/udp 条目（不过滤状态） | 1 秒 |
| 今日流量 | 节点每日用量 + 面板本机 bucket（面板时区 00:00–24:00） | 1 秒 |
| 历史归档 | `traffic_buckets` 保留 60 天 | 实时 + 区间查询 |

前端所有上报数据每秒轮询；状态圆点带呼吸动画（`--pulse-dur: 1s`，跟随探测周期）。

## 目录结构

```
app.py            Flask 应用：路由、鉴权、规则/节点/用户/流量包/审计、内嵌 Agent 安装脚本
ws_agent.py       WebSocket 长连接服务：鉴权、rules 下发、report/heartbeat 转发
nft_manager.py    nftables 渲染与校验
monitoring.py     流量/系统监控辅助
wsgi.py           gunicorn 入口
install.sh / nft.sh / nfpctl.py   安装器与运维脚本
templates/        Jinja2 模板（用户页 + 管理页 + 弹窗片段）
static/           panel.css / app.css / app.js / theme-boot.js / vendor(twemoji) / img/logo.svg
tests/            单元测试（93 项）
requirements.txt
```

## 安全

- 管理路由与 `/api/admin/*` 全部 `@admin_required`，普通用户 403，管理菜单不渲染
- 所有 POST 路由 CSRF 校验；会话 Cookie `HttpOnly` + `SameSite=Lax` + 默认 `Secure`
- 节点 Token 仅存 SHA-256；授权 10 分钟过期；支持轮换
- 节点规则的增删改只写 DB 并经 WS 下发，不触碰面板机本机 nft / 防火墙
- 普通用户只能操作自己的规则（删除/启停他人规则 → 403）
- 自更新只从 GitHub Release 拉取并校验 sha256 摘要；版本弹窗在「线上最新 Release ≤ 当前版本」时显示「已是最新」并隐藏更新按钮

## 版本记录

- **v2.0.21**：可用节点页改为全站数据（所有节点、所有用户的活跃连接/上下行速率/累计，唯一非管理页显示全站）；新增 node_traffic_totals 永久节点流量累计表（按方向分别累计计费字节，不随规则增删、用户变更、计费周期或时间重置）；可用节点与节点管理卡片上下行分别显示各自的永久累计，且每秒随接口实时刷新
- **v2.0.20**：修复管理员在个人页面（流量统计等）「上一整点下行/上行」误统计全站的问题——现在仅当显式 scope=all（管理 → 全站分析页面）才统计全站，转发/监控/资产/账户目录下的页面一律只统计本人数据
- **v2.0.19**：修复「今日流量」跨时区算错的问题——traffic_buckets 的 bucket_at 为 UTC 时间，今日统计改为按面板时区（UTC+8）的当地日界换算成 UTC [start, end) 范围查询，避免 00:00–08:00 显示为 0
- **v2.0.18**：节点管理接入面板标题「一条命令接入」改为「一键安装Agent」（弹窗提交按钮改为「生成一键安装命令」）
- **v2.0.17**：修复节点整机重启后规则未恢复的 Bug——Agent apply_desired 发现 state.json 记录的 applied sha 相同但内核 nft 表不存在时强制重新应用规则（重启后自动恢复转发）
- **v2.0.16**：面板机进程改名——gunicorn 主/worker 进程 comm 设为 mochi-forward-p（内核 comm 上限 15 字节，完整名 mochi-forward-panel 通过 setproctitle 显示在 top -c / ps aux），ws_agent 进程设为 mochi-forward-ws；不影响连接与功能
- **v2.0.15**：节点 Agent 启动时通过 prctl(PR_SET_NAME) 将进程名设为 mochi-agent，top / ps -o comm 直接显示 mochi-agent 而不是 python3
- **v2.0.14**：修复今日流量重复计入（节点流量已写入 traffic_buckets，今日流量改为仅按 buckets 统计；全站概览用户行今日流量同步改为 buckets 按 owner 统计）

- **v2.0.13**：可用节点右上角在线数改为按实际节点卡片统计（去除遗留的本机 +1），并每秒随 /api/nodes_live 实时更新在线/总数
- **v2.0.12**：修复节点规则流量未写入 traffic_buckets 导致不消耗配额/今日流量与历史曲线缺失的问题（Agent 上报的增量按倍率计入流量桶）；恢复 nft 转发链优先级 20；多节点转发/统计/配额全链路实测
- **v2.0.10**：恢复在线节点（90 秒内有心跳）禁止删除的硬保护；一键接入面板恢复常驻，仅当新节点上线后自动隐藏安装命令/倒计时并提示「节点已上线：安装命令已自动失效并隐藏」
- **v2.0.9**：一键接入命令在对应节点上线后自动关闭（服务端清除会话授权 + 页面实时隐藏并显示已上线提示；接入设置按钮移至页头常驻）；节点管理允许删除在线节点（仍保留勾选 + 输入完整名称双重确认）
- **v2.0.8**：修复新节点首次接入死锁——Agent 连接 WebSocket 后立即发送 heartbeat（不再等待第一条 rules 帧才上报），面板拿到节点地址后即可渲染规则并下发，新节点秒级上线
- **v2.0.7**：节点规则接入策略自动暂停/恢复（流量用完 quota、账户到期 expired、流量包到期/叠加，2 秒内更新并经 WS 0.5 秒内下发到节点）；过期流量包不再计入可用流量并定期清理；手动停用标记与 paused_reason 同步
- **v2.0.6**：概览横幅「使用到期时间」改为读取用户策略中的账户使用到期时间（users.expires_at，未设置显示永不到期），不再显示本周期结束时间
- **v2.0.5**：概览横幅右侧改为「使用到期时间」；项目文案与静态资源命名清理；移动端/桌面缩放适配沿用
- **v2.0.3**：适配手机「电脑版网站」模式与桌面缩放/不同分辨率——抽屉侧栏断点提升到 1024px（761–1024px 使用可滚动抽屉 + 底部固定状态条）；规则表全局修复目标地址换行不再与累计用量重叠，窄屏下自动列宽横向滚动
- **v2.0.2**：移动端适配修复（侧边栏底部状态条固定不遮挡导航、导航可滚动；规则表横向滚动且列不再重叠；概览统计卡在窄屏不溢出，≤560px 单列）；桌面端保持原布局
- **v2.0.1**：修复版本弹窗（「立即更新」按钮在已是最新时仍显示、弹窗宽度溢出白块）；README 重写并加入一键安装命令；更新过时单元测试以适配 v2 行为
- **v2.0.0**：现代扁平风格 UI 全面重做（深浅主题、响应式）、WebSocket 长连接架构、每秒上报/探测、全站概览/用户策略/全站转发/全站审计/节点管理、全站数据 1 秒动态刷新、节点授权 10 分钟倒计时、节点可用端口范围约束、本地 twemoji、新 Logo 与 Mochi 品牌区、安全加固（Header 鉴权、封堵旧 HTTP 接口、Token 轮换、无缓存）
