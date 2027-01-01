# Mochi Forward Panel

> 基于 nftables 的端口转发管理面板（**v2.0.32**）—— 多节点 Agent、WebSocket 长连接、实时流量/连接/延迟监控、全站管理与审计、一键安装菜单。

## 一键安装（GitHub，交互式菜单）

面板机（Debian 12/13 或 Ubuntu，root 执行）只需一条命令：

    curl -fsSL https://raw.githubusercontent.com/CinnieMochi/Mochi-Forward-Panel/main/install.sh -o /tmp/nfp-install.sh       && sudo bash /tmp/nfp-install.sh

脚本会先选择语言（中文 / English），然后进入交互式菜单：

    ╔══════════════════════════════════════════════════════╗
    ║        Mochi Forward Panel · 一键安装菜单           ║
    ╚══════════════════════════════════════════════════════╝
      当前状态: 未安装
      ──────────────────────────────────────────────────────
       1) 安装 / 更新面板（保留数据库与配置）
       2) 切换访问方式（域名 HTTPS ↔ IP+端口 HTTP）
       3) 卸载面板
       4) 查看运行状态与日志
       5) 退出
      ──────────────────────────────────────────────────────
    请输入选项 [1-5]:

| 菜单项 | 说明 |
|---|---|
| **1) 安装 / 更新面板** | 拉取 GitHub 最新 Release（校验 SHA-256 摘要），安装系统依赖、Python venv、systemd 服务（mochi-forward-panel 面板 + mochi-forward-ws WebSocket 桥）与 nftables 配置；全新安装会依次询问访问方式（1=域名+HTTPS / 2=IP+端口 HTTP）、域名/邮箱或端口、管理员用户名与密码（输入两次，不回显）；已安装则保留数据库、密钥与配置，仅更新程序（升级） |
| **2) 切换访问方式** | 在「域名 + Caddy 自动 HTTPS」与「IP + 端口 HTTP」之间切换，保留数据库与账号；HTTPS 模式自动配置 Caddy 并放行 80/443，HTTP 模式自动放行所选端口 |
| **3) 卸载面板** | 停止并移除两个 systemd 服务、Caddy 站点与日志、nftables 转发表及持久化配置、环境文件、程序目录；--purge 同时删除数据库、头像与安装备份（面板管理页给出的「面板卸载命令」即带 --uninstall --yes --purge，执行后无残留） |
| **4) 查看运行状态与日志** | 显示面板/WS 桥/Caddy/nftables 状态、当前访问方式、数据目录与最近日志 |
| **5) 退出** | 离开菜单 |

安装完成后会输出访问地址（https://你的域名 或 http://服务器IP:端口）、管理员用户名与查看日志的命令。管理员初始密码在安装时设置，随后写入环境文件供面板首次建号，建号后自动从环境文件删除。

### 环境要求与端口

- Debian 12/13 或 Ubuntu，root 权限，systemd，Python 3.11+（安装器自动创建 venv 并安装依赖）
- 面板机对外端口：**HTTPS 模式** 需开放 80/tcp（ACME 证书）与 443/tcp（面板 + 节点 WSS）；**HTTP 模式** 开放所选 HTTP 端口
- 面板内部：gunicorn 监听 127.0.0.1:8108，ws_agent 监听 127.0.0.1:8109，**不要**对外暴露
- 节点机：**不需要为 Agent 开放任何入站端口**，只需能出站访问面板 443/tcp（WSS）和 DNS；对外只需开放转发规则的业务端口（TCP/UDP），并放行宿主机防火墙 input 与 forward（forward 默认 drop 的机器需改为 accept，否则转发不通）

### 非交互 / 自动化安装（可选）

菜单模式适合手动部署；CI 或脚本部署可使用原有命令行参数：

    curl -fsSL https://raw.githubusercontent.com/CinnieMochi/Mochi-Forward-Panel/main/install.sh -o /tmp/nfp-install.sh       && sudo NFP_ADMIN_PASSWORD='YourStrongPassword' bash /tmp/nfp-install.sh            --non-interactive --access https --domain panel.example.com --email you@example.com --admin admin

    # 纯 IP + HTTP
    sudo NFP_ADMIN_PASSWORD='YourStrongPassword' bash /tmp/nfp-install.sh          --non-interactive --access http --port 8108 --admin admin

参数：--access https|http、--domain、--email、--port、--admin、--repo OWNER/REPO、--version TAG（默认 latest）、--lang zh|en、--non-interactive、--uninstall [--purge] [--keep-rules] [--yes]、-h/--help。

## 节点接入（一键安装Agent）

1. 管理员登录面板 → **管理 → 节点管理** → 右上角「接入设置」→ 填写节点名称 → 生成**一键安装命令**（每个节点独立随机 Token，库中只存 SHA-256；命令 10 分钟有效）
2. 在目标 VPS 的 root 终端执行该命令（自动优先 curl、缺失时回退 wget；有 sudo 用 sudo，否则直接 root 执行）
3. 安装脚本自动检测系统环境并分别适配：读取 /etc/os-release 记录发行版，识别 apt-get / dnf / yum / apk / pacman / zypper，探测虚拟化/容器（systemd-detect-virt）与初始化系统（systemd / OpenRC / SysV / 无 init），选择 Python 3.8+ 解释器（python3/3.13/3.12/3.11/3.10/3.9），按需自动安装 python3、nftables、ca-certificates、python3-websockets（或自动安装 pip 后 pip install websockets，Python 3.8 自动回退 websockets<14）；自动开启 net.ipv4.ip_forward 并写入 /etc/sysctl.d/99-mochi-agent-forward.conf；自动写 /etc/mochi-agent/platform.json 记录系统环境；按初始化系统分别部署 systemd 单元 / OpenRC 服务 / SysV init 脚本，无服务管理器时后台启动。检测/安装完成后才部署 Agent
4. Agent 连接 wss://面板/agent/ws（Authorization: Bearer <token>）并立即发送 heartbeat，面板数秒内显示节点在线；接入面板在节点上线后自动隐藏安装命令
5. 后续规则的新建/编辑/启停/删除只写数据库，经 WebSocket 0.5 秒内下发节点，Agent 用 nft -c -f 校验后单事务原子应用
6. Agent v1.0.3 运行时环境自适应：CPU/内存优先读取 cgroup v2（容器/LXC 得到容器自身口径，主机回退 /proc）、TCP/UDP 读取 /proc/net/nf_conntrack（不可读时上报 null，界面显示 — 而非假 0）、延迟探测支持 IPv4/IPv6 与域名多地址回退、兼容 Python 3.8+；nft 缺失/异常不再中断心跳与系统指标上报
7. 节点卡片「查看详情」与「编辑节点」之间提供 **Agent更新** 图标：点击弹出检测窗口，对比当前版本与面板内置最新 Agent 版本；有新版本且节点在线时可点击「确认更新」，面板经 WebSocket 下发 agent_update 指令，节点使用 systemd-run 或后台方式运行一键安装脚本完成升级并重连，面板自动轮询直到节点上报最新版本。旧版 Agent（v1.0.1/v1.0.2）不支持远程自动更新，需在节点上重新执行一次一键安装命令升级到 v1.0.3 后才能使用后续远程更新

### 一键卸载命令（节点管理 → 一键安装Agent 板块）

- **① 面板卸载命令**（在面板机 root 执行）：
      curl -fsSL https://raw.githubusercontent.com/CinnieMochi/Mochi-Forward-Panel/main/install.sh -o /tmp/nfp-install.sh && sudo bash /tmp/nfp-install.sh --uninstall --yes --purge
  停止并删除 mochi-forward-panel / mochi-forward-ws 服务与单元、Caddy 站点配置与日志、nftables 转发表与 /etc/nftables.d/port-forward.conf、/etc/sysctl.d/99-nft-forward.conf、环境文件、/opt/mochi-forward-panel、/var/lib/mochi-forward-panel 及安装过程中产生的备份文件
- **② 节点 Agent 卸载命令**（在节点机 root 执行，自包含、不依赖面板在线）：
      sudo bash -c 'systemctl disable --now mochi-agent 2>/dev/null || true; command -v rc-service >/dev/null 2>&1 && rc-service mochi-agent stop 2>/dev/null || true; rm -f /etc/systemd/system/mochi-agent.service /etc/init.d/mochi-agent /usr/local/sbin/mochi-agent.py /etc/nftables.d/port-forward.conf /etc/sysctl.d/99-mochi-agent-forward.conf /tmp/mochi-agent.sh /tmp/mochi-agent-update.sh /var/log/mochi-agent.log; rm -rf /etc/mochi-agent; rmdir /etc/nftables.d 2>/dev/null || true; if [ -f /run/mochi-agent.pid ]; then kill "$(cat /run/mochi-agent.pid)" 2>/dev/null || true; rm -f /run/mochi-agent.pid; fi; pkill -x mochi-agent 2>/dev/null || true; command -v rc-update >/dev/null 2>&1 && rc-update del mochi-agent >/dev/null 2>&1 || true; command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f mochi-agent remove >/dev/null 2>&1 || true; systemctl daemon-reload 2>/dev/null || true; systemctl reset-failed mochi-agent 2>/dev/null || true; nft delete table ip port_forward 2>/dev/null || true; echo mochi-agent-removed-deps-retained'
  停止并删除 mochi-agent 服务（systemd 单元 / OpenRC 服务 / SysV init 脚本）、进程、/usr/local/sbin/mochi-agent.py、/etc/mochi-agent/、/etc/nftables.d/port-forward.conf、/etc/sysctl.d/99-mochi-agent-forward.conf、nft 表 ip port_forward、pid/日志与临时文件；**保留 python3、nftables 等系统依赖包**，不执行 apt/dnf/apk 卸载，避免影响本机其他程序（/agent/uninstall.sh 接口同步更新为相同清理逻辑；面板中的命令复制按钮已修复 HTML 属性转义，复制内容完整）

### 节点 Agent 版本规则

- Agent 版本当前为 **agent-v1.0.4**（从 agent-v1.0.1 起）（top 进程名 mochi-agent；ps aux 完整命令行仍为 /usr/bin/python3 /usr/local/sbin/mochi-agent.py）
- **只有更新内容涉及 Agent 脚本时才递增 Agent 版本**；仅面板/界面/统计逻辑改动不改 Agent 版本
- 面板版本独立维护（当前 **v2.0.32**）

## 架构

    浏览器 ──HTTPS──▶ Caddy ──┬─▶ 127.0.0.1:8108  Flask 面板 (gunicorn: mochi-forward-panel)
                               └─ /agent/ws ─▶ 127.0.0.1:8109  ws_agent.py (mochi-forward-ws)
                                                          ▲
    节点机 mochi-agent (agent-v1.0.4) ── WSS 443 (Bearer token) ┘
       · 每秒 report：规则延迟探测、nft 计数、连接数、系统指标
       · 每 10 秒 heartbeat：hostname、公网地址、Agent 版本、内核/负载等
       · 收到 rules 帧 → nft -c -f 校验 → 单事务原子应用

- 节点与面板只走一条 WSS 长连接；断线指数退避 1s→30s 自动重连；重连后 ws_agent 立即下发全量规则
- 节点整机重启后：systemd enabled 自启 Agent，若内核 nft 表尚未恢复则强制重新应用规则（无需人工干预）
- /api/agent/* 公网由 Caddy 直接 404，Flask 只允许回环访问（ws_agent 内部调用）
- HTML 与 JSON/API 响应均 Cache-Control: no-store

## 功能与数据口径

### 菜单与权限范围（重要）

| 目录 | 范围 |
|---|---|
| **转发**（概览、转发规则、可用节点）、**监控**（带宽记录、流量统计、实时连接）、**资产**（我的流量包）、**账户**（个人中心、操作审计） | 仅显示**当前登录用户自己的规则与数据**（管理员也一样，包括「上一整点下行/上行」、今日流量、本期流量等） |
| **管理**（全站概览、用户策略、全站转发、全站审计、节点管理） | 仅管理员可见，显示**全站所有用户**数据（普通用户访问全部 403） |
| **例外：可用节点（/nodes）** | 唯一显示全站数据的非管理页面：展示所有节点，以及每个节点下**所有用户规则**的活跃连接、上下行速率、永久累计 |

### 流量与统计口径

- **计费倍率**：节点管理里配置的「流量倍率」（nodes.multiplier，0.01–100，默认 1.0）。Agent 上报时按 round(增量 × 节点倍率) 计入 rule_totals、traffic_buckets 的 inbound_bytes/outbound_bytes、node_rule_daily 与 node_traffic_totals；同时把未乘倍率的原始增量写入 traffic_buckets.raw_inbound_bytes / raw_outbound_bytes。倍率变更只影响变更后的新增流量，历史已入库字节不追溯重算
- **所有流量类数据按倍率计费**：用户扣量、本期已用、可用/剩余、流量包消耗、累计已用、今日流量/今日累计、近 24 小时/7 天/30 天流量、全站累计流量、用户累计流量分布、流量统计页所有卡片/图表/表格（个人与全站）、规则累计上下行、节点永久累计，均使用乘过倍率的计费字节，个人与全站口径一致
- **流量扣除 / 配额**：monthly_usage = 本计费周期内 traffic_buckets 的 inbound + outbound（与「流量统计」表格同源同口径）；usage ≥ 配额 + 本周期有效流量包 时 2 秒内自动暂停该用户在所有节点上的规则转发；流量包到期自动失效不再计入，续期/删除后自动恢复
- **带宽记录无倍率真实展示**：带宽记录页的历史图表/表格（24 小时 5 分钟桶、7 天小时桶、30/60 天日桶）、实时下行/上行指标与实时曲线、全站带宽记录与全站概览 rx/tx、节点管理/可用节点卡片实时 ↑/↓ 速率、节点详情网卡接收/发送、可用节点顶部实时吞吐，全部使用未乘倍率的原始字节/速率；仅归档带宽用 raw_inbound_bytes / raw_outbound_bytes（旧数据迁移时按当前节点倍率反推原始值，无法确知的旧数据保留原值）
- **实时连接不受倍率影响**：TCP/UDP 连接数、活跃规则 Top 5、连接明细始终是实际连接个数
- **今日流量**：按面板时区（默认 Asia/Shanghai，UTC+8）的 00:00–24:00 统计（内部换算为 UTC 区间查询 buckets）
- **上一整点下行/上行**：上一个完整整点小时（[当前整点−1h, 当前整点)）的 buckets 计费字节；个人页面只统计本人，scope=all 全站页才统计全站
- **节点永久累计**：node_traffic_totals(node_id, inbound_bytes[下行], outbound_bytes[上行])，每次 Agent 上报累加计费字节；**不随规则新增/删除、规则改归属用户或端口、流量周期重置、跨天跨月而重置**，只有删除节点时清除。可用节点与节点管理的「↑ 上行累计 / ↓ 下行累计」分别显示两个方向的永久累计，并每秒实时刷新
- **可用节点顶部「实时吞吐」**：各可见节点整机网卡 net_tx_bps + net_rx_bps 之和（整机口径，包含 SSH/其他服务流量，非仅转发规则）；卡片上的 ↑ 上行 / ↓ 下行 实时速率才是规则级 nft 计数
- **实时上报**：规则延迟（节点对目标 IP:端口 TCP connect，1 秒）、连接数（conntrack，1 秒）、系统指标（CPU/内存/硬盘/负载/网卡/在线时长，1 秒）、节点管理详情弹窗（磁盘、在线时长、内核、Agent 版本、网卡接收/发送、主机名、上报地址、状态与最近心跳）每秒随 /api/admin/nodes_live 实时刷新
- **历史归档**：traffic_buckets 5 分钟桶保留 60 天；实时/24h/7d/30d/60d 图表与明细

### 限制说明

| 限制 | 状态 |
|---|---|
| 规则数量上限 max_rules | 有效（新建时校验拒绝） |
| 单条规则上下行带宽限制（inbound/outbound_limit_mbps） | 有效：渲染进节点 nftables（limit rate over N kbytes/second drop）并随 WS 下发 |
| users.max_connections / nodes.max_connections / 节点 rate_limit_mbps | 当前为策略与展示字段，尚未在 nftables/Agent 中强制执行 |

## 登录、记住我与主题

- 登录页提供「**记住我（7 天内免登录）**」勾选：
  - 不勾选：浏览器会话 Cookie（无 Expires），关闭浏览器后再次访问需要重新登录
  - 勾选：会话 Cookie 有效期 **7 天**（PERMANENT_SESSION_LIFETIME=7 天，不自动续期），期间重新打开浏览器无需登录
  - Cookie 始终 HttpOnly + SameSite=Lax（HTTPS 模式自动 Secure）
- 深色/浅色主题保存在 localStorage.mochi-theme，页面加载前同步设置，登录页同样适配深色主题（退出登录不会闪白）
- 登录失败限流（默认 10 分钟 20 次）、会话版本 session_version 在改密/禁用后使旧会话立即失效

## 安全设计

- 所有管理路由与 /api/admin/* 均 @admin_required，普通用户 403；普通用户只能操作自己的规则/流量包/资料
- 所有 POST 路由强制 CSRF 校验
- 节点 Token：secrets.token_urlsafe(32) 随机生成、库中仅存 SHA-256 摘要、安装授权 10 分钟过期、握手用 Authorization: Bearer 不放 URL；ws_agent 对每条连接独立鉴权
- 节点规则只写数据库并经 WS 下发，不触碰面板机本机 nftables/防火墙
- 自更新只从 GitHub Release 拉取并校验 SHA-256 摘要
- 无后门/无外部上报：除 GitHub Release 版本查询外，面板不向第三方发送数据；运行命令仅用于本机 nftables/systemd/自更新

## 目录与运维

    app.py            Flask 应用：路由、鉴权、规则/节点/用户/流量包/审计、内嵌 Agent 安装脚本
    ws_agent.py       WebSocket 桥（mochi-forward-ws 服务）：鉴权、规则下发、report/heartbeat 转发
    nft_manager.py    nftables 渲染与校验
    monitoring.py     流量/系统监控
    install.sh        一键安装器（交互式菜单 / 非交互模式）
    deploy/           systemd 单元（panel / ws）、gunicorn 配置（进程名 mochi-forward-panel）、启动脚本
    templates/ static/ tests/（93 项单测）

- 安装目录 /opt/mochi-forward-panel（升级前自动备份到 .backup-时间戳）
- 数据目录 /var/lib/mochi-forward-panel（panel.db 与头像）
- 环境文件 /etc/mochi-forward-panel.env（权限 0600）
- 服务：systemctl status mochi-forward-panel mochi-forward-ws caddy
- 日志：journalctl -u mochi-forward-panel -u mochi-forward-ws -f
- 节点 Agent：systemctl status mochi-agent、journalctl -u mochi-agent -f

### 常见问题

- **节点一直 pending/离线**：确认节点机能出站访问面板 443（curl -I https://面板/healthz），重新在面板生成一键安装命令并在节点 root 执行；查看 journalctl -u mochi-agent -n 50
- **节点在线但转发不通**：检查节点云安全组是否放行规则端口、宿主机防火墙 inet filter 的 forward 链策略是否为 accept（默认 drop 会丢弃转发流量）
- **目标地址**：仅支持 IPv4 地址或能解析出 A 记录的域名（双栈 DDNS 自动取 A 记录）；纯 IPv6 目标当前不支持
- **进程名**：节点 Agent 在 top 中显示 mochi-agent；面板 gunicorn 主/worker 的 comm 为 mochi-forward-p（内核 comm 上限 15 字节），完整名 mochi-forward-panel 可通过 top -c / ps -eo comm,args 查看；ws_agent 为 mochi-forward-ws（comm mochi-forward-w）

## 版本记录

- **v2.0.32**：降低面板机与节点机连接残留（保持全部探测/上报/页面刷新频率不变）——ws_agent 调用面板内部 API 改走 gunicorn 本机 Unix 域套接字（/opt/mochi-forward-panel/run/internal.sock，目录 0700、umask 077，仅本机可访问，失败自动回退 127.0.0.1:8108），不再为每次内部请求产生回环 TCP TIME-WAIT；面板可观测线程只探测本机规则（node_id=0）目标，远端规则延迟继续由节点 Agent 每秒上报，移除无用途的面板外网探测；Agent v1.0.4 的延迟探测握手后以 SO_LINGER RST 关闭（仍为每规则每秒 1 次，延迟值不变），节点 socket 不再残留 TIME-WAIT，conntrack 探测条目由 120s TIME_WAIT 变为约 10s CLOSE；修复转发规则新增/修改/删除/启停完成后跳回概览页的问题，改为按隐藏 next 字段或同源 Referer 安全返回当前规则页面（校验为站内路径，杜绝开放重定向），并核对其余页面操作均停留在本页
- **v2.0.31**：修复节点管理排序模式下排序工具栏与节点卡片网格左右不对齐的问题——.node-sort-toolbar 原先的 margin:0 0 12px 覆盖了 .shell > * 的水平 auto 居中，导致工具栏贴到内容区左侧而卡片网格居中（宽屏偏差可达数百像素）；改为 margin:0 auto 12px，与节点卡片网格及页面其余面板保持相同的 max-width:1432px 与自动居中，桌面/平板/手机断点左右边缘完全一致
- **v2.0.30**：节点管理支持自定义节点卡片展示顺序（nodes.sort_order）：页头「调整顺序」进入排序模式，可拖拽卡片手柄或使用 ↑/↓ 按钮调整，保存后生效/取消可还原；新增 POST /admin/nodes/reorder（admin + CSRF + 完整性校验 + node_reorder 审计）；节点管理、可用节点、全站概览节点表、节点下拉与实时接口统一按 sort_order,id 排序；新节点自动追加到末尾；旧节点启动时按原 id 顺序回填 sort_order
- **v2.0.29**：节点管理卡片 TCP/UDP 指标在 Agent 上报环境不支持（null）时初始渲染显示 — 而非 None，与实时轮询的 — 展示保持一致
- **v2.0.28**：Agent 安装/运行时多环境适配——安装脚本识别 os-release/包管理器/虚拟化/init（systemd、OpenRC、SysV、无 init），Python 3.8+ 版本选择与 pip websockets<14 回退，写 platform.json；Agent v1.0.3 支持 cgroup v2 CPU/内存口径、conntrack 不可读上报 null、IPv4/IPv6+域名延迟探测、Python 3.8 兼容（run_in_executor）；节点管理新增「Agent更新」图标与检测/确认更新弹窗，后端新增 /admin/nodes/<id>/agent-check 与 /admin/nodes/<id>/agent-update（admin+CSRF+在线校验+审计），经 ws_agent 下发 agent_update，节点通过 systemd-run/后台执行一键安装脚本自更新，心跳上报新版本后自动完成；修复节点 Agent 卸载命令 data-copy 属性未转义导致复制按钮文本泄漏/复制截断的 HTML 转义 bug（改为 Jinja 变量自动转义）
- **v2.0.27**：节点一键安装Agent真正一键化——自动识别包管理器并补齐 python3 / nftables / python3-websockets（或 pip 安装）/ ca-certificates、自动开启 ip_forward 并写入 sysctl、自动检测 systemd（无 systemd 回退后台启动）、安装命令支持 curl/wget 与 sudo 回退；Agent 升级 agent-v1.0.2（nft 缺失/异常不再中断心跳与系统指标上报，receiver/report 异常容错）；节点 Agent 卸载保留 python3/nftables 等依赖，仅清理服务/进程/程序/配置/转发规则/nft 表/sysctl/pid/日志；流量统计与计费字段继续按节点倍率计算（个人与全站一致）；traffic_buckets 新增 raw_inbound_bytes/raw_outbound_bytes，带宽记录（历史图表/表格、实时带宽、网卡收发、节点实时速率）全部改为无倍率真实值，带宽与流量统计彻底分离
- **v2.0.26**：全站概览与管理分析页全量实时化与全站口径修正——修复 base.html 侧栏与页面模板变量 kind 冲突导致管理端全站分析页（带宽记录/流量统计/实时连接）渲染为空种类、指标卡与历史图表错误的问题；修复历史图表接口 URL 拼接错误（原以 ?scope=all?kind=... 方式拼接，导致管理员访问时退回个人数据且带宽 24 小时误用小时桶）；全站带宽 24 小时恢复与个人一致的 5 分钟桶（interval 300 秒）；近 24 小时 / 7 天 / 30 天流量、全站累计流量、用户累计流量分布（含真实占比与「其他用户」聚合）每秒实时刷新；实时连接「活跃规则 Top 5」每秒重新排序刷新；用户表「累计流量」改为实时；历史图表/表格每 3 秒自动刷新并保留分页；新增 traffic_buckets(bucket_at) 索引
- **v2.0.25**：可用节点「规则限制」仅显示当前登录用户自己的最多规则数且不带单位（纯数字，不限时显示不限）；节点管理右上角原「接入设置」改为视图切换按钮——处于一键安装Agent 时红色显示「切换至卸载」，处于一键卸载命令 时蓝色显示「切换至安装」，卸载视图隐藏接入设置；两个视图共用同一标题样式与图标位（安装为地球图标、卸载为垃圾桶图标），排版与底部说明统一
- **v2.0.24**：概览页「可用流量合计 / 当前周期剩余 / 已叠加流量包 / 累计已用」、周期环百分比与本期剩余/总额、规则用量（条数/进度/还可创建）改为每秒随 /api/overview 实时刷新；可用节点「端口限制」改为「规则限制」显示当前用户策略中的最多规则数；「我的流量包」与概览流量包卡片实时刷新已用/剩余/状态；节点管理「一键安装Agent」板块新增两条一键卸载命令（① 面板卸载：--uninstall --yes --purge 清理服务/Caddy/nft/环境文件/数据/备份；② 节点 Agent 卸载：自包含内联命令，不依赖面板，清除服务/程序/配置/nft 表/临时文件）；/agent/uninstall.sh 同步增强清理 /etc/nftables.d/port-forward.conf 等残留
- **v2.0.23**：全面修复实时数据残留/过期显示——删除规则立即清理 node_rule_stats / node_rule_daily；规则暂停时清零实时连接/速率/延迟并退出统计；节点离线（心跳超过 30 秒）或规则统计过期（超过 10 秒未上报）时，所有实时字段（连接数、上下行速率、延迟、CPU/内存/硬盘/负载/网卡/在线时长）不再显示上次旧值，统一显示为 0 或「—」；覆盖可用节点、节点管理（卡片与详情弹窗）、转发规则（个人/全站）、实时连接（个人/全站）、全站概览与用户连接数；累计用量、永久节点累计、今日/本期流量等历史计费数据不受影响
- **v2.0.22**：登录页适配深色主题（修复退出/回到登录页时闪白变色）；登录新增「记住我」——不勾选为浏览器会话 Cookie，勾选保持 7 天；节点管理「节点详情」磁盘/在线时长/Agent 版本/网卡接收/发送/主机名/上报地址/状态与最近心跳每秒实时刷新并修复 Agent 版本不显示；Agent 版本更名为 agent-v1.0.1（仅 Agent 改动才递增）；重做 GitHub 一键安装为完全交互式菜单（安装/更新、切换访问方式、卸载、查看状态、退出），补齐 mochi-forward-ws 服务与 websockets 依赖，重写 README
- **v2.0.21**：可用节点页改为全站数据（唯一非管理页显示全站）；新增 node_traffic_totals 永久分方向节点累计表，可用节点/节点管理上下行累计分开显示并每秒实时刷新
- **v2.0.20**：修复管理员个人页面「上一整点」误统计全站（仅 scope=all 全站页统计全站）
- **v2.0.19**：修复「今日流量」按 UTC+8 当地日界（换算 UTC 区间）统计
- **v2.0.18**：接入面板标题改为「一键安装Agent」
- **v2.0.17**：修复节点整机重启后规则未自动恢复（state 记录的 sha 相同但内核 nft 表缺失时强制重放）
- **v2.0.16**：面板进程改名（gunicorn → mochi-forward-panel，ws_agent → mochi-forward-ws）
- **v2.0.15**：节点 Agent 进程名改为 mochi-agent
- **v2.0.14 / v2.0.12**：修复节点流量计入 buckets 与今日流量重复计算
- 更早版本：v2.0.0–v2.0.13（现代 UI、WebSocket 长连接、全站实时监控、多节点、移动端适配等）
