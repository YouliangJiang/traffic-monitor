# traffic-monitor

English: [README.en.md](README.en.md)

用 Telegram 看主机流量和基本状态。Python 3.9+ 标准库 + systemd，不需要 pip、额外 RPM 或 Docker。

一个 Telegram bot token 同一时间只能有一个进程做 `getUpdates`。因此默认是一台 **hub** 收机器人消息，其他机器跑 **agent**，主动向 hub 上报。

机器相关的值不要写进 git：

| 位置 | 用途 |
|---|---|
| `/etc/traffic-monitor.env`（权限 `0600`） | 每台服务器上的 token、节点名、额度、网卡 |
| `deploy.local`（由 `deploy.local.example` 复制，已 gitignore） | 你本机 SSH 别名、可选的 hub 地址。尽量写 SSH alias，不要写公网 IP |
| `/var/lib/traffic-monitor/inventory.json` | 节点额度、可选服务探活。只存在 hub 本机，不要提交 |

点 bot 消息下面的按钮即可，不必手打节点名。
点消息里的「中文」/「English」可切换 bot 语言；选择会写到 `/var/lib/traffic-monitor/ui.json`，优先于环境变量 `UI_LANG`。


## 流量怎么计

- 读内核 `/proc/net/dev` 指定网卡（默认 `eth0`）的收/发字节，入站和出站原始计数都会记录。
- 计费口径按节点配置：默认 `both`（入站+出站）；对于仅按出流量计费的云主机（如 GCP），可设为 `out`（仅出站），此时月额度占比、80% 告警、90% 自动断流以及总览用量均仅按出站字节计算，详情页仍同时展示入站、出站与原始合计。
- 差值按带微秒时间戳的采样区间记入 SQLite；跨周期边界按区间时长分摊，整数分摊保证总字节不丢失。数据库路径为 `/var/lib/traffic-monitor/traffic.sqlite3`。只填重置日时，时刻按 `00:00:00`。监控进程短时间挂了但机器没重启，内核计数还在，下次采样会补上。
- 账单周期用这台机器的系统时区（`timedatectl`）。重置时刻由 `BILLING_RESET_DAY` + 可选的 `BILLING_RESET_TIME`（时:分:秒，没写的分和秒为 0，只写日期则 `00:00:00`）决定。额度按 **十进制**（`2T` = 2×10¹² 字节），与多数云厂商口径一致。
- 第一次安装时会留下开机快照 `bootstrap.json`，用来补上「装监控之前、自本次开机以来」的计数。

这是预警账，不是云账单对账单。重启前最后一次采样到关机之间会丢掉一小段；hypervisor 计费和本机网卡也会有正常偏差。


## 套餐将尽时自动断流

**前置条件：** 该节点同时配置了月额度（`MONTHLY_CAP_BYTES` 非 0）和重置时刻。无限流量不会切。不需要再配端口或业务名单。

- 用量到套餐的 **80%**：Telegram 告警。
- 用量到 **90%**：本机 nftables 切断公网业务（留 10% 缓冲），直到重置时刻再自动恢复。`/add` 如果没写重置时刻，只记账，不断流。
- 用量按一条时间线入账。重置可以不是 0 点。重置日当天、时刻之前的流量算上一周期。
- 保留 SSH、本监控（agent↔hub、hub 的 Telegram）、DNS/NTP/DHCP、链路本地 `169.254.0.0/16`（云厂商元数据/监控组件）、私网 RFC1918、`tailscale0`，以及 `tailscaled` 自己的隧道外层流量。其它公网出入站默认丢掉。
- 断流由独立的 root 助手 `traffic-cut.service` 执行，监控进程本身没有改防火墙的权限。另有每分钟一次的 `traffic-cut.timer`：监控进程停了，过了重置时刻也会把规则撤掉；断流期间 Telegram 地址变了会重套规则。
- 这不是云账单对账：入站 DDoS 仍按厂商口径计；本机只保证不再把大包打回公网。

重置可写到秒，例如 `/reset node 27T08:00:00` 或安装时 `--reset 27T08:00:00`。只写日期则当天 0 点；只写小时则分钟和秒为 0。时间按该机器的系统时区。

## 角色

**Hub**（第一台，也监控自己）

- `traffic-hub`：库存、心跳、本机采样（约每 20 秒）
- `traffic-bot`：Telegram 长轮询，只响应配置里的 `TELEGRAM_CHAT_ID`
- `traffic-monitor.timer`：每日摘要（新加坡时间每日 00:00）

**Agent**（更多机器）

- `traffic-agent`：本机记账，出站连 hub，并执行测速 / 网卡采样任务
- 不必对公网再开业务端口

不要在两台机器上同时跑 bot。

Hub 对 agent 只提供 **HTTPS**（TLS 1.2+，自签证书）。防火墙放行 **入站 TCP 8788**，不是 UDP，也不是 7 层。证书和私钥在 hub 的 `/var/lib/traffic-monitor/hub.{crt,key}`；部署 agent 时由脚本从 hub 拷走 `hub.crt` 做校验。每个 Agent 使用独立 Bearer 凭证；管理 API 只接受 ADMIN_TOKEN。

Hub 的 `8788` **只在有 agent 要加入时**才需要对那些机器开放。只有一台机器时，bot 走本机 `https://127.0.0.1:8788`，不必对公网放行。若要放行，尽量限制来源 IP。

## 安装

目标机需要：root 或免密 sudo、systemd、`python3`。

在你用来部署的电脑上：

```bash
cp deploy.local.example deploy.local
# 编辑 SSH_TARGET 等；token 也可以只写在目标机的 /etc/traffic-monitor.env
```

第一台（hub）：

```bash
./deploy-remote.sh --name my-node --cap 2T --reset 27
```

再加机器（agent）。`HUB_URL` 写 agent **实际能访问到的** hub 地址，不要把该地址提交进仓库：

```bash
./deploy-remote.sh --role agent \
  --hub https://HUB_HOST:8788 \
  --name hk --cap 2T --reset 1 \
  user@hk-host
```

设置 `HUB_HOST` 后，部署脚本会在 Hub 上登记该节点，并通过私有 SSH 管道取得独立凭证和证书。已登记节点的额度与停用状态会保留。管理凭证不下发到 Agent。

额度：`500G`、`1T`、`2T`、`unlimited`。网卡不是 `eth0` 时加 `--iface`。

## Telegram

先在客户端向 bot 发一条消息，再把 `TELEGRAM_CHAT_ID` 配上。之后以消息下面的按钮为主。

| 命令 / 按钮 | 作用 |
|---|---|
| `/all` 或「机群总览」 | 全部汇总 |
| `/nodes` | 覆盖列表 |
| `/go 名字` 或点机器名 | 一台详情 |
| `/traffic` `/today` `/cpu` `/mem` `/disk` `/uptime` | 可加名字或 `all` |
| `/svc 名字 nginx 80,443` | 可选：在该机探测这些 TCP 端口；不配则详情里不显示 |
| `/svc 名字 nginx off` | 去掉该服务 |
| `/security [名字或 all] [1h\|24h\|7d]` / `/alerts` /「安全」 | 近期高危探测信号、可疑异常、发生时间与证据 |
| 「网速」或 `/net 名字` | 读网卡当前吞吐约 3 秒，**不打流** |
| 「测速」或 `/bw 名字 [秒]` | 对 Cloudflare 下载/上传，测公网带宽 |
| 「延迟」或 `/rtt 名字` | 这台机器 ping 欧洲、美国、中国、东南亚的固定地址 |
| `/add 名字 cap=2T reset=27` | 纳入覆盖；`reset=27T08:00:00` 可到秒，仅出站计费加 `bill=out` |
| `/cap 名字 500G` | 改额度（可附 `out`/`both`）；有额度+重置则 90% 断流 |
| `/spike [名字 10G 30G\|off]` | 短窗口（10 分钟 / 1 小时）流量突增告警（仅告警，不触发断流） |
| `/bill 名字 out\|both` | 切换计费口径：`out`（仅出站）或 `both`（入+出） |
| `/reset 名字 27` | 改本机时区的重置时刻 |
| `/off` `/on` | 停用 / 重新启用（仍留在名单里） |
| `/kick 名字` | 踢出，需再 `/add` 才会回来 |
| 「中文」/「English」或 `/lang zh` `/lang en` | 切换 bot 语言 |

「网速」看的是网卡正在走的流量；「测速」才会主动打流。两者不是一回事。
「延迟」是这台机器到欧洲、美国、中国、东南亚的 ping。地址是固定的，不会就近落到本地。

## 可选服务探活

这是扩展项，**不配就不显示按钮**。Nginx 或别的进程都可以，只是「在那台机器上探测一组 TCP 端口是否在听」。

用 Telegram 配（写进 hub 的 `inventory.json`，不进 git）：

```
/svc NODE nginx 80,443 proc=nginx
/svc NODE nginx off
/svc NODE off
```

- `NODE` 是节点名；服务名自定，小写字母、数字、短横线。
- 端口任意，逗号分隔。探测的是目标机本机 `127.0.0.1` / `::1`，所以只监听 localhost 的服务也能盯。
- `proc=` 可选，用来读进程 RSS；省略则默认等于服务名。
- 每台最多 4 个服务。再加一种服务再发一条 `/svc` 即可。


## 安全扩展

独立采集线程将 JSONL 游标和待上报事件持久化在 `security-outbox.sqlite3`，
Hub 用 `security-events.sqlite3` 按节点与事件 ID 去重，保存 30 天。
每个 Agent 仅可用自己的凭证上报自己的安全事件。未确认事件保持在最多 4096 条的
发送队列，满队列时停止推进文件游标；应在日志轮转删除前恢复连接。
重启和网络故障不会清除队列；通知失败持久化重试，Telegram 回应不确定时可能重复。
首次读取的历史事件只纳入统计，不重发即时告警。
上报时间戳统一到 UTC 秒级 RFC3339，旧日志的纳秒格式仍可读取，事件 ID 保留原始唯一性。

高危事件由 Hub 即时通知。安全总览默认显示近 24 小时的风险结论，支持近 1 小时
和 7 天；按事件实际发生时间汇总全部记录，优先展示高危、再展示可疑异常，
普通首包观测不计入风险数量。详情说明节点、端口、时间、来源 IP、关联连接数、
行为依据与建议处理。监测中断时标明结论不完整；内存与抓包指标在「监测详情」。
日报仍由同一 bot 于每天 **00:00 Asia/Singapore** 发送，汇总前一个新加坡自然日
实际发生的信号。回填保留原发生时间；午夜后才收到的前一天事件可在历史窗口查询。
`python3 hub.py --daily-preview` 只预览，不发送。失败日报每 5 分钟重试，已成功日期
写入 `daily-sent.json`。

来源归属由独立 `ip_data.py`（本地数据）和 `ip_enrichment.py`（后台缓存／DNS）处理。
Hub 的 `traffic-ipdata.timer` 每天新加坡时间 04:00 检查 DB-IP Lite 国家与 ASN 库，
供应方按月发布；流式导入 SQLite、校验后原子替换，失败保留旧库。运行时只读区间索引，
数据库缓存 1 MiB，不引入 pip 依赖。首次部署可运行 `systemctl start traffic-ipdata.service`。
数据位于 `/var/lib/traffic-monitor-ipdata/geo.sqlite3`，版本更新自动使 IP 缓存刷新。
每次成功发布保留一个 `geo.previous.sqlite3`，更新失败不替换当前库；不会降级到更早版本。
`status.json` 记录最近检查、成功时间、当前/上一版月份及失败类型，更新有文件锁防止并发。
每天检查同时清理超过 48 小时的异常退出临时下载，只保留当前版和上一版数据库。

安全历史按 30 天滚动：`traffic-maintenance.timer` 每天新加坡时间 03:00 独立清理
汇总事件、过期上报队列、旧读取游标、闲置 IP 缓存和集成迁移备份，即使没有新事件也执行。
事件按实际发生时间保留，迟到的旧记录不会再延长保存期。最近一次结果写入
`/var/lib/traffic-monitor/maintenance-status.json`；过期队列计数保存在 `retention_expired`。
SQLite 回收达到 8 MiB 且占数据库 20% 的空闲页时，会在磁盘空间足够的情况下压缩数据库。
流量计费账本仍保留原有 400 天历史策略。

本项目的运行日志使用独立 `traffic-security` journal namespace，
最长保留 30 天、单文件每天或到 8 MiB 轮转、每台总量上限 256 MiB；繁忙时容量限制可能提前淘汰旧运行日志。
每日清理会强制轮转并回收超过 30 天的 journal，配置只作用于此 namespace。
配置路径为 `/etc/systemd/journald@traffic-security.conf`，要求 systemd 249+。
查看运行日志、清理状态与地理库状态：

```bash
sudo journalctl --namespace=traffic-security -u traffic-hub.service -n 50
systemctl list-timers traffic-ipdata.timer traffic-maintenance.timer
sudo cat /var/lib/traffic-monitor-ipdata/status.json
sudo cat /var/lib/traffic-monitor/maintenance-status.json
```

国家显示名称、云／托管网络推测规则和扫描域名在独立 `data/ip-rules.json`，
运行时优先读取数据目录的 `rules.json`。公开 Censys 扫描网段由更新任务定期同步；
域名归属必须通过 PTR 与正向 DNS 校验才推测为相应扫描节点。识别不会降低原风险等级。
默认不调用在线地理 API；`IP_CONTEXT_ONLINE=1` 可启用本地库缺失时的 HTTPS 补充查询。
位置与网络归属属于数据库／DNS推测，不确认实际操作者；报告保留 DB-IP 数据来源链接。

## `/etc/traffic-monitor.env`

对照 `traffic-monitor.env.example`。不要把填好的文件提交到 git。

| 变量 | 含义 |
|---|---|
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | Hub 必填 |
| `ADMIN_TOKEN` | Hub/Bot 管理凭证，Agent 不持有 |
| `AGENT_TOKEN` | 每个 Agent 独立的上报凭证，只能代表自己的节点 |
| `AGENT_AUTH_FILE` | Hub 节点凭证表，默认 `/etc/traffic-monitor-agents.json`（root:trafficmon，0640） |
| `ROLE` | `hub` 或 `agent` |
| `NODE_NAME` | 节点名，`[a-z][a-z0-9-]{0,31}` |
| `TRAFFIC_IFACE` | 记账网卡 |
| `HOST_LABEL` | Telegram 里显示的名字；空则用 `NODE_NAME`，再退回主机名 |
| `BILLING_RESET_DAY` | 本机时区的月重置日（1–31） |
| `BILLING_RESET_TIME` | 当天本机时:分:秒，缺省为 0 |
| `BILLING_MODE` | 计费口径：`both`（入+出，默认）或 `out`（仅出站） |
| `MONTHLY_CAP_BYTES` | 额度字节数；`0` 表示不限额，也不会断流 |
| `SECURITY_PROVIDER` | 配置本机安全事件来源；留空关闭本机事件读取 |
| `SECURITY_EVENT_LOG` / `SECURITY_STATUS_FILE` | 本机 JSONL 和原子状态快照路径 |
| `HUB_BIND` / `HUB_PORT` | Hub 监听 |
| `HUB_URL` | Bot 连本机 hub，一般 `https://127.0.0.1:8788` |
| `FLEET_HUB_URL` | Agent 连 hub（`https://...`） |
| `FLEET_PUBLIC_URL` | 可选，给提示用的对外地址；不需要就留空 |
| `HUB_CA` | 校验 hub 的证书，默认 `/var/lib/traffic-monitor/hub.crt` |
| `UI_LANG` | bot 默认语言，`zh` 或 `en`。Telegram 按钮可覆盖，写入 `ui.json` |

## systemd 内存上限

| unit | MemoryMax | 说明 |
|---|---|---|
| `traffic-hub` | 96M | 仅 hub |
| `traffic-bot` | 56M | 仅 hub |
| `traffic-agent` | 96M | 仅 agent |
| `traffic-monitor.timer` | 48M oneshot | 日报 |
| `traffic-cut` | 32M oneshot | 套餐断流（root，nft） |
| `traffic-ipdata` | 64M oneshot | 地理库流式更新，只在 Hub 启用 |
| `traffic-maintenance` | 48M oneshot | 每日安全历史清理 |
| `systemd-journald@traffic-security` | 64M | 两个项目共用，通常远低于上限 |

状态目录：`/var/lib/traffic-monitor`。代码安装到 `/opt/traffic-monitor`。

## 升级与回滚

代码安装到 `/opt/traffic-monitor-releases/<版本>`，`/opt/traffic-monitor` 原子切换到新版本。部署前保存代码、配置和 unit 备份到 `/var/backups/traffic-monitor`；服务或记账就绪检查失败时，脚本自动恢复备份。旧 `traffic.json` 首次启动时事务性迁移到 SQLite，原文件保留；迁移失败会阻止采样，不会清空用量。

root 断流助手只写 `/var/lib/traffic-monitor-cut/applied.json`，应用只写自己的请求文件。助手每分钟核对实际 nftables 表和规则摘要；重启、规则丢失或规则改变都会重新应用。规则更新采用单个原子 nft 事务，失败时保留原规则。

采集、通知和测量分别运行；`/healthz` 在采集线程停止或超过 90 秒未成功采集时返回 503。Agent 断网或运行测量任务不阻塞本地采集。任务具有持久化租约、接收确认和结果去重；已经开始的测速在进程中断后报告失败，不重复打流。

旧分钟账本的历史精度仍为分钟，新采样区间跨边界使用均匀分摊估计；到秒的重置不会再把整个分钟排除，但这仍不是云账单对账。

## 验证

```bash
python3 -m unittest discover -s tests -v
bash -n install-host.sh deploy-remote.sh
python3 tests/benchmark_ledger.py .
```

Linux 上的 nftables 实测必须在独立网络命名空间运行：`sudo unshare --net python3 tests/native_nft.py .`。脚本会拒绝在主机网络命名空间中运行。GitHub Actions 检查 Python 3.9 和 3.12。
# 可选 SSH / STUN-TURN 安全事件

接收 XrayHoneypot 0.8 的可选主机模块事件，包括未识别凭据的 SSH 成功登录、
已知密钥的新来源、观察/持久化故障、TURN 新来源分配、持续 Binding 流量及拒绝异常。
该能力不会启用节点上的服务，也不会修改防火墙或业务配置；传感器模块须逐机显式开启。

升级顺序为 Hub → 目标 agent → 目标传感器。事件类型、元数据和状态均有字段/类型/体积
白名单；旧传感器和旧 TLS/REALITY 事件继续兼容。状态、SQLite outbox、Hub 确认与持久
通知重试沿用现有链路；确定性 event_id 使传感器重启/重读不会重复入库。

高危仍即时通知，中危默认仅进入汇总。可在 **Hub** 环境文件按需配置：

```text
SECURITY_NOTIFY_MEDIUM_KINDS=ssh_success_new_source,turn_allocation_new_source
```

只可选择已识别的主机事件类型；普通 TLS/SNI 中危不受此项影响，历史回填永不即时通知。
两端策略均保持事件证据边界：成功响应不等于已证明越权，源 IP 不等于已验证操作者，
未解决 401/438 不等于密码错误；已观察但未确认的 TURN 来源不自动变成授权身份。
新文案在即时通知、详情、汇总与诊断中区分主机事件，不把 SSH 登录描述成 REALITY 探针。

部署前运行 `python3 -m unittest discover -s tests`。测试只使用文档地址、临时日志和数据库，
不发送生产 Telegram 消息，不产生真实 SSH 登录或 TURN 分配。
