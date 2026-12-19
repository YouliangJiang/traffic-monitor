# traffic-monitor

中文: [README.md](README.md)

Watch host traffic and basic health over Telegram. Python 3.9+ stdlib + systemd. No pip, extra RPMs, or Docker.

A Telegram bot token can have only one `getUpdates` consumer at a time. The default layout is one **hub** that owns the bot, and **agents** on the other machines that report in.

Keep machine-specific values out of git:

| Location | Purpose |
|---|---|
| `/etc/traffic-monitor.env` (mode `0600`) | Tokens, node name, cap, NIC on each host |
| `deploy.local` (copy from `deploy.local.example`, gitignored) | SSH aliases and optional hub URL on the machine you deploy from. Prefer SSH aliases, not public IPs |
| `/var/lib/traffic-monitor/inventory.json` | Node caps and optional service watches. Lives on the hub only; do not commit |

Tap the buttons under bot messages. You do not need to type node names.

Tap **中文** / **English** on a message to switch UI language. The choice is stored in `/var/lib/traffic-monitor/ui.json` and overrides `UI_LANG`.

## How traffic is counted

- Read rx/tx bytes for a chosen NIC (default `eth0`) from `/proc/net/dev`. Both raw inbound and outbound counters are always stored.
- Billing direction is per node: `both` (in+out, default) or `out` (outbound/egress only, e.g. GCP VMs). In `out` mode, monthly cap percentage, 80% alerts, 90% cutoff, and overview usage count outbound bytes only, while node details still show inbound, outbound, and raw total.
- Deltas are stored on one timeline in `/var/lib/traffic-monitor/traffic.sqlite3`. A day-only reset means `00:00:00`. If the monitor process dies briefly but the host does not reboot, the kernel counters remain and the next sample fills the gap.
- Billing periods use the host timezone (`timedatectl`). The reset instant is `BILLING_RESET_DAY` plus optional `BILLING_RESET_TIME` (`HH`, `HH:MM`, or `HH:MM:SS`; omitted minutes and seconds are 0, a day alone is `00:00:00`). Caps are **decimal** (`2T` = 2×10¹² bytes), matching most cloud billing conventions.
- First install writes `bootstrap.json` so usage since the current boot, before the monitor was installed, can be included.

This is an early-warning ledger, not a cloud invoice. A short gap is lost between the last sample and shutdown; hypervisor billing and the host NIC also differ in normal ways.


## Cutoff when the monthly cap is nearly gone

**Requirement:** the node has both a monthly cap (`MONTHLY_CAP_BYTES` not 0) and a reset instant. Unlimited nodes are never cut. You do not configure ports or service names for this.

- At **80%** of the cap: Telegram alert.
- At **90%**: host nftables drops public traffic (10% buffer) until the reset instant, then restores automatically. `/add` without a reset instant only keeps the ledger; it does not arm cutoff.
- Usage is one timeline, so a reset that is not midnight splits that local day.
- Kept: SSH, this monitor (agent↔hub and hub Telegram), DNS/NTP/DHCP, link-local `169.254.0.0/16` (cloud metadata/vendor agents), RFC1918 private paths, `tailscale0`, and `tailscaled`'s own tunnel underlay. Everything else to/from the public internet is dropped.
- A separate root helper `traffic-cut.service` applies the table; the unprivileged monitor cannot change firewall rules. `traffic-cut.timer` runs once a minute: if the monitor is down it still lifts the rules after the reset instant, and it refreshes Telegram addresses while a cutoff is in place.
- This is not the cloud invoice: inbound floods still follow the provider’s rules; the host only stops sending large replies.

Reset can be second-precise, e.g. `/reset node 27T08:00:00` or `--reset 27T08:00:00`. A day-only value means 00:00:00 that day in the host timezone. An hour alone means minute and second 0.

## Roles

**Hub** (first host; it also monitors itself)

- `traffic-hub`: inventory, heartbeats, local sampling (~every 20s)
- `traffic-bot`: Telegram long poll; only the configured `TELEGRAM_CHAT_ID` is accepted
- `traffic-monitor.timer`: daily summary at 00:00 Asia/Singapore

**Agent** (more hosts)

- `traffic-agent`: local accounting, outbound to the hub, and NIC / public speed-test jobs
- No extra public service port is required

Do not run the bot on two hosts at once.

The hub speaks **HTTPS only** to agents (TLS 1.2+, self-signed). Open **inbound TCP 8788**, not UDP, not L7. Cert and key live on the hub at `/var/lib/traffic-monitor/hub.{crt,key}`; the deploy script copies `hub.crt` to agents for verification. A bearer token is still required.

Hub port `8788` needs to be reachable **only when agents join**. With a single machine the bot uses `https://127.0.0.1:8788` and the port can stay closed. If you open it, restrict source IPs when you can.

## Install

The target host needs root or passwordless sudo, systemd, and `python3`.

On the machine you deploy from:

```bash
cp deploy.local.example deploy.local
# edit SSH_TARGET etc; the token can live only on the target in /etc/traffic-monitor.env
```

First host (hub):

```bash
./deploy-remote.sh --name my-node --cap 2T --reset 27
```

More hosts (agent). `HUB_URL` must be an address the **agent can actually reach**. Do not commit that address:

```bash
./deploy-remote.sh --role agent \
  --hub https://HUB_HOST:8788 \
  --name hk --cap 2T --reset 1 \
  user@hk-host
```

Set `HUB_HOST` to enroll each agent and privately obtain its own token and the hub certificate over SSH. The administrative token is not sent to agents.

Caps: `500G`, `1T`, `2T`, `unlimited`. Add `--iface` when the NIC is not `eth0`.

## Telegram

Send the bot a message first, then set `TELEGRAM_CHAT_ID`. After that, prefer the buttons under the message.

| Command / button | What it does |
|---|---|
| `/all` or Overview | Fleet summary |
| `/nodes` | Coverage list |
| `/go name` or tap a machine | One node |
| `/traffic` `/today` `/cpu` `/mem` `/disk` `/uptime` | Optional name or `all` |
| `/svc name nginx 80,443` | Optional: probe those TCP ports on the node; hidden if unset |
| `/svc name nginx off` | Remove that service |
| NIC or `/net name` | Sample current NIC occupancy for ~3s, **no generated traffic** |
| Speed test or `/bw name [seconds]` | Download/upload via Cloudflare (public bandwidth) |
| Latency or `/rtt name` | Ping fixed addresses in Europe, the US, China, and Southeast Asia |
| `/add name cap=2T reset=27` | Add to coverage; `reset=27T08:00:00` for seconds; add `bill=out` for egress-only |
| `/cap name 500G` | Change cap (optional `out`/`both`); cap+reset arms 90% cutoff |
| `/spike [name 10G 30G\|off]` | Short-window (10m / 1h) traffic spike alerts (alert-only, no cutoff) |
| `/bill name out\|both` | Change billing mode: `out` (outbound only) or `both` (in+out) |
| `/reset name 27` | Change the reset instant in the host timezone |
| `/off` `/on` | Disable / enable (still listed) |
| `/kick name` | Remove; needs `/add` to return |
| 中文 / English or `/lang zh` `/lang en` | Switch bot language |

NIC occupancy is traffic currently on the card. Speed test generates traffic on purpose. They are not the same.
Latency is a ping from that machine to Europe, the US, China, and Southeast Asia. The addresses are fixed, so they are not answered nearby.

## Optional service watches

This is optional. **No button appears until you configure it.** Nginx or anything else is just a name plus TCP ports probed on that host.

Configure from Telegram (stored in the hub `inventory.json`, not git):

```
/svc NODE nginx 80,443 proc=nginx
/svc NODE nginx off
/svc NODE off
```

- `NODE` is the node name. Service names are yours: lowercase letters, digits, hyphens.
- Ports are arbitrary, comma-separated. Probes use `127.0.0.1` / `::1` on the target, so localhost-only services work.
- `proc=` is optional (RSS). Defaults to the service name.
- At most 4 services per node. Add another with a second `/svc` line.


User-facing strings live in `locales/zh.json` and `locales/en.json`. Code only formats those keys.

## `/etc/traffic-monitor.env`

See `traffic-monitor.env.example`. Do not commit a filled-in copy.

| Variable | Meaning |
|---|---|
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | Required on the hub |
| `ADMIN_TOKEN` | Hub/Bot administrative credential |
| `AGENT_TOKEN` | Unique credential bound to one agent |
| `AGENT_AUTH_FILE` | Root-owned hub enrollment map |
| `ROLE` | `hub` or `agent` |
| `NODE_NAME` | `[a-z][a-z0-9-]{0,31}` |
| `TRAFFIC_IFACE` | Accounting NIC |
| `HOST_LABEL` | Name shown in Telegram; empty uses `NODE_NAME`, then hostname |
| `BILLING_RESET_DAY` | Reset day in the host timezone (1–31) |
| `BILLING_RESET_TIME` | Local `HH[:MM[:SS]]` that day; omitted fields are 0 |
| `BILLING_MODE` | Billing direction: `both` (in+out, default) or `out` (egress only) |
| `MONTHLY_CAP_BYTES` | Cap in bytes; `0` means unlimited and no cutoff |
| `SECURITY_PROVIDER` | Local security event source; leave empty to disable ingestion |
| `SECURITY_EVENT_LOG` / `SECURITY_STATUS_FILE` | Local JSONL and atomic sensor status paths |
| `HUB_BIND` / `HUB_PORT` | Hub listen address |
| `HUB_URL` | Bot to local hub, usually `https://127.0.0.1:8788` |
| `FLEET_HUB_URL` | Agent to hub (`https://...`) |
| `FLEET_PUBLIC_URL` | Optional public URL for join hints |
| `HUB_CA` | Hub cert for agents, default `/var/lib/traffic-monitor/hub.crt` |
| `UI_LANG` | Default bot language, `zh` or `en`. Telegram buttons override this in `ui.json` |

## Passive security integration

An independent worker persists JSONL cursors and up to 4096 outgoing events in
SQLite, stops advancing when full, and retries until the Hub acknowledges event
IDs. Restore connectivity before log retention deletes unread files. Agents can
submit only for their own node; the Hub deduplicates and retains 30 days of events.
Initial history is backfill, with no immediate notifications. High-severity delivery
has persistent retries; an uncertain Telegram response can produce a duplicate.

`/security [node|all] [1h|24h|7d]`, `/alerts`, and the Security button lead with
the risk conclusion, node counts, occurrence times, sources, behavioral evidence,
and recommended investigation. The default window is 24 hours. Counts cover all
events by actual observation time; high risks appear before suspicious activity,
and background first packets are excluded. Interrupted sensors mark the result
incomplete. RSS and packet-loss counters are under Monitoring details.
Daily reports summarize the previous Singapore calendar day at **00:00
Asia/Singapore**, using actual observation time. Backfill retains its original
time; events arriving after midnight remain available in historical windows.
Failed reports retry every
five minutes; successful dates are remembered in `daily-sent.json`.
`python3 hub.py --daily-preview` previews without sending.

IP attribution uses independent modules: `ip_data.py` reads local range indexes,
and `ip_enrichment.py` owns bounded background caching and verified reverse DNS.
The Hub checks DB-IP Lite country/ASN editions daily at 04:00 Asia/Singapore;
upstream releases are monthly. CSV imports stream into SQLite with a 1 MiB reader
cache, validation and atomic publication. Failed updates retain the old database.
No pip dependency is needed. Run `systemctl start traffic-ipdata.service` for the
initial import. Data is stored in `/var/lib/traffic-monitor-ipdata/geo.sqlite3`.

Classifier rules are independent JSON data (`data/ip-rules.json`, overridden by
`rules.json` in the data directory). The updater refreshes published Censys ranges;
scanner-domain hints require matching reverse and forward DNS. Attribution never
reduces risk severity. Online geolocation fallback is disabled unless
`IP_CONTEXT_ONLINE=1`. Geography and ownership are estimates, with DB-IP attribution
links in reports; they do not identify the actual operator.

## systemd memory caps

| unit | MemoryMax | Notes |
|---|---|---|
| `traffic-hub` | 96M | hub only |
| `traffic-bot` | 56M | hub only |
| `traffic-agent` | 96M | agent only |
| `traffic-monitor.timer` | 48M oneshot | daily report |
| `traffic-cut` | 32M oneshot | Cap cutoff (root, nft) |

State directory: `/var/lib/traffic-monitor`. Code installs to `/opt/traffic-monitor`.

## Reliability and upgrades

Traffic is stored incrementally in SQLite as timestamped intervals. Intervals crossing billing boundaries are proportionally allocated using integer prefix differences, conserving total bytes. The existing JSON ledger is imported once in a transaction and kept as a backup. Invalid accounting is reported as a failure and never resets usage or removes protection. Historical minute data retains its original precision.

Use ADMIN_TOKEN for the hub/bot control plane and a distinct AGENT_TOKEN for each node. The root-owned AGENT_AUTH_FILE defaults to /etc/traffic-monitor-agents.json, with mode 0640 and group trafficmon. Set HUB_HOST during agent deployment to enroll that node and privately transfer its credential and certificate over SSH. Agent keys cannot read fleet data, administer nodes, or impersonate another node.

The root cutoff helper stores its results in /var/lib/traffic-monitor-cut/applied.json, outside the application's writable directory. It verifies actual kernel rules every minute and applies replacements as atomic nft transactions. Collection, alert delivery, and measurement execution are separate workers. Health checks fail if collection stops or becomes stale. Persisted job leases and acknowledgments permit redelivery; agents cache results and never repeat an already-started bandwidth measurement after interruption.

Deployments install versioned releases under /opt/traffic-monitor-releases and atomically update /opt/traffic-monitor. Code, configuration, and units are backed up under /var/backups/traffic-monitor. Failed readiness checks automatically roll back.

Run python3 -m unittest discover -s tests -v and bash -n install-host.sh deploy-remote.sh. Run tests/native_nft.py only using sudo unshare --net; it refuses to operate in the host network namespace. tests/benchmark_ledger.py uses synthetic SQLite data. CI covers Python 3.9 and 3.12.
# Optional SSH and STUN/TURN security events

The security reader/Hub accepts XrayHoneypot 0.8's default-off host modules:
SSH success outside the key/user/source baseline, known-key source changes,
reader/state faults, new TURN allocation sources, sustained Binding volume and
server rejections. It does not enable network services or change firewall rules.

Upgrade the backward-compatible Hub first, the selected agent second, then the
explicitly configured sensor. Bounded typed metadata uses the existing durable
SQLite outbox, event-ID deduplication, acknowledgement and notification retries.
Legacy sensor events retain their behavior. High events still notify immediately;
medium host reviews can be explicitly selected in the Hub environment:

```text
SECURITY_NOTIFY_MEDIUM_KINDS=ssh_success_new_source,turn_allocation_new_source
```

The default is empty. Only recognized host kinds can be selected; existing
medium TLS/SNI policy is unchanged, and historical backfill never immediately
notifies. Source identity, credential theft and reflection victims are not
asserted merely from a response. Existing-but-unverified allocation sources
remain observations, not authorization. Host notifications/diagnostics are
localized separately from REALITY probe evidence.

Run `python3 -m unittest discover -s tests` before deployment. Fixtures use
documentation addresses and temporary files/databases; they send no production
Telegram message and perform no real SSH login or TURN allocation.
