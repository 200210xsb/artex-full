---
name: vps-manager
description: 远程 VPS 运维。当需要连接、查看状态或操作远程服务器（SSH、Docker、systemd、磁盘/内存排查、ARL 资产侦察平台运维）时调用本 skill。
mcps: ScopeSentry, browser
---

# VPS 远程运维管理

统一管理远程服务器：SSH 连接、系统信息、服务状态、常用运维命令。

---

## 边界与禁止（Agent 必读）

| 禁止 | 说明 |
|---|---|
| 不得在未获用户明确指令时执行破坏性操作 | `rm -rf`、`dd`、`mkfs`、`shutdown`、清库 |
| 不得把私钥、密码、Token 打印到终端输出或写入报告 | 只引用密钥路径，不回显内容 |
| 不得主动重启生产容器或修改防火墙规则 | 需用户在本轮对话中显式要求 |
| 不得将本 skill 中的凭据用于 ARTEX 授权范围之外的资产 | 仅限下方「资产清单」列出的主机 |
| 连续 2 次命令失败即停止重试 | 换策略：看日志 / 查状态 / 报告用户 |

---

## 资产清单

### 1. 主力 VPS（laodn）

| 项目 | 值 |
|---|---|
| **别名** | `laodn` |
| **IP** | `203.0.113.10` |
| **端口** | 22 |
| **用户** | `root` |
| **系统** | OpenCloudOS 9.6 x86_64 |
| **内核** | 6.6.119-49.23.oc9.x86_64 |
| **认证** | 仅公钥（密码认证已禁用） |
| **私钥路径（本机）** | `/opt/artex/skills/vps-manager/keys/laodn123.pem` |
| **内存 / 磁盘** | 3.6G / 60G |

#### 开放端口

| 端口 | 服务 | 说明 |
|---|---|---|
| 22 | SSH | 仅公钥认证 |
| 5003 | HTTPS | Docker ARL Web |
| 8888 | HTTP | ARL-Next updater（python3） |
| 18401 | HTTP | OOB 918 专用回连监听（手工 `nohup`，见下） |
| 18402 | FTP | OOB FTP 公网入口 → 隧道 → VM 18892 |
| 18405 | HTTP | 918 XXE 的 DTD 服务器（手工 `nohup`，见下） |
| 18443 | HTTPS | OOB 回连（nginx → 隧道 19793 → VM 18443） |
| 18889 | HTTP | OOB 回连（nginx → 隧道 19789 → VM 18889） |
| 18890 | HTTP | OOB 回连（nginx → 隧道 19790 → VM 18890） |
| 18891 | HTTP | OOB 回连（nginx → 隧道 19791 → VM 18891） |
| 18893 | TCP | OOB 裸 TCP 公网入口 → 隧道 → VM 18893 |
| 2222 | TCP | SSH 转发 → VM:22（`sshfwd-2222`） |

> 防火墙为 `YJ-FIREWALL-INPUT` 黑名单链（只 REJECT 扫描 IP），INPUT 策略 ACCEPT。
> 实际开放端口 = 监听端口。另有 5173 ACCEPT 遗留规则。

#### OOB 回连端口的三条链路（排查前必看）

**同一件事有三种转发方式，混淆就会查错地方。** 关键区别：谁在监听、源 IP 怎么带过去。

| 公网端口 | VPS 上谁监听 | 怎么到 VM | 源 IP 如何传递 |
|---|---|---|---|
| 18889 / 18890 / 18891 | `nginx` | 反代 `127.0.0.1:19789/19790/19791` | HTTP 头 `X-Real-IP`、`X-Forwarded-For` |
| 18443 | `nginx`（SSL） | 反代 `127.0.0.1:19793` | HTTP 头（同上，`X-Forwarded-Proto: https`） |
| 18402（FTP）/ 18893（裸 TCP）/ 2222（SSH） | `oobfwd.py` | 隧道 `19792` / `19794` / `20022` | **PROXY protocol v1** 文本头 |

**为什么 FTP 与裸 TCP 必须用 PROXY protocol**：它们不是 HTTP，没有请求头可加。
`oobfwd.py` 在字节流最前面插一行 `PROXY TCP4 <源IP> <隧道IP> <源端口> <目标端口>\r\n`，
下游 `oob_ftp.py` / `oob_tcp.py` 解析这一行才能拿到真实来源 IP。
若不解析，记录里的来源会变成 `127.0.0.1`——**证据就废了**（无法证明是谁连的）。

> 目标端口用的是隧道入口 `getsockname()`，不是公网端口。这与常见 PROXY 实现不同，属正常。

#### 易错点（都踩过）

1. **18892 在 VPS 上不监听。** 公网 FTP 入口是 **18402**，VPS 上没有 18892。
   在 VPS 上 `ss` 找不到 18892 是正常的，不代表 FTP 通道坏了。
2. **18401 / 18405 不是 systemd 服务。** 它们是手工 `nohup` 启动的脚本进程，
   **重启 VPS 后不会自己起来**。查是否活着用 `ps -eo pid,lstart,args | grep <脚本名>`。
3. **改了 `oobfwd.py` 必须重启对应服务**，否则跑的还是内存里的旧代码。
   判据是「进程启动时间晚于文件 mtime」，不是看进程数。
4. **VPS 的 `oob-listen.service` 跑的是 `oob_mcp.py --listen-only`**，
   与 VM 上的 `oob-listen.service` 同名但不同机、不同职责，别搞混。

#### 运行服务

| 服务 | 类型 | 用途 |
|---|---|---|
| `arl_web` | Docker | ARL 资产侦察平台，5003→443 |
| `arl_worker` | Docker | ARL Celery 工作节点 |
| `arl_scheduler` | Docker | ARL 任务调度 |
| `arl_rabbitmq` | Docker | ARL 消息队列（rabbitmq:3.8.19） |
| `arl_mongodb` | Docker | ARL 数据库（mongo:4.0.27） |
| `arl-updater` | Systemd | ARL-Next 更新服务，监听 8888 |
| `nginx` | Systemd | OOB 回连反代：18889 / 18890 / 18891 / 18443 |
| `artex-ftp-fwd` | Systemd | FTP 公网入口 18402 → 隧道 19792 |
| `oobfwd-18893` | Systemd | 裸 TCP 公网入口 18893 → 隧道 19794 |
| `sshfwd-2222` | Systemd | SSH 转发 2222 → 隧道 20022 |
| `oob-listen` | Systemd | `oob_mcp.py --listen-only`（VPS 侧附属监听） |
| `oob-watchdog` | Systemd | 端到端自愈：巡检隧道与监听（`/root/oob-watchdog.sh`） |

> Docker 镜像：`honmashironeko/arl-docker-all`
> 部署目录：`/opt/ARL-docker`（当前运行）、`/opt/ARL-Next`（新版，仅 updater 运行）
> 转发器脚本：`/opt/oobfwd/oobfwd.py`，用法 `<监听地址> <监听端口> <目标地址> <目标端口>`

---

## 连接方式

**统一用 `ssh` 加 `-i` 指定私钥，禁止交互式密码。**

```bash
# 单条命令
ssh -i /opt/artex/skills/vps-manager/keys/laodn123.pem \
    -o StrictHostKeyChecking=no -o ConnectTimeout=15 \
    root@203.0.113.10 "<command>"

# 多条命令（分号分隔）
ssh -i /opt/artex/skills/vps-manager/keys/laodn123.pem -o StrictHostKeyChecking=no \
    root@203.0.113.10 'echo "=== Docker ==="; docker ps; echo "=== 磁盘 ==="; df -h'
```

> **首次使用前**必须设置私钥权限，否则 ssh 会拒绝：
> ```bash
> chmod 600 /opt/artex/skills/vps-manager/keys/laodn123.pem
> ```
> 若报 `UNPROTECTED PRIVATE KEY FILE`，先执行上面的 chmod。

---

## 常用运维命令

### 系统状态

```bash
SSH="ssh -i /opt/artex/skills/vps-manager/keys/laodn123.pem -o StrictHostKeyChecking=no root@203.0.113.10"

$SSH 'cat /etc/os-release | head -3; uname -r'
$SSH 'uptime; echo ---; cat /proc/loadavg'
$SSH 'df -h; echo ---; free -h'
$SSH 'uptime -p'          # 开机时长
```

### Docker 管理

```bash
$SSH 'docker ps -a --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"'
$SSH 'docker logs --tail 50 arl_web'
$SSH 'docker exec -it arl_web bash'        # 进容器
$SSH 'docker restart arl_web'              # 重启（需用户明确要求）
$SSH 'docker stats --no-stream'
$SSH 'docker images'
```

### ARL 专项

```bash
$SSH 'docker exec arl_web cat /app/version 2>/dev/null'
$SSH 'docker exec arl_mongodb mongo --eval "db.adminCommand({listDatabases:1})"'
$SSH 'docker exec arl_rabbitmq rabbitmqctl list_queues'
$SSH 'docker exec arl_worker ps aux'
$SSH 'systemctl status arl-updater --no-pager | head -10'
$SSH 'journalctl -u arl-updater --since "1 hour ago" | tail -50'
```

### 端口与防火墙

```bash
$SSH 'ss -tlnp'                                            # 所有监听端口
$SSH 'ss -tlnp | grep python3'
$SSH 'iptables -L YJ-FIREWALL-INPUT -n --line-numbers | head -50'
$SSH 'iptables -L INPUT -n --line-numbers'                # 修改前必须先看
```

> OpenCloudOS 9.6 未启用 firewalld/nftables，使用 iptables 自定义链。

### OOB 回连排障

```bash
# 谁在监听（含隧道入口）
$SSH 'ss -tlnp | grep -E "1840[0-9]|1888[0-9]|1889[0-9]|18443|1979[0-9]"'

# 转发器是否活着（判据：启动时间 vs 文件 mtime）
$SSH 'stat -c "%y" /opt/oobfwd/oobfwd.py'
$SSH 'ps -eo pid,lstart,args | grep "[o]obfwd.py"'

# 手工进程（18401 / 18405，重启不自动起）
$SSH 'ps -eo pid,lstart,args | grep -E "[o]ob121606_listener|[d]td18405"'

# 服务状态与重启（改过 oobfwd.py 后必须重启）
$SSH 'systemctl status artex-ftp-fwd oobfwd-18893 --no-pager | head -20'
$SSH 'systemctl restart artex-ftp-fwd oobfwd-18893'

# nginx 反代是否健康
$SSH 'nginx -t && systemctl is-active nginx'
```

**验证源 IP 是否真的带过来了**（这是 OOB 证据成立的前提）：

```bash
# HTTP 系：看 nginx 有没有把 X-Real-IP 传下去
$SSH 'tail -5 /var/log/nginx/access.log'

# FTP / 裸 TCP 系：看下游是否解析了 PROXY protocol
$SSH 'journalctl -u artex-ftp-fwd -n 20 --no-pager'
$SSH 'journalctl -u oobfwd-18893 -n 20 --no-pager'
```

> 若命中记录里来源 IP 显示 `127.0.0.1`，说明该通道没解析 PROXY protocol ——
> 这是**证据失效**，不是小事，必须修好再取样，不能拿 127.0.0.1 去写报告。

### 文件传输

```bash
# 上传
scp -i /opt/artex/skills/vps-manager/keys/laodn123.pem -o StrictHostKeyChecking=no \
    /path/to/local_file root@203.0.113.10:/root/

# 下载
scp -i /opt/artex/skills/vps-manager/keys/laodn123.pem -o StrictHostKeyChecking=no \
    root@203.0.113.10:/root/remote_file /tmp/
```

---

## 故障排查

| 现象 | 排查步骤 |
|---|---|
| `Permission denied` | 1) 确认私钥路径存在 2) `chmod 600` 3) 确认用 `-i` 指定 |
| `UNPROTECTED PRIVATE KEY FILE` | `chmod 600 <keypath>` |
| `Connection timed out` | 1) `ping 203.0.113.10` 2) 确认服务器在线 3) 云安全组是否放行 22 |
| 命令无输出 | 1) 加 `-v` 调试 2) 改用单条命令模式 3) 确认非交互 shell 可执行 |
| 服务未运行 | `systemctl status <svc>` → `journalctl -u <svc> -n 100` → 查最近变更 |

---

## 完成定义

一次运维任务完成的判据：
1. 已确认目标主机可达（命令有明确返回，非空）
2. 已获取目标服务的**真实状态**（`docker ps` / `systemctl status` 实测输出，非推测）
3. 若有变更，变更后**再次验证**状态
4. 向用户报告时给出**实测证据**（关键输出行），不夸大、不猜测

未满足以上任一条时，在报告中明确标注「未验证」。

---

## 录制要求（流量证据，Agent 必读）

- **HTTP/HTTPS 请求一律走本机录制代理 `http://127.0.0.1:8788`**（curl 用 `-x http://127.0.0.1:8788 --cacert /opt/artex/data/traffic/_ca/mitmproxy-ca-cert.pem`），
  这样请求会进入 traffic 索引，漏洞才能绑定 `traffic_refs`（role=proof）。
- 不要为了"目标从本机连不上"就 ssh 到 VPS 直接 curl：那样请求不经过录制代理，漏洞将没有流量证据。
- 若目标必须从 VPS 出口出去：把域名加进 settings 的 `traffic_egress_vps_hosts`（逗号分隔），录制代理会自动经
  `socks5://127.0.0.1:1095`（ssh -D 到 VPS）出网，**仍然会落库**。目前已在名单里：`kuaiyun.net.cn, boxapi.zt-express.com`。
- 确实没有本地流量的漏洞（APK 静态分析 / 仅 OOB 带外 / TCP），上报时必须在 `report_finding` 的
  `no_traffic_reason` 里说明原因，否则会被拒绝。
