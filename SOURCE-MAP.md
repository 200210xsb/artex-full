# ARTEX VM 源码地图（Source Map）

> 生成时间：2026-12-19 01:45 CST
> 生成依据：对 `/opt/artex` 全盘实测盘点 + 两棵源码树双法交叉比对（`comm` 与 `grep -vxF`，结果一致）

本文件回答三个问题：**哪些是权威源码、哪些是冗余、删掉了什么以及为什么**。
下次任何人接手，先读这份，不要凭目录名猜。

---

## 1. 目录分类总览

| 路径 | 体积 | 性质 | 处置 |
|---|---|---|---|
| `/opt/artex/build/artex-1.5.0` | 21M | **权威源码**（生产用，v1.5.0） | **保留·勿动** |
| `/opt/artex/ARTEX/web/src` | 3.4M | **唯一前端源码**（生产 dist 无源码） | **保留·重要** |
| `/opt/artex/ARTEX`（其余 Go 源码） | 12M | 旧版参考源码（无独有代码） | 保留作参考 |
| `/opt/artex/ARTEX/data` | 4.7G | **孤儿数据**（任务 1–3，旧版） | 保留但已标注，未删 |
| `/opt/artex/data` | 54G | **生产数据**（任务 619–630 等） | **保留·勿动** |
| `/opt/artex/pgdata` | 14G | PostgreSQL 数据 | **保留·勿动** |
| `/opt/artex/artex` | 40M | **生产二进制**（运行中） | **保留·勿动** |
| `/opt/artex/artex.pre-ui5-20261219-005949` | 40M | 唯一保留的回滚点 | 保留 |
| `/opt/artex/bin` | 232M | 在用外部工具（nuclei / sing-box / subfinder / MCP 脚本） | 保留 |
| `/opt/artex/nuclei-templates` | 59M | Nuclei 模板库 | 保留 |
| `/opt/artex/releases` | 55M | 发布包 v1.5.0 + SHA256 | 保留 |
| `/opt/artex/skills`, `/opt/artex/payloads` | 408K | 运行期资源 | 保留 |

---

## 2. 两棵源码树的甄别结论（核心）

两棵树都**没有 `.git`**，`go.mod` 模块名相同（`github.com/Autumn-27/artex`），
靠目录名无法判断新旧，因此做了逐文件比对。

**比对方法**：抽取 `*.go / *.ts / *.tsx / *.sql / *.mod / *.sum`（排除 `node_modules`、
`.next`、`webui/dist`），`LC_ALL=C sort -u` 规范化后，用 `comm` 与 `grep -vxF` **两种独立方法**
交叉验证，结果完全一致：

| 指标 | 数量 |
|---|---|
| `build/artex-1.5.0` 文件数 | **632** |
| `ARTEX` 文件数 | **728** |
| 两者共有 | **540** |
| 仅 `build` 独有 | **92**（全部是 `*.go`） |
| 仅 `ARTEX` 独有 | **188**（全部在 `web/`：152 `tsx` + 36 `ts`） |

### 结论

1. **`build/artex-1.5.0` 是后端唯一权威**。它独有的 92 个 Go 文件全部是新功能
   （`asset_collection.go`、`shell_gate.go`、`vpn/`、`device/`、`llmrec/` 及大量测试）。
2. **`ARTEX` 没有任何独有的 Go / SQL 代码**（`comm -13` 结果里 `.go`/`.sql` 计数为 0）。
   所以它作为后端源码**没有保留价值**，仅作历史参考。
3. **`ARTEX` 唯一的独有价值是前端源码**：`web/` 下 188 个 TS/TSX 文件。
   生产的 `server/webui/dist` 只有编译产物（12M，456 个文件），**没有源码**。
   这 188 个文件是这台 VM 上唯一可读的前端源码。
4. 生产前端与旧源码**并不完全对应**：生产有 37 个页面，旧源码有 29 个，
   生产独有 8 个页面（`/function/devices`、`/function/discovery`、`/function/nuclei`、
   `/function/oob`、`/function/webshell`、`/system/proxy`、`/system/vpn` 等）。
   **因此不能用旧源码直接重建生产前端**——这是此前选择「在编译产物上做定点 UI 改进」的原因。

---

## 3. 本次删除清单（可追溯）

清单目录：`/root/artex-bak/cleanup-20261219-014026/`

| 类别 | 数量 | 释放 |
|---|---|---|
| `artex.pre-*` 旧二进制 | 19 个（保留 1 个回滚点） | 770M |
| `ARTEX/web/node_modules` | 1 个目录 | 1027M |
| `ARTEX/web/.next` | 1 个目录 | 49M |
| 零散 `.bak` / `__pycache__` | 3 项 | ~336K |

**合计释放 1741 MB。**

删除依据：
- 旧二进制：每次部署前的备份，19 个中 18 个已被后续版本取代；
  保留最新的 `artex.pre-ui5-20261219-005949` 覆盖「回退本次 UI 改动」这一真实场景。
- `node_modules`（1027M）：可由 `package-lock.json` 精确重建，源码未动。
- `.next`（49M）：构建缓存，可重新 `next build` 生成。

清理后 `df -h /` 从 `110G used / 79G free (59%)` → `109G used / 80G free (58%)`。

---

## 4. 关键运行事实（避免误操作）

- 服务单元：`/etc/systemd/system/artex.service`
  `WorkingDirectory=/opt/artex`，`ExecStart=/opt/artex/artex -addr :8787 -proxy :8788`
- **数据目录是 `/opt/artex/data`**，不是 `/opt/artex/ARTEX/data`。
  后者是旧版孤儿数据（任务 1–3，最后修改 2026-10-29），删之前务必再次确认。
- 构建方式（必须带 `embedui`，否则页面 404）：
  ```
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -trimpath \
    -ldflags "-s -w -buildid= -X main.version=1.5.0" -o <out> ./cmd/artex
  ```
- `norma` 是独立子模块（`replace github.com/Autumn-27/norma => ./norma`），需在 `norma/` 内单独构建。
- 备份目录：`/root/artex-bak/`（含各阶段 `*.opt-bak`、webui 快照、清理清单）。

---

## 5. 公网入口链路（已实测核验）

```
用户浏览器
  └─ https://203.0.113.10/            (VPS 203.0.113.10, nginx 443)
       └─ upstream artex_up → 127.0.0.1:19787   (VPS 本地, sshd 监听)
            └─ 反向 SSH 隧道 (VM 侧 ssh -R 19787:127.0.0.1:8787)
                 └─ 本 VM artex :8787
```

同一隧道还承载：`19898`(OOB 面板) / `20022`(SSH) / `19789,19790,19791`(OOB 三个监听端口)。

**重要运维注意**：VPS nginx 对 `/_next/static/` 设了
`Cache-Control: public, max-age=31536000, immutable` + `proxy_cache artex_assets 30d`。
**每次部署新二进制后必须清 VPS 缓存**，否则公网用户永远拿到旧前端：

```
ssh laodn 'rm -rf /var/cache/nginx/artex/*'
```

否则会出现「本机已是新版、公网还是旧版」的分裂（本次已实测踩到并修复）。

## 6. 运维陷阱（用实际事故换来的规则）

6. **单实例锁（最危险的陷阱）**
   `db/task_archives.go` 的 `RecoverTaskArchiveJobs()` 在**每次进程启动时**执行：
     UPDATE task_archives SET state='archive_failed', phase='interrupted',
       error='上次归档进程异常退出，请手动重试'
     WHERE state='archiving'
   它不区分「这个 archiving 是本进程的还是别的进程的」。
   实测后果：我起了一个 canary 实例做验证，canary 启动瞬间就把**生产正在压缩的
   627 任务**改写成 archive_failed（来源已确认：该 UPDATE 无进程归属判断）。
   → 结论：**绝不可在生产运行时启动第二个 artex 进程**，哪怕只是验证。
     单实例由 PG advisory lock（objid 3042773705）保证，第二个实例会阻塞在
     `SELECT pg_advisory_lock($1)`，但**阻塞前已经执行过 RecoverTaskArchiveJobs**，
     破坏已经造成。要验证新版本，只能停机替换。

7. **SPA fallback 会吞掉缺失的静态资源**
   请求 `/ _next/static/chunks/<不存在>.css` 时，返回的是
   `200 + Content-Type: text/html` 的 `<html id="__next_error__">` 回退页，
   **不是 404**。浏览器把它当 CSS 解析会静默失效（样式全丢但不报错）。
   → 部署新 CSS 后必须校验：`curl -I` 的 Content-Type 是 `text/css`，
     且线上内容 md5 与磁盘文件一致。只看 HTTP 200 会被骗。

8. **embedui 语义：dist 改动必须重新构建才生效**
   运行中二进制内嵌 dist 快照。改了 dist 下的 HTML/CSS 而没重新 go build，
   线上不会有任何变化（本次实测：磁盘 HTML 已注入 uiv2，线上仍是旧 HTML）。
   构建：`go build -tags embedui ...`，然后停机替换二进制。

---

## 7. 任务归档 OOM 的三层根因（2026-12-19 实测与修复）

现象：任务 627 归档连续 4 次被内核 OOM 杀死，`anon-rss` 依次达
8.47GB / 9.15GB / 8.78GB / 8.21GB，而本机 `MemTotal` 仅 10.7GB。

诊断方法：**不要按存储尺寸估算内存**。`pg_column_size` 测的是 TOAST
压缩后的存储大小，与实际驻留的未压缩 JSON 文本差得很远（`side_question_sessions`
存储 664MB，但 JSON 文本 1271MB）。可信的量法是用与代码完全相同的查询跑
`sum(length(row_to_json(q)::text))`。

根因是三个独立的「整表驻留内存」点，逐个修复：

| 表 | 627 实测行数 | 内存中 JSON 字节 | 修法 |
|---|---|---|---|
| `llm_records` | 132,955 | **2223 MB** | 原有流式（`database/llm_records.ndjson`） |
| `activity` | 598,940 | **1531 MB** | 本次新增流式（`database/activity.ndjson`） |
| `side_question_sessions` | 1,827 | **1271 MB** | 本次新增流式（`database/side_question_sessions.ndjson`） |
| `traffic` 交换与正文 | 197,824 | **~1094 MB** | 本次改为边遍历边写（格式不变） |

注意 `side_question_sessions` 只有 1827 行却占 1271MB——**行数少不等于小**，
`snapshot` 字段平均 712KB/行、最大 3.2MB。只看行数的直觉在这里会完全失效。

### 7.1 traffic 导出改为流式（traffic/archive.go）

`ExportHosts` 原先把所有 exchange（含 `[]byte` 正文）append 进
`snapshot.Exchanges`，最后 `json.Marshal` 整份，峰值约为正文的 2-3 倍。
改为边遍历边用 `json.Encoder` 写单个对象到已打开的文件。

**关键约束：输出与旧格式逐字节等价**（`traffic.json` 是独立 payload，
不参与 `StreamedTables` 契约）。实测证明：4 条记录 1227 字节完全一致。
踩到的一个坑：`nil` slice 被 `json.Marshal` 写成 `null`，而非 `[]`——
流式实现必须显式对 `len(blobs)==0` 输出 `"blobs":null`，否则差 2 字节。

实测收益（2 万条 / 109MB 输出）：峰值 **192MB → 5.5MB**（约 35 倍）。

### 7.2 归档格式 v3 → v4：流式表由「只许 1 个」扩展为「可多个」

旧代码把「流式表只能是 `llm_records`」硬编码在两处校验里
（`len(StreamedTables) != 1`）。要再流式化 `activity` 与
`side_question_sessions`，必须放开该限制，因此升版本到 4。

兼容策略是**放宽而非改严**，旧包必须原样可恢复：

- 无流式表：v1-v4 全部合法
- 有流式表但 v1：拒绝（v1 是全部内联的格式）
- v2/v3 + 单表且路径 == `database/llm_records.ndjson`：接受（旧行为不变）
- v2/v3 + 多于 1 表：拒绝（旧版本语义里不存在多表）
- v4：白名单内任意组合都接受
- 任何版本的未知表名、路径不符、缺 reader：一律拒绝

白名单同时用于写出与恢复两侧，防止被构造的归档包借 `StreamedTables`
注入任意表名或把读取重定向到解压目录外的文件。

**已由契约测试钉住**（`db/streams_contract_test.go`，17 项，无需数据库）：
包括 `v3 declares two tables` → 拒绝、`path mismatch` (`../../etc/passwd`) → 拒绝、
`missing reader` → 拒绝。

### 7.3 一个必须共用的兼容补丁

`side_question_sessions.memory` 是 `NOT NULL DEFAULT '{}'::jsonb`，但
`json_populate_record(sets)` 对**缺失列写 NULL**，会绕过默认值并触发约束错误。
旧 v3 归档里的这一列可能缺失或是 `null`，因此两条恢复路径（整表 / 流式）
必须用同一份补丁逻辑。已抽成 `archiveSideQuestionDefaultField` +
`fillArchiveRowDefaults`，并由测试 `TestArchiveSideQuestionDefaultsApplyToBothPaths`
把两条路径钉在一起——否则将来只改一条会静默写入 NULL。

