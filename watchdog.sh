#!/usr/bin/env bash
# ARTEX 守护脚本：发现后端已经不可用就重启它。
#
# 背景：ARTEX 会给每个 agent 起一套 stdio MCP 子进程（npx/playwright/python）。
# 一旦子进程收不干净，它们会越攒越多，把 cgroup 内存打满、进程拖进 swap，
# 结果就是 /api/health 都不响应、页面只剩"无法连接到后端服务"。
# 进程组回收已经修了，这里再兜一层：真出事时不必等人发现，自己恢复。
#
# 用法：配成 systemd timer 每 2 分钟跑一次（见 docs/运维-守护与自愈.md）。
set -uo pipefail

UNIT="${ARTEX_UNIT:-artex}"
HEALTH_URL="${ARTEX_HEALTH_URL:-http://127.0.0.1:8787/api/health}"
STATE_DIR="${ARTEX_WATCHDOG_STATE:-/run/artex-watchdog}"
MAX_HEALTH_FAILS="${ARTEX_MAX_HEALTH_FAILS:-3}"   # 连续失败几次判定为死
MAX_PROCS="${ARTEX_MAX_PROCS:-120}"               # cgroup 进程数上限（正常 30 内）
MAX_MEM_RATIO="${ARTEX_MAX_MEM_RATIO:-90}"        # 内存占 MemoryMax 的百分比

mkdir -p "$STATE_DIR"
fails_file="$STATE_DIR/health_fails"
fails=$(cat "$fails_file" 2>/dev/null || echo 0)
mem_fails_file="$STATE_DIR/mem_fails"
mem_fails=$(cat "$mem_fails_file" 2>/dev/null || echo 0)

log() { printf '[artex-watchdog] %s\n' "$*"; }

restart() {
  log "重启 $UNIT：$1"
  # 加超时：整机内存打满时 systemctl 可能长时间无响应，不能让脚本挂死在这。
  timeout 120 systemctl restart "$UNIT" || log "重启命令超时或失败"
  echo 0 > "$fails_file"
  echo 0 > "$mem_fails_file"
  exit 0
}

# ① 健康检查：只有连续失败才算数，避免一次抖动就重启。
if curl -fsS -m 8 -o /dev/null "$HEALTH_URL" 2>/dev/null; then
  echo 0 > "$fails_file"
else
  fails=$((fails + 1))
  echo "$fails" > "$fails_file"
  log "健康检查失败（$fails/$MAX_HEALTH_FAILS）"
  [ "$fails" -ge "$MAX_HEALTH_FAILS" ] && restart "健康检查连续 $fails 次失败"
  exit 0
fi

# ①.5 归档/恢复作业进行中：归档大任务时进程内存会顶到 MemoryHigh（实测 1.7G）
# 并大量吃 swap，守护脚本此时按内存阈值重启，只会把归档打断，留下
# "上次归档进程异常退出，请手动重试"——用户重试又被下一次重启打断，形成死循环。
# 有活跃归档作业时放宽内存类阈值（健康检查、进程数上限仍然生效）。
ARCHIVE_QUIET=""
if command -v docker >/dev/null 2>&1; then
  act=$(timeout 12 docker exec artex-postgres-1 psql -U artex -d artex -tAc \
        "select count(*) from task_archives where state in ('archiving','restoring','deleting')" \
        2>/dev/null | tr -d '[:space:]')
  if [ "${act:-0}" -gt 0 ] 2>/dev/null; then
    ARCHIVE_QUIET=1
  fi
fi

# ② 进程数：MCP 子进程泄漏的第一征兆。
procs="?"
cg=$(systemctl show -p ControlGroup --value "$UNIT" 2>/dev/null)
if [ -n "$cg" ] && [ -r "/sys/fs/cgroup$cg/cgroup.procs" ]; then
  procs=$(wc -l < "/sys/fs/cgroup$cg/cgroup.procs")
  [ "$procs" -gt "$MAX_PROCS" ] && restart "cgroup 进程数 $procs 超过上限 $MAX_PROCS（疑似 MCP 子进程泄漏）"

  # ③ 内存：逼近 MemoryMax 就说明已经在失控边缘。
  if [ -r "/sys/fs/cgroup$cg/memory.current" ] && [ -r "/sys/fs/cgroup$cg/memory.max" ]; then
    cur=$(cat "/sys/fs/cgroup$cg/memory.current")
    max=$(cat "/sys/fs/cgroup$cg/memory.max")
    if [ "$max" != "max" ] && [ "$max" -gt 0 ]; then
      pct=$(( cur * 100 / max ))
      if [ -z "$ARCHIVE_QUIET" ] && [ "$pct" -ge "$MAX_MEM_RATIO" ]; then
        restart "cgroup 内存占用 ${pct}%（$((cur/1048576))MB / $((max/1048576))MB）"
      fi
    fi
  fi
fi

# ④ 系统级内存水位（2026-11-29 实况）：
#    cgroup 上限 2.4G，但整机只有 3.6G，Postgres/Mongo/dockerd 还要吃掉 1.5G。
#    于是 cgroup 远没到上限，整机 swap 已经被填满 → 全体进程（包括 sshd）饿死，
#    连本看门狗都跑不动 → 整机假死、只能从云控制台重启。
#    这里再兜一层：系统可用内存过低（或 swap 已吃掉 1G）连续两次 → 重启后端把 Go 堆放掉。
MIN_AVAIL_MB="${ARTEX_MIN_AVAIL_MB:-300}"
MAX_SWAP_USED_MB="${ARTEX_MAX_SWAP_USED_MB:-1024}"
avail_mb=$(awk '/^MemAvailable:/{printf "%d", $2/1024}' /proc/meminfo)
swap_used_mb=$(awk '/^SwapTotal:/{t=$2} /^SwapFree:/{f=$2} END{if(t>0) printf "%d", (t-f)/1024; else print 0}' /proc/meminfo)
if [ -n "$ARCHIVE_QUIET" ]; then
  # 归档在跑：只拦"整机真的快没内存了"这种程度，别把作业打断。
  MIN_AVAIL_MB=${ARTEX_ARCHIVE_MIN_AVAIL_MB:-120}
  MAX_SWAP_USED_MB=${ARTEX_ARCHIVE_MAX_SWAP_USED_MB:-3500}
fi
if [ "${avail_mb:-0}" -lt "$MIN_AVAIL_MB" ] || [ "${swap_used_mb:-0}" -gt "$MAX_SWAP_USED_MB" ]; then
  mem_fails=$((mem_fails + 1))
  echo "$mem_fails" > "$mem_fails_file"
  log "系统内存告警（可用 ${avail_mb}MB / swap 已用 ${swap_used_mb}MB）($mem_fails/2)"
  [ "$mem_fails" -ge 2 ] && restart "系统可用内存 ${avail_mb}MB、swap 已用 ${swap_used_mb}MB"
  exit 0
fi
echo 0 > "$mem_fails_file"

log "正常（procs=$procs, health=ok, avail=${avail_mb}MB, swap=${swap_used_mb}MB${ARCHIVE_QUIET:+, 归档作业进行中}）"
