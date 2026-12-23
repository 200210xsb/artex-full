package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// 触发式运行（P3 trigger）的失败重试与报告兜底。
//
// 为什么需要这一层:report_finding 登记漏洞后，reporter 触发器会为它起一次
// 会话去「绑定流量 + 写报告」。这次会话是**唯一**的写入者：它挂了，漏洞就永远
// 停在「只有 evidence 正文、没有报告、没有流量」的状态，UI 上看起来就是「就一个
// PoC」。实测失败原因是上游中转站的并发限流（429 rate_limit_exceeded），属于
// 典型的外部抖动——为此丢掉一整份报告完全不合理。
//
// 处理分两步：
//  1. runAndPump 观察到 model_error 收场 → 带退避把同一条触发重新入队（次数上限
//     triggerRetryAttempts），给上游恢复的时间；
//  2. 重试用尽仍然是 model_error，且这次触发是 reporter 写报告（消息里能解出
//     finding）→ 写入一份**明确标注为自动整理**的兜底报告，让漏洞详情页永远不再
//     是空的。兜底报告不杜撰任何结论：只把已有的 summary / evidence / 已绑定流量
//     按报告结构排一遍。

const (
	// triggerRetryAttempts 是失败后额外重试的次数（不含首发）。
	triggerRetryAttempts = 2
	// triggerRetryBase 是第一次重试前的等待，之后翻倍（30s → 60s）。
	triggerRetryBase = 30 * time.Second
)

// 会话终态。runConversationTurn 判定，runAndPump 据此决定要不要重试。
const (
	convOutcomeCompleted  = "completed"
	convOutcomeModelError = "model_error" // provider/API 失败(429/5xx/断流) — 值得重试
	convOutcomeStopped    = "stopped"     // ctx 取消(手动停止/进程退出) — 不重试
	convOutcomeFailed     = "failed"
)

// triggerRetryDelay 返回第 n 次重试（1-based）前的等待。
func triggerRetryDelay(n int) time.Duration {
	if n <= 1 {
		return triggerRetryBase
	}
	return triggerRetryBase * time.Duration(1<<(n-1))
}

// retryTriggeredRun re-enqueues a failed fire after a backoff. Returns true when
// the item was retried (the caller must not decrement the active slot itself —
// the retry inherits it).
func (s *Server) retryTriggeredRun(item triggeredRun, outcome string) bool {
	if outcome != convOutcomeModelError {
		return false
	}
	if s.ctx.Err() != nil {
		return false
	}
	if item.attempt >= triggerRetryAttempts {
		// 重试用尽：报告撰写这条链路必须有产物，否则漏洞详情页永远只有 evidence。
		s.writeFallbackReport(item)
		return false
	}
	item.attempt++
	item.title = fmt.Sprintf("%s（重试 %d/%d）", item.title, item.attempt, triggerRetryAttempts)
	delay := triggerRetryDelay(item.attempt)
	log.Printf("[trigger] %s 的触发运行以上游故障收场，%s 后自动重试 (%d/%d)",
		item.agentKey, delay, item.attempt, triggerRetryAttempts)
	// 计时器里再入队，让上游的限流窗口过去；进程退出时 s.ctx 会取消，回调里已检查。
	time.AfterFunc(delay, func() {
		if s.ctx.Err() != nil {
			return
		}
		s.enqueueTriggerRetry(item)
	})
	return true
}

// enqueueTriggerRetry re-queues an already-built item (attempt preserved) at the
// HEAD of the queue and lets pumpLocked hand it a slot.
//
// It must not take the slot itself: pumpLocked pops the head and increments
// triggerActive for the goroutine it starts. Doing both would pop this very item
// a second time and count the slot twice, which desynchronises triggerActive and
// eventually wedges the queue (active >= limit with an empty queue means every
// later fire is accepted and never run). Head insertion keeps a retry ahead of
// fires that arrived while the failed run was in flight.
func (s *Server) enqueueTriggerRetry(item triggeredRun) {
	if s.m.pg == nil || s.chatAgentRef() == nil {
		return
	}
	cfg := s.readTriggerBehavior(item.agentKey)
	s.queueMu.Lock()
	s.triggerCfg[item.agentKey] = cfg
	s.triggerQ[item.agentKey] = append([]triggeredRun{item}, s.triggerQ[item.agentKey]...)
	s.pumpLocked(item.agentKey)
	s.queueMu.Unlock()
}

var findingRecordedID = regexp.MustCompile(`finding recorded:\s*(\d+)`)

// reportFindingNodeID extracts the exploration node id from a report_finding tool
// result embedded in a trigger message ("finding recorded: <nodeID>").
func reportFindingNodeID(msg string) int64 {
	m := findingRecordedID.FindStringSubmatch(msg)
	if len(m) != 2 {
		return 0
	}
	id, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0
	}
	return id
}

// writeFallbackReport persists a deterministic, clearly-labelled report for the
// finding a reporter fire was meant to document, so a failed report run never
// leaves the finding page with evidence only. It never invents findings: the body
// is the existing summary + evidence + bound traffic, arranged as a report and
// marked as auto-assembled (报告撰写未完成).
func (s *Server) writeFallbackReport(item triggeredRun) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if item.agentKey != "reporter" {
		return
	}
	nodeID := reportFindingNodeID(item.message)
	if nodeID <= 0 {
		return
	}
	fid, err := s.m.pg.FindingIDByNodeID(nodeID)
	if err != nil || fid <= 0 {
		if err != nil {
			log.Printf("[trigger] 兜底报告: 解析 finding(node=%d) 失败: %v", nodeID, err)
		}
		return
	}
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		if err != nil {
			log.Printf("[trigger] 兜底报告: 读取 finding=%d 失败: %v", fid, err)
		}
		return
	}
	if strings.TrimSpace(f.Report) != "" {
		return // 已有报告(上一次运行写成功)，不覆盖
	}
	var traffic *db.FindingTraffic
	if s.evidenceStore() != nil {
		if t, terr := s.m.pg.GetFindingTraffic(context.Background(), f.ID); terr == nil {
			traffic = t
		}
	}
	body := report.FallbackFindingReport(f, traffic, time.Now())
	// 无版本号写入:由 SetFindingReportVersionByNodeID 按 legacy 语义处理，
	// 不会把 evidence_version 顶成一个假的「已对齐」状态。
	if n, err := s.m.pg.SetFindingReportVersionByNodeID(context.Background(), nodeID, body, nil); err != nil {
		log.Printf("[trigger] 兜底报告写入失败 finding=%d: %v", f.ID, err)
		return
	} else if n == 0 {
		return
	}
	log.Printf("[trigger] 报告撰写连续失败，已为 finding=%d 写入自动整理的兜底报告(%d 字)", f.ID, len([]rune(body)))
}

// reporterTriggerMessage builds the same instruction the report_finding tool
// trigger sends, so a manual/repair run behaves exactly like an automatic one.
func reporterTriggerMessage(taskID, findingID, nodeID int64) string {
	head := fmt.Sprintf("【任务 #%d 报告重生成】", taskID)
	return head + reporterToolCallMessage +
		fmt.Sprintf("\n\n【本次为人工触发的报告重生成】finding_id=%d，finding_node_id=%d。", findingID, nodeID)
}

// regenerateFindingReport enqueues a fresh reporter run for one finding. It exists
// because a trigger fire is the ONLY writer of a finding's report: when that run
// dies (upstream 429/5xx) the finding keeps its evidence and nothing else, and
// until now the UI had no way to retry it. Safe to call repeatedly — the reporter
// overwrites the report and re-checks traffic bindings.
func (s *Server) regenerateFindingReport(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "存储不可用")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if f.TaskID == nil || f.NodeID == nil {
		writeErr(w, 409, "漏洞的来源任务或节点已不可用，无法重生成报告")
		return
	}
	if reporter, _ := s.m.pg.GetAgentByKey("reporter"); reporter == nil {
		writeErr(w, 409, "未找到 reporter agent，无法重生成报告")
		return
	}
	taskID := *f.TaskID
	desc, goal := "", ""
	if t, ok := s.m.Task(i64s(taskID)); ok && t != nil {
		desc, goal = t.Description, t.Goal
	}
	s.StartTriggeredRun("reporter",
		fmt.Sprintf("报告重生成 · finding #%d", id),
		reporterTriggerMessage(taskID, f.ID, *f.NodeID),
		taskID, false, desc, goal)
	writeJSON(w, 202, map[string]any{"ok": true, "finding_id": id, "queued": true})
}
