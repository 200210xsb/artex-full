package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// reportFindingNodeID must read the exploration node id out of the report_finding
// tool result embedded by the scheduler's trigger message — that id (not the
// standalone finding id) is what SetFindingReportVersionByNodeID takes.
func TestReportFindingNodeIDParsesToolResult(t *testing.T) {
	msg := "【任务 #629 标准 Web/API 测试（目标：验证）】\n\n【本次由工具调用触发】\n工具: report_finding\n" +
		"入参: {\"vuln_class\":\"任意文件读取\"}\n返回: finding recorded: 125637\n{\"finding_id\":\"923\"}"
	if got := reportFindingNodeID(msg); got != 125637 {
		t.Fatalf("node id=%d, want 125637", got)
	}
	if got := reportFindingNodeID("没有任何登记结果的消息"); got != 0 {
		t.Fatalf("missing marker should yield 0, got %d", got)
	}
}

// A failed reporter fire is retried, up to the cap; a successful one is not.
func TestRetryTriggeredRunPolicy(t *testing.T) {
	s := &Server{ctx: context.Background()}
	item := triggeredRun{agentKey: "reporter", message: "工具: report_finding\n返回: finding recorded: 42", attempt: 0}

	if s.retryTriggeredRun(item, convOutcomeCompleted) {
		t.Fatal("completed runs must not be retried")
	}
	if s.retryTriggeredRun(item, convOutcomeStopped) {
		t.Fatal("cancelled runs must not be retried")
	}
	// Cancelled service context: never retry (shutdown).
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = cancelled
	if s.retryTriggeredRun(item, convOutcomeModelError) {
		t.Fatal("must not retry while the service context is cancelled")
	}
}

// The fallback body must be a real report: it keeps the finding's own facts and
// never claims the model wrote it.
func TestFallbackReportKeepsFactsAndLabelsProvenance(t *testing.T) {
	f := &db.DBFinding{
		ID: 923, VulnClass: "SSRF", Name: "kkFileView getCorsFile 服务端请求",
		Severity: "high", Status: db.FindingPending,
		Summary:   "GET /getCorsFile?urlPath= 可回显内网服务内容",
		Evidence:  "curl -s 'https://target/getCorsFile?urlPath=http://127.0.0.1:8080/' → 200 回显",
		CreatedAt: time.Now(),
	}
	body := report.FallbackFindingReport(f, nil, time.Now())
	for _, want := range []string{
		"报告撰写 agent 的模型调用连续失败",
		"# kkFileView getCorsFile 服务端请求",
		"## 证据",
		"回显内网服务内容",
		"尚未绑定流量证据",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("fallback report missing %q\n---\n%s", want, body)
		}
	}
	if strings.Contains(body, "修复建议\n\n- ") {
		t.Fatal("fallback must not invent fix advice")
	}
}
