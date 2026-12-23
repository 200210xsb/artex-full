package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 流量证据硬门（agent/tools.go addFinding）此前零测试覆盖：生产库里存在
// 「证据含 HTTP 请求、却既无 role=proof 绑定、也无 no_traffic_reason」的漏洞
// （#822/#899/#900/#901），说明这条约束缺一个可回归的契约。本文件把它钉住。

// httpGateEvidence 是命中 evidenceLooksHTTP 的最短证据（含 "HTTP/1."）。
const httpGateEvidence = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>proof</html>"

func TestReportFindingHTTPEvidenceWithoutTrafficRejected(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("http gate", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"

	// 每个标志词都必须触发拒绝：任一个漏掉就等于放行整类 HTTP 证据。
	for _, marker := range []string{
		"HTTP/1.", "HTTP/2", "curl ", "curl -", "原始请求", "原始响应", "请求：", "响应：",
	} {
		body, err := json.Marshal(map[string]any{
			"vulnclass": "TEST", "summary": "gate", "severity": "low",
			"evidence": marker + " payload proves nothing bound",
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := ts.addFinding().Call(t.Context(), body, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Flatten(); !strings.Contains(got, "no_traffic_reason") {
			t.Fatalf("marker %q 未触发硬门，实际返回：%s", marker, got)
		}
		if ts.writes.Findings != 0 {
			t.Fatalf("marker %q 被拒后仍计数写入", marker)
		}
	}
}

func TestReportFindingHTTPEvidenceWithReasonAccepted(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("http gate reason", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"

	const reason = "该主机经录制代理不可达，改用 ssh -D 隧道，traffic_search 无匹配"
	body, err := json.Marshal(map[string]any{
		"vulnclass": "TEST", "summary": "gate reason", "severity": "low",
		"evidence": httpGateEvidence, "no_traffic_reason": reason,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.addFinding().Call(t.Context(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	if !strings.HasPrefix(out, "finding recorded: ") {
		t.Fatalf("带 no_traffic_reason 仍被拒：%s", out)
	}
	lines := strings.SplitN(out, "\n", 2)
	if len(lines) != 2 {
		t.Fatal(out)
	}
	var rec db.RecordedFinding
	if err := json.Unmarshal([]byte(lines[1]), &rec); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(rec.FindingID)
	if err != nil || f == nil {
		t.Fatalf("%+v %v", f, err)
	}
	// 关键：说明必须落到 evidence 里，否则事后无法解释「为什么这条没有流量」。
	if !strings.Contains(f.Evidence, "【无本地流量证据说明】") || !strings.Contains(f.Evidence, reason) {
		t.Fatalf("no_traffic_reason 未写入 evidence：%q", f.Evidence)
	}
	if len(rec.Traffic.Bindings) != 0 {
		t.Fatalf("不应凭空产生绑定：%+v", rec.Traffic.Bindings)
	}
}

func TestReportFindingGateSkippedWhenBindingDisabled(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return false }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("gate off", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"

	body, err := json.Marshal(map[string]any{
		"vulnclass": "TEST", "summary": "gate off", "severity": "low",
		"evidence": httpGateEvidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.addFinding().Call(t.Context(), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 绑定功能关闭时（默认）硬门不生效：这是既有的、被显式注释过的行为，
	// 改动它会改变默认语义，所以测试锁定的是「关闭时放行」而非「关闭时也拦」。
	if got := res.Flatten(); !strings.HasPrefix(got, "finding recorded: ") {
		t.Fatalf("绑定关闭时应放行，实际：%s", got)
	}
}

func TestEvidenceLooksHTTPMarkers(t *testing.T) {
	for _, m := range []string{
		"HTTP/1.1 200", "HTTP/2 200", "curl http://x", "curl -sS http://x",
		"原始请求：GET /", "原始响应：200", "请求：GET /", "响应：200",
	} {
		if !evidenceLooksHTTP(m) {
			t.Fatalf("%q 应判定为 HTTP 证据", m)
		}
	}
	for _, m := range []string{
		"", "command output proves the finding",
		"APK 内置 client.p12 被 mTLS 服务接受（TLS1.3 握手成功）",
	} {
		if evidenceLooksHTTP(m) {
			t.Fatalf("%q 不应判定为 HTTP 证据", m)
		}
	}
}
