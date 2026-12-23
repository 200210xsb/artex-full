package agent

import (
	"bytes"
	"encoding/json"
	"log"
	"strings"
	"testing"
)

// 硬门此前零日志：生产库 4 条「证据含 HTTP 却无流量无说明」的漏洞无法事后判定
// 当时门是否生效。这些测试锁定日志契约，使「挡下 / 豁免」可 grep 反查。

func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	fn()
	return buf.String()
}

func TestFindingGateLogsRejection(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("gate log", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"

	body, err := json.Marshal(map[string]any{
		"vulnclass": "SQLI", "summary": "gate log", "severity": "high",
		"evidence": httpGateEvidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := captureLog(t, func() {
		if _, err := ts.addFinding().Call(t.Context(), body, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "[finding-gate] 拒绝上报") {
		t.Fatalf("拒绝时未打日志：%q", out)
	}
	if !strings.Contains(out, "SQLI") {
		t.Fatalf("日志未带 vulnclass：%q", out)
	}
	if !strings.Contains(out, "HTTP/1.") {
		t.Fatalf("日志未带命中的判定标记：%q", out)
	}
}

func TestFindingGateLogsExemption(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("gate log exemption", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"

	body, err := json.Marshal(map[string]any{
		"vulnclass": "XSS", "summary": "exempt", "severity": "high",
		"evidence": httpGateEvidence, "no_traffic_reason": "该主机录制代理不可达",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := captureLog(t, func() {
		if _, err := ts.addFinding().Call(t.Context(), body, nil); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(out, "[finding-gate] 豁免") {
		t.Fatalf("豁免时未打日志：%q", out)
	}
}

// 非 HTTP 证据既不该被拒、也不该打豁免日志（避免日志噪音淹没真问题）。
func TestFindingGateNoLogForNonHTTPEvidence(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("gate log silent", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts = d.Exploration(task.ExplorationID)
	ts.taskID = task.ID
	ts.worker = "fixture"

	body, err := json.Marshal(map[string]any{
		"vulnclass": "TCP", "summary": "silent", "severity": "low",
		"evidence": "command output proves the finding",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := captureLog(t, func() {
		if _, err := ts.addFinding().Call(t.Context(), body, nil); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(out, "[finding-gate]") {
		t.Fatalf("非 HTTP 证据不该产生 gate 日志：%q", out)
	}
}

func TestEvidenceHTTPMarkersReportsAll(t *testing.T) {
	got := evidenceHTTPMarkers("HTTP/1.1 200 with curl -sS and 原始请求")
	for _, want := range []string{"HTTP/1.", "curl -", "原始请求"} {
		if !strings.Contains(got, want) {
			t.Fatalf("标记 %q 缺失于 %q", want, got)
		}
	}
	if evidenceHTTPMarkers("plain text") != "无" {
		t.Fatalf("无命中时应返回「无」")
	}
	if evidenceHTTPMarkers("") != "无" {
		t.Fatalf("空串应返回「无」")
	}
}
