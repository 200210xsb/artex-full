package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 自检必须对"依赖坏了"给出非 200，而不是像 /api/health 那样永远 ok:true。
// 这里用"pg 为 nil"模拟数据源缺失（比真的关库更可控，也不需要外部状态）。
func TestSelfCheckFailsWhenDatabaseMissing(t *testing.T) {
	s := &Server{m: &Manager{}} // pg 未初始化
	req := httptest.NewRequest("GET", "/api/selfcheck", nil)
	w := httptest.NewRecorder()
	s.selfCheck(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("关键依赖缺失应回 503，实得 %d: %s", w.Code, w.Body.String())
	}
	var rep selfCheckReport
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("响应必须是合法 JSON: %v", err)
	}
	if rep.OK {
		t.Fatal("依赖缺失时 ok 不能为 true")
	}
	if len(rep.Problems) == 0 {
		t.Fatal("必须在 problems 里说明哪个依赖坏了")
	}
}

// data_dir 不可写也是关键项：归档/证据落盘会在运行中途才失败，
// 越早发现越好。
func TestSelfCheckFailsWhenDataDirUnwritable(t *testing.T) {
	s := &Server{m: &Manager{dir: "/proc/definitely-not-writable"}}
	req := httptest.NewRequest("GET", "/api/selfcheck", nil)
	w := httptest.NewRecorder()
	s.selfCheck(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("数据目录不可写应回 503，实得 %d: %s", w.Code, w.Body.String())
	}
}

// 流量库关闭是"降级"而不是"故障"：traffic_capture 关掉是正常配置，
// 不能因此让整体自检失败，否则监控会一直告警。
func TestSelfCheckTrafficNilIsNotFatal(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	req := httptest.NewRequest("GET", "/api/selfcheck", nil)
	w := httptest.NewRecorder()
	s.selfCheck(w, req)

	var rep selfCheckReport
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, it := range rep.Items {
		if it.Name == "traffic_index" {
			found = true
			if !it.OK {
				t.Fatalf("traffic 未启用不该判为故障: %+v", it)
			}
		}
	}
	if !found {
		t.Fatal("必须上报 traffic_index 项")
	}
}

// 上报里不能出现 DSN / 密码这类敏感串（自检端点可能被截图或贴进工单）。
func TestSelfCheckDoesNotLeakSecrets(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	req := httptest.NewRequest("GET", "/api/selfcheck", nil)
	w := httptest.NewRecorder()
	s.selfCheck(w, req)

	body := w.Body.String()
	for _, bad := range []string{"postgres://", "password", "sslmode"} {
		if strings.Contains(body, bad) {
			t.Fatalf("自检响应泄漏敏感串 %q: %s", bad, body)
		}
	}
}

// /api/health 必须保持原样——监控探活依赖它，不能因为自检而改变语义。
func TestHealthUnchanged(t *testing.T) {
	s := &Server{m: &Manager{}}
	req := httptest.NewRequest("GET", "/api/health", nil)
	w := httptest.NewRecorder()
	s.health(w, req)

	if w.Code != 200 {
		t.Fatalf("/api/health 必须保持 200，实得 %d", w.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != true || body["service"] != "artex" {
		t.Fatalf("/api/health 契约不能变: %v", body)
	}
}
