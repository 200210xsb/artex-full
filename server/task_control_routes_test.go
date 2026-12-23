package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWorkerControlRoutes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"action":"pause"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// The single-worker route is still registered and reaches its JSON handler.
	//
	// 断言的是「路由存在且到达 handler」，不是具体文案：handler 回的必然带 error
	// 且**不是**兜底的 no_route 标记。原先直接匹配英文 "task not found"，
	// 那只是 writeErr 当时的输出形式；writeErr 统一中文化后该串变成"任务不存在"，
	// 若继续匹配英文，这条测试就变成在锁死文案而非保护路由注册。
	single := request("/api/tasks/missing/intents/1/control")
	body := single.Body.String()
	if single.Code != http.StatusNotFound || !strings.Contains(body, `"error"`) || strings.Contains(body, `"no_route"`) {
		t.Fatalf("single control route unavailable: status=%d body=%s", single.Code, body)
	}

	// The former batch route must fall through the mux instead of reaching a task handler.
	batch := request("/api/tasks/missing/intents/control/batch")
	if batch.Code != http.StatusNotFound || !strings.Contains(batch.Body.String(), "404 page not found") {
		t.Fatalf("batch control route still registered: status=%d body=%s", batch.Code, batch.Body.String())
	}
}
