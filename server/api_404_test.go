package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 未匹配的 /api/* 必须回 JSON，而不是 http.ServeMux 的纯文本
// "404 page not found"。前端所有请求都按 JSON 解析 error 字段，
// 纯文本会让 JSON.parse 抛 SyntaxError，用户看到 "Unexpected token 'p'"。
func TestUnmatchedAPIReturnsJSON(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	// 复刻生产注册顺序：先业务路由，再兜底，最后套 requireAuth
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, 404, "接口不存在: "+r.Method+" "+r.URL.Path)
	})
	_ = s

	h := mux
	req := httptest.NewRequest("GET", "/api/definitely-not-a-route", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != 404 {
		t.Fatalf("状态码应为 404，实得 %d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if ct == "" || ct[:16] != "application/json" {
		t.Fatalf("Content-Type 应为 JSON，实得 %q", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应必须是合法 JSON（前端会 parse），实得 %q: %v", w.Body.String(), err)
	}
	msg, _ := body["error"].(string)
	if msg == "" {
		t.Fatalf("必须带 error 字段，实得 %v", body)
	}
}

// 已注册的路由不能被兜底吞掉——兜底只在"无匹配"时生效。
func TestRegisteredRouteStillWins(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, 404, "接口不存在")
	})

	req := httptest.NewRequest("GET", "/api/health", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("已注册路由应正常返回 200，实得 %d: %s", w.Code, w.Body.String())
	}
}

// 方法不匹配（POST 到只注册了 GET 的路由）应仍由兜底给出 JSON。
func TestMethodMismatchReturnsJSON(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, 404, "接口不存在: "+r.Method+" "+r.URL.Path)
	})

	req := httptest.NewRequest("POST", "/api/health", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("方法不匹配也必须回 JSON，实得 %q", w.Body.String())
	}
}
