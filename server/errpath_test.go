package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// 第6批回归防护：所有面向用户的错误出口都必须走 localizeErrMsg。
// 若将来有人新加一条出口忘了走它，英文哨兵就会重新漏到 UI 上。
func TestAllUserFacingErrorsLocalized(t *testing.T) {
	// 这里覆盖主出口 writeErr。另外几处 UI 可见出口（nuclei 的 SSE send("error")、
	// 指纹探测的 error 字段、出口代理状态的 error 字段）已逐个接入 localizeErrMsg，
	// 但它们都在具体 handler 内部，需要真实依赖才能触发，故不在此处断言。
	w := httptest.NewRecorder()
	writeErr(w, 404, "task not found")
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if msg, _ := body["error"].(string); strings.Contains(msg, "task not found") {
		t.Fatalf("writeErr 出口未翻译: %q", msg)
	}
}

// 翻译层不能破坏 error 字段的"非空"语义：前端靠它判断是否有错误。
func TestLocalizeKeepsNonEmptySemantics(t *testing.T) {
	for _, in := range []string{"connection refused", "unknown weird error", ""} {
		out := localizeErrMsg(in)
		if (in == "") != (out == "") {
			t.Fatalf("空/非空语义被改变: %q -> %q", in, out)
		}
	}
}
