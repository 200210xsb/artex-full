package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// 这组测试直接打 handler，用真实产生的错误串做断言。
//
// 起因：我上次只加了翻译规则 {"hit not found", ...}，并写了
//   localizeErrMsg("hit not found") → 命中不存在
// 的测试，测试通过、部署上线，但生产实测 hits/99999999 仍返回「目标不存在」——
// 因为代码里写的其实是裸 "not found"，测试测的是我手写的字符串，不是真实路径。
// 教训：断言必须落在"代码真的会产出的那个串"上。
//
// 现在 5 处裸 "not found" 都改成了具体语义，下面逐一用 handler 验证。

func hitNotFoundMsg(t *testing.T) (int, string) {
	t.Helper()
	s := &Server{}
	req := httptest.NewRequest("GET", "/api/oob/hits/99999999", nil)
	req.SetPathValue("id", "99999999")
	rec := httptest.NewRecorder()
	s.oobHitDetail(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	msg, _ := out["error"].(string)
	return rec.Code, msg
}

// 真实 handler 产出的文案：这条回连不存在，不是"目标主机不存在"。
func TestOOBHitDetailNotFoundIsSpecific(t *testing.T) {
	code, msg := hitNotFoundMsg(t)
	if code != 404 {
		t.Fatalf("不存在的命中应 404，实得 %d", code)
	}
	if msg != "命中不存在" {
		t.Fatalf("文案应为「命中不存在」，实得 %q（是否又写回了裸 not found？）", msg)
	}
	if strings.Contains(msg, "目标") {
		t.Fatalf("不该泛化成「目标不存在」：%q", msg)
	}
}

// 兜底：整个 server 包不应再有裸 "not found" 作为用户可见文案。
// 用源码扫描钉住，防止以后新增代码又写回去。
func TestNoBareNotFoundInServerSources(t *testing.T) {
	requireNoBareNotFound(t)
}
