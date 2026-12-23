package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// capability 的会话校验（契约变更，已确认）。
//
// 修复前：session_id=1 / abc / ../../etc/passwd 全部 200「尚无回连证据。」，
//         而同子系统的 payloads 对同样输入返回 404「会话不存在」。
// 修复后：只对"不存在且不是 ext"的会话返回 404；ext 与真实会话行为不变。

func oobCapCode(t *testing.T, sid string) (int, string) {
	t.Helper()
	s := &Server{}
	rec := httptest.NewRecorder()
	s.oobCapability(rec, httptest.NewRequest("GET", "/api/oob/capability?session_id="+sid, nil))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	msg, _ := out["error"].(string)
	return rec.Code, msg
}

// 不存在的会话必须 404，不能伪装成「还没回连」。
func TestOOBCapabilityUnknownSessionRejected(t *testing.T) {
	for _, sid := range []string{"1", "abc", "__nope__", "../../etc/passwd", "s_deadbeef"} {
		code, msg := oobCapCode(t, sid)
		if code != 404 {
			t.Fatalf("session_id=%q 应返回 404，实得 %d（会伪装成「尚未回连」）", sid, code)
		}
		if msg != "会话不存在" {
			t.Fatalf("session_id=%q 文案应为「会话不存在」，实得 %q", sid, msg)
		}
	}
}

// ext 是外部来访的合成会话：sessions 表里没有它，但 hits 里占绝大多数。
// 若不豁免，最活跃的那批回连会被判成 404 —— 这是本修复最容易踩的坑。
func TestOOBCapabilityExemptsSyntheticExtSession(t *testing.T) {
	code, msg := oobCapCode(t, "ext")
	if code == 404 {
		t.Fatalf("ext 是合成会话，不该被 404 掉（会误伤 hits 里占比最大的来源）；msg=%q", msg)
	}
	if code != 200 {
		t.Fatalf("ext 应保持 200，实得 %d", code)
	}
}

// 缺参数仍然是 400，不能被新加的校验抢先变成 404。
func TestOOBCapabilityMissingSessionStill400(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.oobCapability(rec, httptest.NewRequest("GET", "/api/oob/capability", nil))
	if rec.Code != 400 {
		t.Fatalf("缺 session_id 应 400，实得 %d", rec.Code)
	}
}

// 真实存在的会话必须保持 200，且判定字段齐全（不能被校验误伤）。
func TestOOBCapabilityRealSessionStillWorks(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.oobSessions(rec, httptest.NewRequest("GET", "/api/oob/sessions", nil))
	var list struct {
		Sessions []struct {
			ID string `json:"id"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Sessions) == 0 {
		t.Skip("库中没有会话，无法验证真实会话路径")
	}
	for _, sid := range []string{list.Sessions[0].ID} {
		code, msg := oobCapCode(t, sid)
		if code != 200 {
			t.Fatalf("真实会话 %q 应 200，实得 %d (%s)", sid, code, msg)
		}
	}
}
