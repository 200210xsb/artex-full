package server

import (
	"strings"
	"testing"
)

// OOB 的回连命中（hit）此前没有专属翻译，被 errMsgTranslations 最泛化的
// {"not found", "目标不存在"} 吞掉：GET /api/oob/hits/99999999 实测返回
// {"error":"目标不存在"}，把「这条回连不存在」误读成「目标主机不存在」。
// 同表里 task/archive/finding/asset/session/skill/agent/company/scope row/
// file/record 十种都有具体翻译，唯独漏了 hit —— 这是遗漏项，测试钉住它。

func TestLocalizeErrMsgHitNotFound(t *testing.T) {
	got := localizeErrMsg("hit not found")
	if got != "命中不存在" {
		t.Fatalf("hit not found 应译为「命中不存在」，实得 %q", got)
	}
	if strings.Contains(got, "目标") {
		t.Fatalf("不应泛化成「目标不存在」：%q", got)
	}
}

// 顺序敏感性：更具体的模式必须优先于泛化的 "not found"。
// 若有人把 "not found" 提到前面，下面全部会退化成「目标不存在」。
func TestLocalizeErrMsgNotFoundPrecedence(t *testing.T) {
	cases := []struct{ en, zh string }{
		{"hit not found", "命中不存在"},
		{"task not found", "任务不存在"},
		{"finding not found", "漏洞记录不存在"},
		{"asset not found", "资产不存在"},
		{"session not found", "会话不存在"},
		{"file not found", "文件不存在"},
	}
	for _, c := range cases {
		got := localizeErrMsg(c.en)
		if got != c.zh {
			t.Fatalf("%q 应译为 %q，实得 %q（被泛化规则吞掉？）", c.en, c.zh, got)
		}
	}
	// 纯泛化的 not found 仍然回落到「目标不存在」，保持原行为。
	if got := localizeErrMsg("something not found"); got != "目标不存在" {
		t.Fatalf("泛化回落应保持「目标不存在」，实得 %q", got)
	}
}

// 大小写不敏感是既有契约（localizeErrMsg 双侧 ToLower），一并钉住。
func TestLocalizeErrMsgHitNotFoundCaseInsensitive(t *testing.T) {
	for _, in := range []string{"Hit Not Found", "HIT NOT FOUND", "hit not found"} {
		if got := localizeErrMsg(in); got != "命中不存在" {
			t.Fatalf("%q 应译为「命中不存在」，实得 %q", in, got)
		}
	}
}
