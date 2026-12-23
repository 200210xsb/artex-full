package server

import (
	"strings"
	"testing"
)

// 具体项必须优先于泛化项：列表里 "task not found" 在 "not found" 之前，
// 否则 "task not found" 会被泛化成"目标不存在"，丢掉"任务是对象"这层信息。
func TestLocalizeErrMsgPrefersSpecific(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"task not found", "任务不存在"},
		{"archive not found", "归档不存在"},
		{"finding not found", "漏洞记录不存在"},
		{"asset not found", "资产不存在"},
		{"session not found", "会话不存在"},
		{"record not found", "记录不存在"},
		{"not found", "目标不存在"},
		{"permission denied", "没有权限"},
		{"unsupported format", "当前版本不支持该操作"},
		{"already exists", "已存在，无需重复创建"},
	}
	for _, c := range cases {
		got := localizeErrMsg(c.in)
		if got != c.want {
			t.Errorf("localizeErrMsg(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 带 id 的包装错误要保留 id，否则用户不知道该找哪个对象。
func TestLocalizeErrMsgKeepsContext(t *testing.T) {
	got := localizeErrMsg("task not found: task 42")
	if !strings.Contains(got, "任务不存在") {
		t.Fatalf("应含中文提示，实得 %q", got)
	}
	if !strings.Contains(got, "42") {
		t.Fatalf("必须保留对象 id 便于排障，实得 %q", got)
	}
}

// 未知错误原样返回——不能吞成"未知错误"，否则丢掉排障线索。
func TestLocalizeErrMsgPassesThroughUnknown(t *testing.T) {
	in := "pq: relation \"foo\" does not exist"
	if got := localizeErrMsg(in); got != in {
		t.Fatalf("未知错误应原样返回，实得 %q", got)
	}
}

// 大小写不敏感：哨兵在包装时可能被上层改动大小写。
func TestLocalizeErrMsgCaseInsensitive(t *testing.T) {
	if got := localizeErrMsg("Task Not Found"); got != "任务不存在" {
		t.Fatalf("应大小写不敏感，实得 %q", got)
	}
}

// 已经被翻译过的中文串再进一次不能变形（幂等性，防止二次写入时套娃）。
func TestLocalizeErrMsgIdempotentOnChinese(t *testing.T) {
	zh := "任务不存在"
	if got := localizeErrMsg(zh); got != zh {
		t.Fatalf("中文串不该被再次改动，实得 %q", got)
	}
}
