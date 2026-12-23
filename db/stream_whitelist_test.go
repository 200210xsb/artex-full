package db

import "testing"

// 三张白名单表必须都被 TaskArchiveStreamTables 覆盖：
// 627 的包只写了两张（activity/llm_records），side_question_sessions 的
// 1827 行 / 664 MB 因此整表丢失——恢复时 row count 校验会直接失败。
func TestTaskArchiveStreamTablesCoversSideSessions(t *testing.T) {
	got := TaskArchiveStreamTables()
	want := map[string]bool{
		"llm_records":            false,
		"activity":               false,
		"side_question_sessions": false,
	}
	for _, n := range got {
		if _, ok := want[n]; ok {
			want[n] = true
		}
	}
	for name, seen := range want {
		if !seen {
			t.Fatalf("流式白名单缺少 %q（当前返回 %v）；缺它会让该表数据不进归档包", name, got)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("白名单项数应为 %d，实得 %d: %v", len(want), len(got), got)
	}
}

// 每条白名单表都要有一个合法的相对路径，否则 server 侧建文件会拿到空串。
func TestTaskArchiveStreamPathsNonEmpty(t *testing.T) {
	for _, name := range TaskArchiveStreamTables() {
		p := TaskArchiveStreamPath(name)
		if p == "" {
			t.Fatalf("%q 没有对应的归档路径", name)
		}
		if !TaskArchiveStreamPathAllowed(name, p) {
			t.Fatalf("%q 的路径 %q 未通过白名单校验", name, p)
		}
	}
}
