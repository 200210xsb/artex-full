package server

import "testing"

// 与 hit not found 同类的第二处遗漏：规则表里有 {"bad intent id", "意图 id 无效"}，
// 说明「意图」是已知实体，却漏了它的 not found，于是被泛化的
// {"not found", "目标不存在"} 吞掉，语义从「这条意图不存在」退化成「目标主机不存在」。
func TestLocalizeErrMsgIntentNotFound(t *testing.T) {
	if got := localizeErrMsg("intent not found"); got != "意图不存在" {
		t.Fatalf("intent not found 应译为「意图不存在」，实得 %q", got)
	}
	if got := localizeErrMsg("INTENT NOT FOUND"); got != "意图不存在" {
		t.Fatalf("大小写不敏感契约失效，实得 %q", got)
	}
}
