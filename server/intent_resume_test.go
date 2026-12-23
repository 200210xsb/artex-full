package server

import "testing"

// 回归：预算用尽的意图要退回 open 续跑，但必须有上限。
//
// 背景：#615 里同一句意图被规划者重派过 17 次（8 次 exhausted）。根因是
// exhausted 是终态——意图跑满 run_seconds 后只能由规划者新建一个意图从头再来，
// 前面那一小时的上下文白费。改成退回 open 后，worker 会按意图的确定性 transcript
// ID 从断点续跑（agent/worker.go 的 Resume 分支）。
//
// 但续跑必须封顶：否则一个永远做不完的意图会无限续跑、把预算烧穿，超过上限要落回
// exhausted，把「这个方向试过但没真正做完、该换角度」的信号交回规划者。
func TestResumeStateForKeepsResumingWithinCap(t *testing.T) {
	for n := 1; n <= maxIntentResumes; n++ {
		if got := resumeStateFor(n); got != "open" {
			t.Fatalf("第 %d 次续跑应退回 open 续跑，实际 %q", n, got)
		}
	}
}

func TestResumeStateForStopsAfterCap(t *testing.T) {
	for _, n := range []int{maxIntentResumes + 1, maxIntentResumes + 2, 100} {
		if got := resumeStateFor(n); got != "exhausted" {
			t.Fatalf("第 %d 次已超上限 %d，应落 exhausted，实际 %q", n, maxIntentResumes, got)
		}
	}
}

// 上限本身不能是 0（等于关闭续跑）或负数（永远不落 exhausted）。
func TestResumeCapIsSane(t *testing.T) {
	if maxIntentResumes < 1 {
		t.Fatalf("maxIntentResumes=%d 会让续跑形同关闭", maxIntentResumes)
	}
	if maxIntentResumes > 10 {
		t.Fatalf("maxIntentResumes=%d 过大，单个意图可能长期占用预算", maxIntentResumes)
	}
}
