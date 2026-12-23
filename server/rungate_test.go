package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// 闸门必须真的把并发卡在上限：同时进入的 goroutine 数不能超过 limit。
// 这是 OOM 的直接防线——超过就会同时拉起 MCP 与 LLM 上下文。
func TestRunGateCapsConcurrency(t *testing.T) {
	const limit = 3
	const total = 12
	e := &Engine{runGate: make(chan struct{}, limit)}

	var peak, done atomic.Int64
	started := make(chan struct{}, total)
	release := make(chan struct{})

	for i := 0; i < total; i++ {
		go func() {
			ok := e.acquireRunGate(context.Background())
			if !ok {
				return
			}
			defer e.releaseRunGate()
			// 记录并发峰值
			if n := int(e.running.Load()); n > int(peak.Load()) {
				peak.Store(int64(n))
			}
			started <- struct{}{}
			<-release
			done.Add(1)
		}()
	}

	// 等 limit 个进入
	for i := 0; i < limit; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("只等到 %d 个进入，期望 %d", i, limit)
		}
	}
	// 再等一会儿，确认第 limit+1 个进不来（在上面 release 之前）
	select {
	case <-started:
		t.Fatal("并发数超过上限：第 limit+1 个不该进入")
	case <-time.After(300 * time.Millisecond):
	}
	if r, l := e.RunGateSnapshot(); r != limit || l != limit {
		t.Fatalf("快照应为 running=%d limit=%d，实得 running=%d limit=%d", limit, limit, r, l)
	}
	// 全部放行
	close(release)
	deadline := time.After(5 * time.Second)
	for done.Load() < int64(limit) {
		select {
		case <-deadline:
			t.Fatalf("放行后只完成 %d 个", done.Load())
		case <-time.After(20 * time.Millisecond):
		}
	}
	// 名额应归还
	for i := 0; i < 50; i++ {
		if int(e.running.Load()) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if r := int(e.running.Load()); r != 0 {
		t.Fatalf("全部完成后名额应归零，实得 %d", r)
	}
}

// 排队语义：ctx 取消时必须立刻放弃排队并返回 false（调用方据此回退意图状态），
// 不能永久阻塞——否则任务暂停/删除会让 worker 卡死。
func TestRunGateRespectsContextCancel(t *testing.T) {
	e := &Engine{runGate: make(chan struct{}, 1)}
	// 先占满
	if !e.acquireRunGate(context.Background()) {
		t.Fatal("首个名额应占得到")
	}
	defer e.releaseRunGate()

	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan bool, 1)
	go func() { got <- e.acquireRunGate(ctx) }()

	select {
	case <-got:
		t.Fatal("名额已满时不该立刻返回")
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	select {
	case ok := <-got:
		if ok {
			t.Fatal("ctx 取消后应返回 false")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ctx 取消后仍阻塞：worker 会卡死")
	}
	if r := int(e.running.Load()); r != 1 {
		t.Fatalf("取消的等待者不该计数，running 应为 1，实得 %d", r)
	}
}

// release 重复调用不能把计数减穿、也不能多放出名额。
func TestRunGateReleaseIsIdempotent(t *testing.T) {
	e := &Engine{runGate: make(chan struct{}, 2)}
	if !e.acquireRunGate(context.Background()) {
		t.Fatal("应占得到")
	}
	e.releaseRunGate()
	e.releaseRunGate()
	e.releaseRunGate()
	if r := int(e.running.Load()); r != 0 {
		t.Fatalf("重复 release 后 running 应为 0，实得 %d", r)
	}
	// 容量仍是 2：能连续占满 2 个
	if !e.acquireRunGate(context.Background()) || !e.acquireRunGate(context.Background()) {
		t.Fatal("多余 release 不该放大容量")
	}
	// 满额时 acquireRunGate 会排队阻塞（这是设计：不拒绝、只等待），
	// 所以这里必须用一个短超时的 ctx 来断言「没能拿到名额」。
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if e.acquireRunGate(ctx) {
		t.Fatal("容量 2 不该允许第 3 个")
	}
}

// runGate 为 nil 时（未经 NewEngine 构造的测试 Engine）必须放行，不能 panic。
func TestRunGateNilIsPermissive(t *testing.T) {
	e := &Engine{}
	if !e.acquireRunGate(context.Background()) {
		t.Fatal("nil 闸门应放行")
	}
	e.releaseRunGate() // 不应 panic
	if r, l := e.RunGateSnapshot(); r != 0 || l != 0 {
		t.Fatalf("nil 闸门快照应为 0/0，实得 %d/%d", r, l)
	}
}

// 环境变量覆盖必须生效（现场调参用）。
func TestRunGateLimitEnvOverride(t *testing.T) {
	t.Setenv("ARTEX_RUN_CONCURRENCY", "4")
	if got := runGateLimit(); got != 4 {
		t.Fatalf("环境变量应为 4，实得 %d", got)
	}
	t.Setenv("ARTEX_RUN_CONCURRENCY", "not-a-number")
	if got := runGateLimit(); got != 9 {
		t.Fatalf("非法值应回落到默认 9，实得 %d", got)
	}
	t.Setenv("ARTEX_RUN_CONCURRENCY", "0")
	if got := runGateLimit(); got != 9 {
		t.Fatalf("0 应回落到默认 9，实得 %d", got)
	}
}
