package server

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// 用真实的 stdio 子进程（一个极小的假 MCP）验证：名额真的被子进程生命周期占着，
// 而不是只在计数器里加一。这是「上限能不能真的挡住内存」的关键——
// 如果 Close 没被调用，名额泄漏会让后续 MCP 全部连不上。
func TestMCPProcCapTracksRealProcess(t *testing.T) {
	if _, err := os.Stat("/bin/cat"); err != nil {
		t.Skip("/bin/cat 不可用")
	}
	old := mcpProcCap
	mcpProcCap = 4
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cl, err := connectMCP(ctx, stdioMCP("zzq-real-probe", "/bin/cat"))
	if err != nil {
		t.Fatalf("连真实子进程失败: %v", err)
	}
	if got := mcpProcs.Load(); got != 1 {
		t.Fatalf("子进程起来后应占 1 个名额，实得 %d", got)
	}
	_ = cl.Close()
	// Close 会 kill 进程组并 Wait，名额应立刻归还。
	if got := mcpProcs.Load(); got != 0 {
		t.Fatalf("Close 后名额应归还为 0，实得 %d", got)
	}

	// 反复 20 轮，确认不泄漏（每轮占 1 再还 1）。
	for i := 0; i < 20; i++ {
		c, err := connectMCP(ctx, stdioMCP("zzq-real-loop", "/bin/cat"))
		if err != nil {
			t.Fatalf("第 %d 轮连接失败（名额可能泄漏）: %v", i, err)
		}
		if got := mcpProcs.Load(); got != 1 {
			t.Fatalf("第 %d 轮计数应为 1，实得 %d", i, got)
		}
		_ = c.Close()
	}
	if got := mcpProcs.Load(); got != 0 {
		t.Fatalf("20 轮后计数应回到 0，实得 %d", got)
	}
}

// 达到上限后，真实 stdio 也必须被拒（错误里点明上限，且不占名额）。
func TestMCPProcCapBlocksRealStdioAtLimit(t *testing.T) {
	if _, err := os.Stat("/bin/cat"); err != nil {
		t.Skip("/bin/cat 不可用")
	}
	old := mcpProcCap
	mcpProcCap = 1
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	first, err := connectMCP(ctx, stdioMCP("zzq-cap-a", "/bin/cat"))
	if err != nil {
		t.Fatalf("第一个应成功: %v", err)
	}
	defer first.Close()

	_, err = connectMCP(ctx, stdioMCP("zzq-cap-b", "/bin/cat"))
	if err == nil {
		t.Fatal("达到上限后第二个应当被拒")
	}
	if !strings.Contains(err.Error(), "已达上限") {
		t.Fatalf("错误应说明上限，实得: %v", err)
	}
	if got := mcpProcs.Load(); got != 1 {
		t.Fatalf("被拒后计数应仍为 1，实得 %d", got)
	}
}
