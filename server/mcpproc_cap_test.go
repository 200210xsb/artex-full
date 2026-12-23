package server

import (
	"context"
	"strings"
	"testing"
)

// MCP 子进程名额必须是「占得到 / 超限被拒 / Close 归还」三者闭环：
// 少任何一个都会让名额只减不增（最后所有 MCP 都连不上），或只增不减（上限形同虚设）。
func TestMCPProcCapAcquireRelease(t *testing.T) {
	old := mcpProcCap
	mcpProcCap = 2
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	if !acquireMCPProc() || !acquireMCPProc() {
		t.Fatal("前两个名额应当占得到")
	}
	if acquireMCPProc() {
		t.Fatal("第 3 个应当被上限拒绝")
	}
	if got := mcpProcs.Load(); got != 2 {
		t.Fatalf("被拒后计数不该变，实得 %d", got)
	}
	releaseMCPProc()
	if !acquireMCPProc() {
		t.Fatal("归还后应当能再占到")
	}
}

// 超限时 connectMCP 必须立刻返回错误、且不占名额——不能阻塞调用方。
func TestMCPProcCapRejectsWithoutBlocking(t *testing.T) {
	old := mcpProcCap
	mcpProcCap = 1
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	// 先占满
	if !acquireMCPProc() {
		t.Fatal("首个名额应占得到")
	}
	// 用一个不存在的命令：如果闸门没拦住，它会在拨号阶段失败并报「找不到命令」，
	// 我们要的是「达上限」这个错，所以错误文案必须能区分。
	_, err := connectMCP(context.Background(), stdioMCP("zzq-cap-probe", "definitely-not-a-real-binary-9371"))
	if err == nil {
		t.Fatal("超限时应当返回错误")
	}
	if !strings.Contains(err.Error(), "已达上限") {
		t.Fatalf("错误应说明是上限而非拨号失败，实得: %v", err)
	}
	if got := mcpProcs.Load(); got != 1 {
		t.Fatalf("被拒时不该占用额，实得 %d", got)
	}
}

// Close 必须归还名额，而且重复 Close 只能归还一次（否则计数会被减穿）。
func TestMCPProcCapCloseReleasesOnce(t *testing.T) {
	old := mcpProcCap
	mcpProcCap = 10
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	if !acquireMCPProc() {
		t.Fatal("应占得到")
	}
	cl := &cappedMCPClient{mcpClient: stubClient{}}
	_ = cl.Close()
	_ = cl.Close()
	_ = cl.Close()
	if got := mcpProcs.Load(); got != 0 {
		t.Fatalf("重复 Close 后应恰好归还一次（计数 0），实得 %d", got)
	}
}

// cap<=0 表示不限，此时不应当拒绝任何请求。
func TestMCPProcCapZeroMeansUnlimited(t *testing.T) {
	old := mcpProcCap
	mcpProcCap = 0
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	for i := 0; i < 100; i++ {
		if !acquireMCPProc() {
			t.Fatalf("不限模式下第 %d 次不该被拒", i)
		}
	}
	if got := mcpProcs.Load(); got != 100 {
		t.Fatalf("计数应为 100，实得 %d", got)
	}
}
