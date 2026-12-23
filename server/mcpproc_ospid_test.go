package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeMCPPath 返回最小的 stdio MCP server（只应答 initialize / tools/list）。
// 用它而不是 /bin/sleep，是因为 NewStdioClient 会同步等待 initialize 应答，
// 不说话的进程只会超时——那样测不到「真实进程被名额占着」这件事。
func fakeMCPPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", "fake_mcp.py"))
	if err != nil {
		t.Fatalf("解析 testdata 路径失败: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Skipf("testdata/fake_mcp.py 不可用: %v", err)
	}
	return p
}

// countFakeProcs 数「当前进程的、命令行含标记串」的真子进程。
// 按 /proc/<pid>/cmdline 匹配而不是 comm：python3 的 comm 区分不了是哪个脚本，
// 用标记串才能确定就是我们拉起来的那个假 MCP。
func countFakeProcs(t *testing.T, marker string) []int {
	t.Helper()
	self := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Skipf("/proc 不可用: %v", err)
	}
	var pids []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(raw)
		l, r := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if l < 0 || r < 0 || r < l {
			continue
		}
		rest := strings.Fields(s[r+1:])
		if len(rest) < 2 {
			continue
		}
		ppid, _ := strconv.Atoi(rest[1])
		if ppid != self {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "), marker) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func waitFakeProcs(t *testing.T, marker string, want int, d time.Duration) []int {
	t.Helper()
	deadline := time.Now().Add(d)
	var got []int
	for {
		got = countFakeProcs(t, marker)
		if len(got) == want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// 真起子进程 → OS 上确实多一个 → Close 后 OS 上少一个、名额归零。
// 只测计数器的用例过不了这一条，因为它在看 /proc。
func TestMCPProcCapRealProcessVisibleInProc(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 不可用")
	}
	fake := fakeMCPPath(t)
	marker := "fake_mcp.py"
	old := mcpProcCap
	mcpProcCap = 8
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	base := len(countFakeProcs(t, marker))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cl, err := connectMCP(ctx, mcpServerForTest("zzq-os-probe", "/usr/bin/python3", fake))
	if err != nil {
		t.Fatalf("连接假 MCP 失败: %v", err)
	}
	got := waitFakeProcs(t, marker, base+1, 5*time.Second)
	if len(got) != base+1 {
		t.Fatalf("OS 上应多出一个真实子进程，基线 %d 实得 %d", base, len(got))
	}
	if n := mcpProcs.Load(); n != 1 {
		t.Fatalf("名额应为 1，实得 %d", n)
	}
	pid := got[len(got)-1]

	_ = cl.Close()
	if n := mcpProcs.Load(); n != 0 {
		t.Fatalf("Close 后名额应归零，实得 %d", n)
	}
	if back := waitFakeProcs(t, marker, base, 5*time.Second); len(back) != base {
		t.Fatalf("Close 后应回到基线 %d，实得 %d", base, len(back))
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err == nil {
		time.Sleep(300 * time.Millisecond)
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err == nil {
			t.Fatalf("pid %d 在 Close 后仍然存在（进程未被回收）", pid)
		}
	}
}

// 达到上限时 OS 上不许多出进程——证明闸门真的挡住了 spawn，而不只是返回了错误。
func TestMCPProcCapPreventsRealSpawnAtLimit(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 不可用")
	}
	fake := fakeMCPPath(t)
	marker := "fake_mcp.py"
	old := mcpProcCap
	mcpProcCap = 2
	mcpProcs.Store(0)
	defer func() { mcpProcCap = old; mcpProcs.Store(0) }()

	base := len(countFakeProcs(t, marker))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var clients []mcpClient
	for i := 0; i < 2; i++ {
		cl, err := connectMCP(ctx, mcpServerForTest("zzq-os-cap-"+strconv.Itoa(i), "/usr/bin/python3", fake))
		if err != nil {
			t.Fatalf("前两个应成功，第 %d 个失败: %v", i, err)
		}
		clients = append(clients, cl)
	}
	if got := waitFakeProcs(t, marker, base+2, 5*time.Second); len(got) != base+2 {
		t.Fatalf("应有两个真实子进程，实得 %d（基线 %d）", len(got), base)
	}

	_, err := connectMCP(ctx, mcpServerForTest("zzq-os-cap-2", "/usr/bin/python3", fake))
	if err == nil {
		t.Fatal("达到上限后第 3 个应当被拒")
	}
	if !strings.Contains(err.Error(), "已达上限") {
		t.Fatalf("错误应说明上限，实得: %v", err)
	}
	time.Sleep(400 * time.Millisecond) // 若真起了进程，这里就能抓到
	if got := countFakeProcs(t, marker); len(got) != base+2 {
		t.Fatalf("被拒后 OS 上不该多出进程，实得 %d（基线 %d）", len(got), base)
	}

	for _, c := range clients {
		_ = c.Close()
	}
	if got := waitFakeProcs(t, marker, base, 5*time.Second); len(got) != base {
		t.Fatalf("全部 Close 后应回到基线 %d，实得 %d", base, len(got))
	}
	if n := mcpProcs.Load(); n != 0 {
		t.Fatalf("名额应归零，实得 %d", n)
	}
}
