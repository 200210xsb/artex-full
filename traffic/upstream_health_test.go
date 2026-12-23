package traffic

import (
	"context"
	"net"
	"testing"
)

func listenLocal() (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}

// 出口自检要能区分三种状态：直连（没配出口）、出口可达、出口配了但连不上。
// 第三种是生产事故的形态：配置看起来正常（URL 合法），但端口没有进程。
func TestProbeUpstreamDistinguishesDeadFromLive(t *testing.T) {
	tr := &Traffic{}

	h := tr.ProbeUpstream(context.Background())
	if !h.Reachable || h.Configured != "" || h.Degraded {
		t.Fatalf("直连应视为健康: %+v", h)
	}

	if err := tr.SetUpstreamProxy("socks5://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	h = tr.ProbeUpstream(context.Background())
	if h.Reachable {
		t.Fatalf("127.0.0.1:1 不应被判为可达: %+v", h)
	}
	if h.Err == "" {
		t.Fatal("探测失败必须带原因")
	}
	if h.Configured != "socks5://127.0.0.1:1" {
		t.Fatalf("Configured 应保留原配置值，实际 %q", h.Configured)
	}

	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := tr.SetUpstreamProxy("http://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	h = tr.ProbeUpstream(context.Background())
	if !h.Reachable {
		t.Fatalf("活动端口应判为可达: %+v", h)
	}
}

// 降级标记与探测结果必须能共存，否则状态接口只回显一半事实。
func TestUpstreamDegradedKeepsProbeDetails(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetUpstreamProxy("socks5://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	probe := tr.ProbeUpstream(context.Background())
	if probe.Reachable || probe.Err == "" {
		t.Fatalf("前置条件不成立: %+v", probe)
	}

	tr.MarkUpstreamDegraded("socks5://127.0.0.1:1", probe.Err)

	got := tr.UpstreamStatus()
	if !got.Degraded || got.Err == "" || got.Configured != "socks5://127.0.0.1:1" || got.CheckedAt.IsZero() {
		t.Fatalf("降级后状态不完整: %+v", got)
	}

	tr.ResetUpstreamHealth()
	if s := tr.UpstreamStatus(); s.Degraded || s.Err != "" || s.Configured != "" {
		t.Fatalf("重置后不应残留任何出口状态: %+v", s)
	}
}

// 探测可达之后再标记降级：Degraded 与 Reachable 是独立事实，不应互相覆盖。
func TestDegradedAfterSuccessfulProbeKeepsReachable(t *testing.T) {
	tr := &Traffic{}
	ln, err := listenLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := tr.SetUpstreamProxy("http://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if h := tr.ProbeUpstream(context.Background()); !h.Reachable {
		t.Fatalf("活动端口应可达: %+v", h)
	}
	tr.MarkUpstreamDegraded("http://"+ln.Addr().String(), "手工降级")
	got := tr.UpstreamStatus()
	if !got.Reachable || !got.Degraded {
		t.Fatalf("两项事实应同时保留: %+v", got)
	}
}

// WAL 必须被限制大小：SQLite 默认 journal_size_limit=-1 只回收帧、不截断文件，
// 于是 -wal 会单调长到历史峰值（本机曾达 3.92 GB，而真实数据仅 162 MB）。
func TestJournalSizeLimitIsBounded(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })

	var limit int64
	if err := tr.DB().QueryRow(`PRAGMA journal_size_limit`).Scan(&limit); err != nil {
		t.Fatal(err)
	}
	if limit <= 0 {
		t.Fatalf("journal_size_limit 必须为正数（-1 意味着 WAL 永不截断），实际 %d", limit)
	}
	if limit > 1<<30 {
		t.Fatalf("journal_size_limit 过大（%d），磁盘仍有被虚胖 WAL 占满的风险", limit)
	}
}
