package traffic

import (
	"context"
	"testing"
)

// 端到端复现生产事故形态：global_proxy 指向一个没有进程的端口。
// 期望：自检判定不可达 → 调用方可据此降级直连 → 状态里同时保留
// 「原本配的是什么」和「为什么连不上」。
// 这个用例用的是本次生产环境里真实出现过的值 socks5://127.0.0.1:7890。
func TestDeadGlobalProxyIsDetectedAndDegradable(t *testing.T) {
	tr := &Traffic{}
	const dead = "socks5://127.0.0.1:7890" // 生产上的真实配置，该端口无进程

	if err := tr.SetUpstreamProxy(dead); err != nil {
		t.Fatalf("语法合法但端口死亡，不应在解析阶段失败: %v", err)
	}
	h := tr.ProbeUpstream(context.Background())
	if h.Reachable {
		t.Fatalf("7890 无进程监听，不该判为可达: %+v", h)
	}
	if h.Err == "" {
		t.Fatal("必须给出连不上的原因，否则运维无法定位")
	}
	if h.Configured != dead {
		t.Fatalf("应保留原配置值，实际 %q", h.Configured)
	}

	// 降级：把上游摘掉，请求改直连。
	tr.MarkUpstreamDegraded(dead, h.Err)
	if err := tr.SetUpstreamProxy(""); err != nil {
		t.Fatal(err)
	}
	if up := tr.upstream.Load(); up != nil {
		t.Fatalf("降级后 upstream 应为 nil（直连），实际 %v", up)
	}

	// 状态仍然告诉运维：配过什么、错在哪、已降级。
	s := tr.UpstreamStatus()
	if !s.Degraded || s.Configured != dead || s.Err == "" {
		t.Fatalf("降级后状态不完整: %+v", s)
	}
}
