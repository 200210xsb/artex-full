package traffic

import (
	"testing"
	"time"
)

// 回归：透传标记必须会过期自愈。
//
// 曾经的行为：某主机 MITM 失败一次就被永久记进 pass，之后所有发往该主机的
// 请求都透明透传——请求照常通，但不落库。没有 TTL 时只能靠重启解除，于是
// "昨天抽风一次"变成"今天所有该主机请求都没流量"，漏洞因此绑不上证据
// （#920 / #923 就是这么来的）。
func TestPassthroughExpiresAndSelfHeals(t *testing.T) {
	tr := &Traffic{}
	tr.pass.Store("stale.example.com", time.Now().Add(-passthroughTTL-time.Minute))
	tr.pass.Store("fresh.example.com", time.Now())

	if tr.tunneled("stale.example.com") {
		t.Fatal("超过 TTL 的标记应视为已恢复，不再透传")
	}
	if _, ok := tr.pass.Load("stale.example.com"); ok {
		t.Fatal("过期标记应被删除，否则下一条请求仍不会记录")
	}
	if !tr.tunneled("fresh.example.com") {
		t.Fatal("未过期的标记必须继续生效（否则会在坏主机上反复打断请求）")
	}
}

func TestClearPassthroughReleasesAllHosts(t *testing.T) {
	tr := &Traffic{}
	tr.pass.Store("a.example.com", time.Now())
	tr.pass.Store("b.example.com", time.Now())
	if n := tr.ClearPassthrough(); n != 2 {
		t.Fatalf("应清除 2 个标记，实际 %d", n)
	}
	if tr.tunneled("a.example.com") || tr.tunneled("b.example.com") {
		t.Fatal("清除后不应再有任何 host 处于透传")
	}
}

func TestPassthroughHostsReportsRemainingTTL(t *testing.T) {
	tr := &Traffic{}
	tr.pass.Store("old.example.com", time.Now().Add(-8*time.Minute))
	tr.pass.Store("new.example.com", time.Now())
	hs := tr.PassthroughHosts()
	if len(hs) != 2 {
		t.Fatalf("应报告 2 个主机，实际 %d", len(hs))
	}
	// 按剩余有效期降序：刚标记的排在前面。
	if hs[0].Host != "new.example.com" {
		t.Fatalf("排序应为剩余时间长者在前，实际首位 %q", hs[0].Host)
	}
	if hs[0].ExpiresInSec <= 0 || hs[0].ExpiresInSec > int64(passthroughTTL.Seconds()) {
		t.Fatalf("剩余秒数不合理: %d", hs[0].ExpiresInSec)
	}
	// 过期的不该出现在列表里。
	tr.pass.Store("gone.example.com", time.Now().Add(-passthroughTTL-time.Minute))
	for _, h := range tr.PassthroughHosts() {
		if h.Host == "gone.example.com" {
			t.Fatal("已过期的主机不应出现在透传列表")
		}
	}
}

func TestSetVPSUpstreamHotApplies(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetVPSUpstream("socks5://127.0.0.1:1095", "kuaiyun.net.cn, itsmjodc8.zt-express.com"); err != nil {
		t.Fatalf("合法配置不应报错: %v", err)
	}
	if tr.vpsUpstream.Load() == nil || tr.vpsHosts.Load() == nil {
		t.Fatal("配置后分流指针应已就位（热更新，无需重启）")
	}
	if err := tr.SetVPSUpstream("ftp://bad", "x.com"); err == nil {
		t.Fatal("非法代理协议必须被拒绝，否则落库的坏配置会让下次启动整段失效")
	}
	// 清空即关闭分流。
	if err := tr.SetVPSUpstream("", ""); err != nil {
		t.Fatal(err)
	}
	if tr.vpsUpstream.Load() != nil {
		t.Fatal("清空后应关闭 VPS 分流")
	}
}
