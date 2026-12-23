package llm

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// 这条测试测的不是"参数设了多少"，而是"连接真的被复用了吗"。
// 参数写对不等于运行时复用：复用还受 DisableKeepAlives、响应体未读尽、
// IdleConnTimeout 等影响。只有实测连接数能证明。
func TestDefaultHTTPClientActuallyReusesConnections(t *testing.T) {
	var mu sync.Mutex
	remotes := map[string]struct{}{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remotes[r.RemoteAddr] = struct{}{}
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	c, err := defaultHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}

	const total, conc = 40, 8
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			resp, err := c.Get(srv.URL)
			if err != nil {
				t.Errorf("请求失败: %v", err)
				return
			}
			// 必须读尽再关，否则连接不会归还空闲池——这是最常见的"假复用"
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}()
	}
	wg.Wait()

	mu.Lock()
	n := len(remotes)
	mu.Unlock()

	// 阈值来自实测 A/B：默认池(2) 建 17 条，抬到 16 后建 9 条。
	// 卡在 12 条（>9 留抖动余量，<17 能抓住回归）。若只判 "n < total"，
	// 默认值下的 17 条同样满足，这条测试就抓不住"池被改回去"的回归。
	if n > 12 {
		t.Fatalf("%d 次请求建立了 %d 条连接（期望 <=12）：空闲连接池被调回默认值了", total, n)
	}
	t.Logf("%d 次并发(深度%d)请求实际建立 %d 条连接，复用率 %.0f%%", total, conc, n, 100*(1-float64(n)/float64(total)))
}
