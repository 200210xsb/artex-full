package llm

import (
	"net/http"
	"testing"
)

// 连接池必须比 Go 默认值大：默认 MaxIdleConnsPerHost=2，对"单网关 + 高并发"
// 的 LLM 调用会造成大量建连/断连，生产实测 TIME_WAIT 峰值 767 而 ulimit -n 仅 1024。
func TestDefaultHTTPClientRaisesIdlePool(t *testing.T) {
	c, err := defaultHTTPClient("")
	if err != nil {
		t.Fatalf("构造失败: %v", err)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport 类型异常: %T", c.Transport)
	}
	if tr.MaxIdleConnsPerHost < 16 {
		t.Fatalf("MaxIdleConnsPerHost 应 >=16，实得 %d", tr.MaxIdleConnsPerHost)
	}
	if tr.MaxIdleConns < 256 {
		t.Fatalf("MaxIdleConns 应 >=256，实得 %d", tr.MaxIdleConns)
	}
}

// 既有防护不能被"优化连接复用"顺手丢掉：上游挂起保护、握手超时、空闲回收
// 都是前人有理由的设置，改池参数不该影响它们。
func TestDefaultHTTPClientKeepsExistingGuards(t *testing.T) {
	c, err := defaultHTTPClient("")
	if err != nil {
		t.Fatal(err)
	}
	tr := c.Transport.(*http.Transport)
	if tr.ResponseHeaderTimeout <= 0 {
		t.Fatal("ResponseHeaderTimeout 丢失：上游挂起会永久阻塞调用方 goroutine")
	}
	if tr.TLSHandshakeTimeout <= 0 {
		t.Fatal("TLSHandshakeTimeout 丢失")
	}
	if tr.IdleConnTimeout <= 0 {
		t.Fatal("IdleConnTimeout 丢失")
	}
}

// 带代理时也必须设置池参数（代理场景同样是高频单 host）。
func TestDefaultHTTPClientProxyStillPools(t *testing.T) {
	c, err := defaultHTTPClient("http://127.0.0.1:1080")
	if err != nil {
		t.Fatalf("带代理构造失败: %v", err)
	}
	tr := c.Transport.(*http.Transport)
	if tr.MaxIdleConnsPerHost < 16 {
		t.Fatalf("带代理时也应抬高空闲池，实得 %d", tr.MaxIdleConnsPerHost)
	}
	if tr.Proxy == nil {
		t.Fatal("代理必须生效")
	}
}

// 非法代理仍要报错（原有校验不能因改动而失效）。
func TestDefaultHTTPClientRejectsBadProxy(t *testing.T) {
	if _, err := defaultHTTPClient("127.0.0.1:1080"); err == nil {
		t.Fatal("缺 scheme 的代理应报错")
	}
	if _, err := defaultHTTPClient("ftp://127.0.0.1:1080"); err == nil {
		t.Fatal("不支持的 scheme 应报错")
	}
}
