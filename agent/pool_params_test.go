package agent

import (
	"net/http"
	"testing"
)

// agent 侧的 LLM client 同样必须有足够的空闲连接：
// worker 池会并发打同一个网关，默认 2 条会反复建连。
func TestQuotaAwareClientRaisesIdlePool(t *testing.T) {
	c, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatalf("构造失败: %v", err)
	}
	qa, ok := c.Transport.(quotaAwareTransport)
	if !ok {
		t.Fatalf("Transport 类型应为 quotaAwareTransport，实得 %T", c.Transport)
	}
	tr, ok := qa.base.(*http.Transport)
	if !ok {
		t.Fatalf("base 类型异常: %T", qa.base)
	}
	if tr.MaxIdleConnsPerHost < 16 {
		t.Fatalf("MaxIdleConnsPerHost 应 >=16，实得 %d", tr.MaxIdleConnsPerHost)
	}
	if tr.MaxIdleConns < 256 {
		t.Fatalf("MaxIdleConns 应 >=256，实得 %d", tr.MaxIdleConns)
	}
}

// 既有防护不能被顺手丢掉。
func TestQuotaAwareClientKeepsGuards(t *testing.T) {
	c, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	qa := c.Transport.(quotaAwareTransport)
	tr := qa.base.(*http.Transport)
	if tr.ResponseHeaderTimeout <= 0 {
		t.Fatal("ResponseHeaderTimeout 丢失：上游挂起会永久阻塞")
	}
	if tr.IdleConnTimeout <= 0 {
		t.Fatal("IdleConnTimeout 丢失")
	}
}

// proxy 为空时必须直连，不能回退环境变量代理——原有语义，改动不该破坏。
func TestQuotaAwareClientEmptyProxyStaysDirect(t *testing.T) {
	c, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	qa := c.Transport.(quotaAwareTransport)
	tr := qa.base.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("空 proxy 必须直连（Proxy=nil），否则会误走 HTTP_PROXY 环境变量")
	}
}

// 非法代理仍要报错。
func TestQuotaAwareClientRejectsBadProxy(t *testing.T) {
	if _, err := quotaAwareHTTPClient("127.0.0.1:1080", ""); err == nil {
		t.Fatal("缺 scheme 应报错")
	}
	if _, err := quotaAwareHTTPClient("ftp://x:1", ""); err == nil {
		t.Fatal("不支持 scheme 应报错")
	}
}
