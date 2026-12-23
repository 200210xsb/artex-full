package traffic

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type logSink struct {
	mu *sync.Mutex
	b  *strings.Builder
}

func (w *logSink) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// 回归：socks5 上游拨号失败时，go-mitmproxy v1.9.2 的 helper.GetProxyConn 会对
// nil 的 net.Conn 调用 Close()，触发 nil pointer dereference。
//
// 这个 panic 发生在代理自身的 goroutine 里，被 net/http 的 per-connection
// recover 吞掉，客户端只看到「连接被重置」——所以只断言「请求报错」测不出来
// （实测在 v1.9.2 上也能通过，是无效断言）。必须断言日志里没有 panic。
//
// 生产后果：全局出口配成不可用 socks5 时（本项目曾是 socks5://127.0.0.1:7890，
// 该端口并不存在），每条需要走出口的 HTTPS 请求都 panic → 连接丢弃、流量不
// 落库 → 漏洞页面显示「流量证据 0 条」。
func TestRecordingProxySurvivesDeadSocks5Upstream(t *testing.T) {
	var mu sync.Mutex
	var sb strings.Builder
	log.SetOutput(&logSink{mu: &mu, b: &sb})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	// Open 不会自动开始监听，且 "127.0.0.1:0" 这种系统分配端口拿不到真实地址，
	// 所以先占一个空闲端口、释放、再让代理绑到它。
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { tr.Close() })
	// Start 是阻塞的 accept 循环（见 traffic.go:467 注释），必须放到 goroutine 里跑。
	go func() {
		if err := tr.Start(); err != nil {
			t.Logf("Start 退出: %v", err)
		}
	}()
	// 等端口真正开始监听，避免第一条请求撞在 bind 之前。
	waitListening(t, addr)

	// 127.0.0.1:1 是保留端口，不会有服务监听：socks5 拨号必然失败。
	if err := tr.SetUpstreamProxy("socks5://127.0.0.1:1"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	// 强制把目标划给出口：否则 preferDirect 的直连探测会决定走直连，
	// 根本到不了 socks5 那段代码（探测不可路由地址会被队列超时放行成直连）。
	tr.SetEgressRules("", "example.com")

	proxyURL, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	for _, target := range []string{"https://example.com/probe", "https://example.com/probe2"} {
		req, _ := http.NewRequest("GET", target, nil)
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
		}
	}

	time.Sleep(400 * time.Millisecond)

	mu.Lock()
	captured := sb.String()
	mu.Unlock()

	if strings.Contains(captured, "nil pointer dereference") || strings.Contains(captured, "panic serving") {
		t.Fatalf("socks5 拨号失败触发了 nil pointer panic（v1.9.2 的 nil Close 缺陷）:\n%s", captured)
	}
}

// waitListening 轮询直到 addr 接受连接或超时。
func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("代理 %s 未在 5 秒内开始监听", addr)
}
