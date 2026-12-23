package llm

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

// LLM 上游超时。三项都可由环境变量覆盖（单位：秒），默认适合长思考型模型。
//
//	ARTEX_LLM_HEADER_TIMEOUT    建连后等待响应头的上限
//	ARTEX_LLM_HANDSHAKE_TIMEOUT TLS 握手上限
//	ARTEX_LLM_IDLE_CONN_TIMEOUT 空闲连接上限
//	ARTEX_LLM_IDLE_TIMEOUT      流式正文两次数据之间的静默上限
var (
	llmResponseHeaderTimeout = envSeconds("ARTEX_LLM_HEADER_TIMEOUT", 120)
	llmTLSHandshakeTimeout   = envSeconds("ARTEX_LLM_HANDSHAKE_TIMEOUT", 15)
	llmIdleConnTimeout       = envSeconds("ARTEX_LLM_IDLE_CONN_TIMEOUT", 90)
	llmIdleTimeout           = envSeconds("ARTEX_LLM_IDLE_TIMEOUT", 180)
)

func envSeconds(key string, def int) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return time.Duration(def) * time.Second
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return time.Duration(def) * time.Second
	}
	return time.Duration(n) * time.Second
}

// idleTimeoutBody 给响应体套一层「静默超时」：两次 Read 之间如果超过 idle
// 没有任何数据，就主动关闭连接并报错，避免流式响应中途断流后永久挂死。
type idleTimeoutBody struct {
	rc   io.ReadCloser
	idle time.Duration
}

func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	buf := make([]byte, len(p))
	type result struct {
		n   int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		n, err := b.rc.Read(buf)
		ch <- result{n, err}
	}()
	select {
	case r := <-ch:
		copy(p, buf[:r.n])
		return r.n, r.err
	case <-time.After(b.idle):
		b.rc.Close()
		return 0, fmt.Errorf("llm: idle timeout after %s with no data from upstream", b.idle)
	}
}

func (b *idleTimeoutBody) Close() error { return b.rc.Close() }
