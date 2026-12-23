package agent

import (
	"os"
	"strconv"
	"time"
)

// 与 norma/llm 同义的 LLM 上游超时（agent 侧自建客户端时使用）。
var (
	llmResponseHeaderTimeout = agentEnvSeconds("ARTEX_LLM_HEADER_TIMEOUT", 120)
	llmTLSHandshakeTimeout   = agentEnvSeconds("ARTEX_LLM_HANDSHAKE_TIMEOUT", 15)
	llmIdleConnTimeout       = agentEnvSeconds("ARTEX_LLM_IDLE_CONN_TIMEOUT", 90)
)

func agentEnvSeconds(key string, def int) time.Duration {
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
