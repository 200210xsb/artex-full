package server

import (
	"context"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// mcpProcCap 限制同时存活的 MCP 子进程数。0 = 不限。
//
// 为什么需要它：每次 agent run 都会把可见的 MCP server 重新连一遍
// （worker.go:411 → assembly.go:137），而 run 的并发数是「任务数 × workers」，
// 没有全局上限。实测单个 run 的 MCP 子进程合计约 249 MB（5 个 python ≈ 27 MB
// 各一个 + 1 个带 Chromium 的 ≈ 111 MB）。5 个任务 × 3 worker 就能把 30 个 python
// 同时拉起来，加上归档期的快照内存，直接把 cgroup 顶过 8.6 GB —— 627 的三次 OOM
// 就是这么发生的（anon-rss 8.2 GB / 8.3 GB / 4.1 GB）。
//
// 取 24 的依据：单任务 workers=3 × 6 个 stdio MCP = 18 必须能全开（否则任务自己
// 的 worker 互相挤掉工具）；而 OOM 当时的 36（30 python + 6 Chromium）是红线。
// 24 落在两者之间——单任务照常，再多一个 run 有 6 个余量，MCP 合计约 1.0 GB，
// 给归档/快照/LLM 留出 7.6 GB。调大之前先重测单进程内存。
//
// 超限时**不阻塞**，返回错误让调用方跳过这个 MCP：agent 少一组可选工具还能继续干活，
// 而卡在这里会让整个 run 停住、或者把进程撑爆。这与 traffic 那边「内存压力下
// fail-open 放行」是同一个取向：宁可少功能，不可崩溃。
var mcpProcCap = 24

// mcpProcs 是当前存活的 MCP 子进程数。
var mcpProcs atomic.Int64

// acquireMCPProc 占一个名额；超出上限返回 false。
func acquireMCPProc() bool {
	if mcpProcCap <= 0 {
		mcpProcs.Add(1)
		return true
	}
	for {
		cur := mcpProcs.Load()
		if cur >= int64(mcpProcCap) {
			return false
		}
		if mcpProcs.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// releaseMCPProc 归还名额。
func releaseMCPProc() { mcpProcs.Add(-1) }

// MCPProcSnapshot 返回当前存活数与上限，供状态接口/诊断使用。
func MCPProcSnapshot() (cur int64, cap int) { return mcpProcs.Load(), mcpProcCap }

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	// 只有 stdio 会拉起子进程；http/sse 只是网络连接，不占进程名额。
	if m.Transport == "stdio" {
		if !acquireMCPProc() {
			cur, cap := MCPProcSnapshot()
			return nil, fmt.Errorf("MCP 子进程已达上限（%d/%d），本次跳过 %q：agent 会少这组工具但可继续", cur, cap, m.Name)
		}
		cl, err := connectMCPStdio(ctx, m)
		if err != nil {
			releaseMCPProc()
			return nil, err
		}
		return &cappedMCPClient{mcpClient: cl}, nil
	}
	return connectMCPTransport(ctx, m)
}

// cappedMCPClient 在 Close 时归还进程名额（且只归还一次）。
type cappedMCPClient struct {
	mcpClient
	once sync.Once
}

func (c *cappedMCPClient) Close() error {
	err := c.mcpClient.Close()
	c.once.Do(releaseMCPProc)
	return err
}

func connectMCPStdio(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	if m.Command == "" {
		return nil, fmt.Errorf("stdio 传输缺少命令")
	}
	return mcp.NewStdioClient(ctx, m.Name, m.Command, jsonStrMap(m.Env), jsonStrSlice(m.Args)...)
}

func connectMCPTransport(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	switch m.Transport {
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http 传输缺少 URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization). "http" means auto:
		// Streamable HTTP first, legacy SSE when the server only speaks that
		// (Burp Suite rejects a session-less POST with 400 sessionId …).
		return mcphttp.NewAuto(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse 传输缺少 URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("未知传输方式 %q", m.Transport)
	}
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s 发现 %d 个工具并已缓存", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] 启动自动发现: 读取列表失败: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] 启动自动发现 %s 失败: %v", m.Name, err)
		}
		cancel()
	}
}
