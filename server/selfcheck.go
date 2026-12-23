package server

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"time"
)

// 自检（GET /api/selfcheck）——比 /api/health 深一层。
//
// 为什么不能改 /api/health：它是监控与反代探活用的（见 basicauth.go 白名单），
// 语义是"进程活着"。若给它加上依赖检查，PG 抖动就会让监控把整个实例判死并重启，
// 反而放大故障。所以保留原端点不动，另开一个"依赖是否健康"的端点，供人和运维看。
//
// 设计原则：
//   - 只读：不写任何状态，不会因为自检而产生副作用（可在生产随便调）。
//   - 分项上报：每项独立给出 ok/detail，一个坏了不影响其它项的判定，
//     避免"数据库挂了"掩盖"流量库也挂了"。
//   - 整体状态码有意义：全好 200；有关键项坏 503。降级项只警告不改变状态码，
//     否则监控会因"某个可选组件不可用"而误报整个服务不可用。
//   - 不泄漏敏感信息：只报可达性与规模，不报 DSN、密钥、路径细节。

type selfCheckItem struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	Fatal  bool   `json:"-"` // 是否算关键项（决定整体状态码）
}

type selfCheckReport struct {
	OK        bool            `json:"ok"`
	Service   string          `json:"service"`
	Version   string          `json:"version"`
	CheckedAt string          `json:"checked_at"`
	Items     []selfCheckItem `json:"items"`
	Problems  []string        `json:"problems,omitempty"`
}

// GET /api/selfcheck
func (s *Server) selfCheck(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	items := []selfCheckItem{
		s.checkDatabase(ctx),
		s.checkTrafficStore(ctx),
		s.checkDataDir(),
		s.checkRunGate(),
		s.checkMCPProcs(),
	}

	report := selfCheckReport{
		OK:        true,
		Service:   "artex",
		Version:   BuildVersion,
		CheckedAt: time.Now().Format(time.RFC3339),
		Items:     items,
	}
	fatalBad := false
	for _, it := range items {
		if it.OK {
			continue
		}
		report.Problems = append(report.Problems, it.Name+"："+it.Detail)
		if it.Fatal {
			fatalBad = true
		}
	}
	report.OK = !fatalBad

	code := http.StatusOK
	if fatalBad {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, report)
}

// checkDatabase：PG 是唯一的关键依赖，连不上等于任务元数据全不可用。
func (s *Server) checkDatabase(ctx context.Context) selfCheckItem {
	it := selfCheckItem{Name: "postgres", Fatal: true}
	pg := s.m.PG()
	if pg == nil {
		it.Detail = "未初始化（数据库配置缺失）"
		return it
	}
	start := time.Now()
	if err := pg.PingContext(ctx); err != nil {
		it.Detail = "ping 失败：" + err.Error()
		return it
	}
	// 顺带确认能真的查（连接池里拿到的是可用连接，而不只是 TCP 通）
	var n int
	if err := pg.QueryRowContext(ctx, `SELECT 1`).Scan(&n); err != nil {
		it.Detail = "查询失败：" + err.Error()
		return it
	}
	it.OK = true
	it.Detail = "可达，耗时 " + time.Since(start).Truncate(time.Millisecond).String()
	return it
}

// checkTrafficStore：流量索引是 SQLite。坏了不会让任务无法运行，
// 但会让"漏洞复核"失去依据 —— 算降级项，不改变整体状态码。
func (s *Server) checkTrafficStore(ctx context.Context) selfCheckItem {
	it := selfCheckItem{Name: "traffic_index"}
	tr := s.m.Traffic()
	if tr == nil {
		// 关闭抓包是合法配置（settings.traffic_capture=false），不是故障。
		// 必须显式置 OK：否则这一项会被计入 problems，正常配置变成假告警。
		it.OK = true
		it.Detail = "未启用（traffic_capture 关闭）"
		return it
	}
	if _, err := tr.Count(); err != nil {
		it.Detail = "索引不可读：" + err.Error()
		return it
	}
	it.OK = true
	it.Detail = "可读"
	return it
}

// checkDataDir：数据目录必须可写，否则归档/证据/抓包落盘会在运行中途才失败。
func (s *Server) checkDataDir() selfCheckItem {
	it := selfCheckItem{Name: "data_dir", Fatal: true}
	dir := s.m.dir // 同包私有字段，无访问器
	if dir == "" {
		it.Detail = "未配置"
		return it
	}
	f, err := os.CreateTemp(dir, ".selfcheck-*")
	if err != nil {
		it.Detail = "不可写：" + err.Error()
		return it
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name) // 立刻清理，不留痕迹
	it.OK = true
	it.Detail = "可写"
	return it
}

// checkRunGate：全局 run 闸门是否已逼近上限。逼近不算故障，但要让人看见——
// 627 的 OOM 就是并发 run 堆到 15 造成的，能看到"快满了"就能提前干预。
func (s *Server) checkRunGate() selfCheckItem {
	it := selfCheckItem{Name: "agent_run_gate"}
	if s.engine == nil {
		it.Detail = "引擎未初始化"
		return it
	}
	running, limit := s.engine.RunGateSnapshot()
	it.OK = true
	it.Detail = strconv.Itoa(running) + "/" + strconv.Itoa(limit) + " 在跑"
	if limit > 0 && running >= limit {
		it.Detail += "（已达上限，新 run 正在排队）"
	}
	return it
}

// checkMCPProcs：MCP 子进程占用。同样只是观测项。
func (s *Server) checkMCPProcs() selfCheckItem {
	it := selfCheckItem{Name: "mcp_procs"}
	cur, cap := MCPProcSnapshot()
	it.OK = true
	it.Detail = strconv.Itoa(int(cur)) + "/" + strconv.Itoa(cap) + " 子进程"
	if cap > 0 && int(cur) >= cap {
		it.Detail += "（已达上限，本次跳过部分工具发现）"
	}
	return it
}
