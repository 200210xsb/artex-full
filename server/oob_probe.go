package server

// 手动盲 SSRF / 盲 XXE 外带探测（页面侧）。
//
// 为什么放在这里而不是让页面直接调 MCP：MCP 子进程是 agent 侧的东西，人在页面上
// 要用得有一个「点一下就跑」的入口。这里把 OOB MCP 的 oob_probe 工具调起来，
// 并按人选的出口（直连 / 平台全局代理 / 某条 VPN 隧道）注入代理环境变量——
// 不注入的话请求会从 VPS 本机 IP 直发出去，和平台的出口口径不一致。
//
// 探测本身的能力都在 OOB MCP 里（载荷生成、托管 DTD、等回连、判定），这里只做
// 三件事：选出口 → 起 MCP → 调工具 → 把原文（原始请求/响应/判定）回给页面。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vpn"
	actool "github.com/Autumn-27/norma/tool"
)

// oobProbeRequest 是页面发来的探测参数。
type oobProbeRequest struct {
	Kind          string            `json:"kind"`           // ssrf | xxe
	URL           string            `json:"url"`            // 目标接口
	Method        string            `json:"method"`         // HTTP 方法
	Headers       map[string]string `json:"headers"`        // 附加请求头
	Param         string            `json:"param"`          // ssrf: 注入哪个参数
	BodyTemplate  string            `json:"body_template"`  // xxe: 自定义 XML 模板（{{payload}} 占位）
	File          string            `json:"file"`           // xxe: 读取的本地文件
	ExfilEncoding string            `json:"exfil_encoding"` // xxe: raw | php_base64
	Variant       string            `json:"variant"`        // 指定形态，不填则自动依次尝试
	Timeout       int               `json:"timeout"`        // 等待回连秒数
	Label         string            `json:"label"`
	Note          string            `json:"note"`
	// Egress 决定请求从哪出去：
	//   "" / "direct" → 直连（本机 IP）
	//   "global"      → 平台全局出口代理
	//   "vpn:<profileID>:<username>" → 走该 VPN 账号的隧道
	Egress string `json:"egress"`
}

// oobProbe handles POST /api/oob/probe.
func (s *Server) oobProbe(w http.ResponseWriter, r *http.Request) {
	var req oobProbeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	if req.Kind != "ssrf" && req.Kind != "xxe" {
		writeErr(w, 400, "kind 只能是 ssrf 或 xxe")
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		writeErr(w, 400, "缺少 url")
		return
	}
	if req.Timeout <= 0 {
		req.Timeout = 30
	}
	if req.Timeout > 300 {
		req.Timeout = 300
	}

	// 1) 选出口 → 得到要注入给 MCP 子进程的代理地址（空 = 直连）
	proxy, note, err := s.oobProbeEgress(r.Context(), req.Egress)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if note != "" {
		log.Printf("[oob-probe] %s", note)
	}

	// 2) 起 OOB MCP（stdio），把出口代理注进子进程环境
	text, err := s.callOOBProbe(r.Context(), proxy, req)
	if err != nil {
		writeErr(w, 502, "OOB 探测失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"result": text,
		"egress": proxy,
	})
}

// oobProbeEgress 把人选的出口解析成代理 URL。
func (s *Server) oobProbeEgress(ctx context.Context, egress string) (proxy string, note string, err error) {
	egress = strings.TrimSpace(egress)
	switch {
	case egress == "" || egress == "direct":
		return "", "直连（本机出口 IP）", nil
	case egress == "global":
		gp := strings.TrimSpace(s.m.ProxyAddr())
		if gp == "" {
			return "", "", fmt.Errorf("平台没有配置全局出口代理，无法按全局出口探测")
		}
		return gp, "走平台全局出口 " + gp, nil
	case strings.HasPrefix(egress, "vpn:"):
		parts := strings.SplitN(strings.TrimPrefix(egress, "vpn:"), ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
			return "", "", fmt.Errorf("vpn 出口格式应为 vpn:<profileID>:<账号>")
		}
		profID, perr := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
		if perr != nil {
			return "", "", fmt.Errorf("vpn profile id 非法")
		}
		user := strings.TrimSpace(parts[1])
		prof, derr := s.m.pg.VPNProfileByID(profID)
		if derr != nil || prof == nil {
			return "", "", fmt.Errorf("VPN 配置 %d 不存在", profID)
		}
		if !prof.Enabled {
			return "", "", fmt.Errorf("VPN 配置 %s 已禁用", prof.Name)
		}
		pass := prof.Password
		if user == "" {
			user = prof.Username
		}
		if user == "" {
			return "", "", fmt.Errorf("VPN 配置 %s 没有账号", prof.Name)
		}
		if s.m.vpnMgr == nil {
			return "", "", fmt.Errorf("当前平台不支持 VPN 出口")
		}
		buildCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		url, eerr := s.m.vpnMgr.Ensure(buildCtx, vpn.Profile{
			Key: vpnTunnelKey(prof.ID, user),
			ID:  prof.ID, Name: prof.Name, Raw: prof.OVPN,
			Username: user, Password: pass,
			ExpectEgress: prof.ExpectEgress,
		})
		if eerr != nil {
			return "", "", fmt.Errorf("VPN 隧道建立失败: %v", eerr)
		}
		return url, fmt.Sprintf("走 VPN 隧道 %s/%s → %s", prof.Name, user, url), nil
	default:
		return "", "", fmt.Errorf("未知的出口选择: %s", egress)
	}
}

// callOOBProbe 起一个 OOB MCP 子进程并调用 oob_probe 工具。
func (s *Server) callOOBProbe(ctx context.Context, proxy string, req oobProbeRequest) (string, error) {
	mcpRow, err := s.oobMCPConfig()
	if err != nil {
		return "", err
	}
	// 出口代理注进子进程环境：MCP 子进程继承 ARTEX 自己的环境（没有 HTTP_PROXY），
	// 不显式给就会从本机 IP 直发——和人以为的出口不一致。
	env := map[string]string{}
	for k, v := range jsonStrMap(mcpRow.Env) {
		env[k] = v
	}
	if proxy != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
			"http_proxy", "https_proxy", "all_proxy"} {
			env[k] = proxy
		}
		env["ARTEX_EGRESS_PROXY"] = proxy
		if _, ok := env["NO_PROXY"]; !ok {
			env["NO_PROXY"] = "127.0.0.1,localhost,::1"
			env["no_proxy"] = env["NO_PROXY"]
		}
	}
	withEnv := *mcpRow
	withEnv.Env = encodeJSON(env)

	callCtx, cancel := context.WithTimeout(ctx, time.Duration(req.Timeout+60)*time.Second)
	defer cancel()
	cl, err := connectMCP(callCtx, &withEnv)
	if err != nil {
		return "", fmt.Errorf("连接 OOB MCP 失败: %v", err)
	}
	defer cl.Close()

	tools, err := cl.Tools(callCtx)
	if err != nil {
		return "", fmt.Errorf("读取 OOB 工具列表失败: %v", err)
	}
	want := "mcp__" + withEnv.Name + "__oob_probe"
	var probeTool actool.CoreTool
	for _, t := range tools {
		if t.Name() == want {
			probeTool = t
			break
		}
	}
	if probeTool == nil {
		return "", fmt.Errorf("OOB MCP 没有 %s 工具（部署的 oob_mcp.py 可能不是最新版）", want)
	}

	args := map[string]any{
		"kind":   req.Kind,
		"url":    req.URL,
		"method": req.Method,
	}
	if req.Method == "" {
		if req.Kind == "xxe" {
			args["method"] = "POST"
		} else {
			args["method"] = "GET"
		}
	}
	if len(req.Headers) > 0 {
		args["headers"] = req.Headers
	}
	if req.Param != "" {
		args["param"] = req.Param
	}
	if req.BodyTemplate != "" {
		args["body_template"] = req.BodyTemplate
	}
	if req.File != "" {
		args["file"] = req.File
	}
	if req.ExfilEncoding != "" {
		args["exfil_encoding"] = req.ExfilEncoding
	}
	if req.Variant != "" {
		args["variant"] = req.Variant
	}
	args["timeout"] = req.Timeout
	if req.Label != "" {
		args["label"] = req.Label
	}
	if req.Note != "" {
		args["note"] = req.Note
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	res, err := probeTool.Call(callCtx, raw, &actool.ToolContext{WorkingDir: s.m.dir})
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, blk := range res.Content {
		if blk.Type == "text" {
			sb.WriteString(blk.Text)
		}
	}
	out := strings.TrimSpace(sb.String())
	if out == "" {
		out = "（OOB 探测没有返回内容）"
	}
	return out, nil
}

// oobMCPConfig 找到 OOB MCP 的启动配置（命令 + 参数）。
func (s *Server) oobMCPConfig() (*db.MCPServer, error) {
	all, err := s.m.pg.ListMCP()
	if err != nil {
		return nil, fmt.Errorf("读取 MCP 列表失败: %v", err)
	}
	for i := range all {
		if strings.EqualFold(all[i].Name, "OOB") {
			if !all[i].Enabled {
				return nil, fmt.Errorf("OOB MCP 已禁用")
			}
			return all[i], nil
		}
	}
	return nil, fmt.Errorf("没有找到 OOB MCP 配置")
}

// ensure os is referenced (kept for future direct-file access)
var _ = os.Getenv
