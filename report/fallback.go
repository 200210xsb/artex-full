package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// FallbackFindingReport 渲染「报告撰写未能完成」时的兜底报告。
//
// 为什么存在：漏洞报告由 reporter agent 写成，而它的模型调用可能连续失败（上游
// 集中转站的 429 并发限流、5xx、断流）。没有这层兜底时，一次抖动就会让漏洞详情页
// 永远只剩登记时的 evidence 正文——也就是用户看到的「就一个 PoC」。兜底报告只做
// 排版，不做推断：概述、证据、已绑定的流量原样搬进报告结构，并在开头明确标注
// 这是系统自动整理、不是模型撰写的成品。
func FallbackFindingReport(f *db.DBFinding, traffic *db.FindingTraffic, now time.Time) string {
	if f == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", findingTitle(f))
	b.WriteString("> **说明**：报告撰写 agent 的模型调用连续失败（上游限流或故障），系统已按漏洞登记内容自动整理本报告。")
	b.WriteString("以下内容全部来自登记时提交的概述与证据，未补充、未推断；上游恢复后可在漏洞页面重新生成完整报告。\n\n")

	b.WriteString("## 基本信息\n\n")
	fmt.Fprintf(&b, "- **漏洞编号**：%d\n", f.ID)
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **严重等级**：%s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
	}
	fmt.Fprintf(&b, "- **登记时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **整理时间**：%s\n\n", now.Format("2006-01-02 15:04:05"))

	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 概述\n\n%s\n\n", s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## 证据\n\n```\n%s\n```\n\n", e)
	}

	if traffic != nil && len(traffic.Bindings) > 0 {
		b.WriteString("## 关联流量证据\n\n")
		fmt.Fprintf(&b, "已绑定 %d 条流量证据（导出包内含完整请求/响应正文）。\n\n", len(traffic.Bindings))
		for i, bd := range traffic.Bindings {
			snap := bd.Snapshot
			fmt.Fprintf(&b, "%d. **%s** `%s %s`", i+1, nz(bd.Role, "supporting"), nz(snap.Method, "?"), nz(snap.URL, ""))
			if snap.Status != 0 {
				fmt.Fprintf(&b, " → %d", snap.Status)
			}
			b.WriteString("\n")
			if note := strings.TrimSpace(bd.Note); note != "" {
				fmt.Fprintf(&b, "   - 说明：%s\n", note)
			}
		}
		b.WriteString("\n")
	} else {
		b.WriteString("## 关联流量证据\n\n")
		b.WriteString("_本条漏洞尚未绑定流量证据。若复现过程中有经录制代理抓到的请求/响应，可在漏洞页面手工关联；")
		b.WriteString("仅带外回连（OOB）或无 HTTP 交互的情形，证据以上一节的文字与命令输出为准。_\n\n")
	}

	b.WriteString("## 修复建议\n\n")
	b.WriteString("_本节由报告撰写 agent 生成，本次未能产出。请参考证据中的请求/响应与命令输出评估影响面并制定修复方案；上游恢复后可重新生成完整报告。_\n")
	return b.String()
}
