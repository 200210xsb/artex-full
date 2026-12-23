package server

import (
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 「零漏洞不许判完成」硬闸（2026-12-11 加）。
//
// 背景：planner 把所有 goals 都 prove_goal 成 met 之后，engine 会直接 SetTaskStatus("done")
// 并取消在跑的 worker。但 met 完全可能只来自"覆盖/穷尽结论"——一条真实漏洞都没有。这时
// done 会让 planner 永久停摆（终态不再规划），只有人工加目标才能复活，表现出来就是
// "没完成目标却永久停了"。
//
// 规则：met 且 findings == 0 → 不置 done，改为暂停（paused）等人工确认；有 findings 时
// 行为与原来完全一致。
var abortPausedNoFindings = &agent.AbortCause{
	Code:  "paused_no_findings",
	Short: "目标判定达成但零漏洞，硬闸转暂停",
	Text:  "规划者把全部目标判为达成，但任务没有任何已确认漏洞（findings=0）。按硬闸规则不置 done，改转暂停等待人工确认；恢复后规划者会重新评估目标。",
}

// findingCount 返回本任务已确认漏洞（图上的 KindFinding 节点）数量。
// 读库失败返回 -1：调用方只在明确等于 0 时才拦截，避免把读错误当成"零漏洞"。
func (t *Task) findingCount() int {
	if t == nil || t.Store == nil {
		return -1
	}
	fnd, err := t.Store.ListByKind(db.KindFinding, 1000)
	if err != nil {
		return -1
	}
	return len(fnd)
}

// pauseForNoFindings 把"目标全 met 但零漏洞"的任务转成暂停，并留一条 system 活动给 UI。
func (e *Engine) pauseForNoFindings(t *Task) {
	log.Printf("[hardgate] task %s 目标判 met 但 findings=0 —— 不置 done，转暂停待人工确认", t.ID)
	e.Pause(t.ID, abortPausedNoFindings)
	if err := e.m.ApplyTaskPause(t.ID); err != nil {
		log.Printf("[hardgate] task %s 转暂停落库失败: %v", t.ID, err)
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "【硬闸】规划者判定目标全部达成，但本次任务没有任何已确认漏洞，因此不置为完成、已转暂停：请确认是「确实无漏洞」还是「覆盖结论下得太早」。确认无漏洞可直接归档/删除；要继续就在目标管理里补一条目标或点继续。"})
}
