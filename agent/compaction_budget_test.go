package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 造一个带 summary 的探索节点（summary 长度可控）。
func nodeWithSummary(id int64, summary string) *db.Node {
	payload, _ := json.Marshal(map[string]any{"summary": summary})
	return &db.Node{ID: id, Kind: db.KindFact, Payload: payload}
}

// §回归 2026-11-29：压缩块上千节点时整块一次提交 → provider 报
// 「Input exceeds the context limit (1048568 tokens)」→ 每轮重试 → 内存/swap 打满。
// 现在必须按输入预算切块，每块规模可控。
func TestSplitBlockByBudget_SplitsOversizedBlock(t *testing.T) {
	// 每个节点 summary 100KB（实测节点可能塞整段工具输出），10 个节点 = 1MB > 预算
	nodeByID := map[int64]*db.Node{}
	var members []int64
	for i := int64(1); i <= 10; i++ {
		nodeByID[i] = nodeWithSummary(i, strings.Repeat("x", 100_000))
		members = append(members, i)
	}
	b := block{Members: members, Anchors: []int64{99}}

	chunks := splitBlockByBudget(b, nodeByID)
	if len(chunks) < 2 {
		t.Fatalf("超预算的块应被切成多块，实际 %d 块", len(chunks))
	}
	seen := map[int64]bool{}
	for _, ch := range chunks {
		size := 0
		for _, m := range ch.Members {
			seen[m] = true
			size += len(nodeSummaryRaw(nodeByID[m])) + 64
		}
		if size > maxCompactionInputChars {
			t.Fatalf("切块后仍有块超预算：%d 字符 > %d", size, maxCompactionInputChars)
		}
	}
	if len(seen) != len(members) {
		t.Fatalf("切块不能丢成员：分到 %d 个，实际 %d 个", len(seen), len(members))
	}
}

// 小块不该被切。
func TestSplitBlockByBudget_KeepsSmallBlockIntact(t *testing.T) {
	nodeByID := map[int64]*db.Node{1: nodeWithSummary(1, "小结论"), 2: nodeWithSummary(2, "另一条")}
	b := block{Members: []int64{1, 2}, Anchors: []int64{7}}
	chunks := splitBlockByBudget(b, nodeByID)
	if len(chunks) != 1 {
		t.Fatalf("小块应保持一块，实际 %d 块", len(chunks))
	}
	if len(chunks[0].Members) != 2 || len(chunks[0].Anchors) != 1 {
		t.Fatalf("小块内容被改动：members=%v anchors=%v", chunks[0].Members, chunks[0].Anchors)
	}
}

// 单节点 summary 必须截断（prompt 规格要求「一句话」）。
func TestNodeSummary_TruncatesLongSummary(t *testing.T) {
	long := strings.Repeat("y", maxNodeSummaryChars*3)
	n := nodeWithSummary(1, long)
	got := nodeSummary(n)
	if len(got) > maxNodeSummaryChars+32 {
		t.Fatalf("summary 未被截断：%d 字符", len(got))
	}
	if !strings.Contains(got, "已截断") {
		t.Fatalf("截断应留标记，实际 %q", got)
	}
	if nodeSummaryRaw(n) != long {
		t.Fatalf("nodeSummaryRaw 应返回原文")
	}
}

// 失败块冷却：失败的块在冷却期内不再重试，过期后可以再试。
func TestFailedBlockCooldown(t *testing.T) {
	c := NewCompactor(nil, "m")
	b := block{Members: []int64{1, 2, 3}}
	if c.blockInCooldown(b) {
		t.Fatalf("未失败过的块不该在冷却期")
	}
	c.markBlockFailed(b)
	if !c.blockInCooldown(b) {
		t.Fatalf("失败后的块应进入冷却")
	}
	// 过期
	c.mu.Lock()
	c.failedBlocks[blockKey(b)] = time.Now().Add(-failedBlockCooldown - time.Minute)
	c.mu.Unlock()
	if c.blockInCooldown(b) {
		t.Fatalf("冷却过期的块应可重试")
	}
	c.markBlockFailed(b)
	c.clearBlockFailed(b)
	if c.blockInCooldown(b) {
		t.Fatalf("成功后应清掉冷却")
	}
}
