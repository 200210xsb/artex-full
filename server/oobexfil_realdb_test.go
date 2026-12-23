// 生产库真实数据回归：用只读快照跑全部判据，钉住"一次都不许错"的边界。
//
// 为什么需要这个测试（而不是只靠 oobexfil_test.go 的 12 个案例）：
//
//	那 12 个是我挑出来的代表性样本。真实库有 372 条命中，形态远比我想到的多。
//	本测试把真实库整个喂进去，断言三件事：
//	  1. origin=external 的扫描噪声，一条都不能被判成"有数据"
//	  2. 已知基线命中的结论必须与人工核对的结果一致
//	  3. 提取结果必须是确定性的（同一输入重复跑结果不变）
//
// 数据来源：/opt/artex/data/oob/oob.db 的只读快照（不连生产库、不加索引、不改表）。
// 快照缺失时 SKIP —— 不因为"没数据"就假装通过。
package server

import (
	"database/sql"
	"os"
	"testing"

	_ "modernc.org/sqlite"
)

const oobSnapshotPath = "/opt/artex/data/oob/oob.db"

// TestOOBExfilAgainstRealProductionData 用真实生产库的每条命中验证提取器。
func TestOOBExfilAgainstRealProductionData(t *testing.T) {
	if _, err := os.Stat(oobSnapshotPath); err != nil {
		t.Skipf("真实 OOB 库不可用（%v），跳过；此测试需要只读快照", err)
	}

	db, err := sql.Open("sqlite", "file:"+oobSnapshotPath+"?mode=ro")
	if err != nil {
		t.Skipf("打开只读 OOB 库失败：%v", err)
	}
	defer db.Close()

	rows, err := db.Query(`SELECT id, origin, path, query, body FROM hits ORDER BY id`)
	if err != nil {
		t.Skipf("查询 hits 失败：%v", err)
	}
	defer rows.Close()

	type hit struct {
		id                        int64
		origin, path, query, body string
	}
	var all []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.id, &h.origin, &h.path, &h.query, &h.body); err != nil {
			t.Fatalf("扫描行失败：%v", err)
		}
		all = append(all, h)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历行失败：%v", err)
	}
	if len(all) < 100 {
		t.Skipf("快照只有 %d 条命中，样本不足，跳过", len(all))
	}

	// ── 1. 外部扫描噪声零误判 ──
	// 这是本批最危险的回归点：宁可漏报，不可把扫描器路径当成"带回来数据"。
	externalChecked := 0
	for _, h := range all {
		if h.origin != "external" {
			continue
		}
		externalChecked++
		got := extractOOBExfil(h.path, h.query, "")
		if got.Present {
			t.Errorf("#%d origin=external 被判成有数据：path=%q query=%q → raw=%q",
				h.id, h.path, h.query, got.Raw)
		}
	}
	if externalChecked == 0 {
		t.Skip("快照里没有 external 命中，无法验证误判边界")
	}
	t.Logf("已用 %d 条外部扫描命中验证零误判", externalChecked)

	// ── 2. 已知基线：这些是形态探测回连，必须判"无数据" ──
	// 来自实际排查：它们的路径末段是变体名，若只看"末段像不像数据"就会误判。
	baselineVariants := map[string]bool{
		"baseline": true, "selftest": true, "xxe_control": true,
		"channelcheck": true, "infracheck": true, "controlcap": true,
	}
	for _, h := range all {
		seg := lastSegment(h.path)
		if !baselineVariants[seg] {
			continue
		}
		if got := extractOOBExfil(h.path, h.query, ""); got.Present {
			t.Errorf("#%d 变体名 %q 被判成有数据（query=%q）", h.id, seg, h.query)
		}
	}

	// ── 3. 确定性：同一输入跑两次必须完全一致 ──
	// 防止将来引入 map 迭代顺序、随机化之类的非确定性。
	for _, h := range all {
		a := extractOOBExfil(h.path, h.query, "")
		b := extractOOBExfil(h.path, h.query, "")
		if a != b {
			t.Errorf("#%d 两次提取结果不同：%+v vs %+v", h.id, a, b)
		}
	}

	// ── 4. 真实数据必须能被认出来（正向覆盖）──
	// 至少要有若干条 payload 命中被判出数据，否则说明规则退化到"全都不认"。
	payloadWithData := 0
	for _, h := range all {
		if h.origin != "payload" {
			continue
		}
		if got := extractOOBExfil(h.path, h.query, ""); got.Present {
			payloadWithData++
		}
	}
	if payloadWithData == 0 {
		t.Error("payload 命中里一条数据都没认出来 —— 规则可能退化了")
	}
	t.Logf("payload 命中识别出数据：%d 条（共 %d 条命中）", payloadWithData, len(all))
}

func lastSegment(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[i+1:]
		}
	}
	return p
}
