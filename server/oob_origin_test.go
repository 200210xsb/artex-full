// 详情接口必须返回 origin 的回归测试。
//
// 缺陷来历：oobHitDetail 的 SELECT 漏了 origin 列，导致
//
//	· 库里 origin='payload'
//	· 列表接口 /api/oob/hits 返回 "payload"
//	· 详情接口 /api/oob/hits/{id} 返回 ""
//
// 前端在详情页因此无法区分「载荷回连」与「外部来访」。
//
// 本测试的要点：断言打在**详情 handler 的真实输出**上（而不是我手写的结构体），
// 因为旧代码的 oobHit 结构体本来就有 Origin 字段 —— 字段存在但没被填充，
// 只测结构体会完全测不出来。这正是第 4 条教训（测真实产出，不测自己造的输入）。
package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
)

// TestOOBHitDetailReturnsOrigin 用真实 OOB 库验证详情接口的 origin
// 不为空，且与库内真值一致。
func TestOOBHitDetailReturnsOrigin(t *testing.T) {
	if _, err := os.Stat(oobDBPath()); err != nil {
		t.Skipf("OOB 库不可用（%v）", err)
	}

	db, err := oobOpenDB()
	if err != nil {
		t.Skipf("打开 OOB 库失败：%v", err)
	}
	defer db.Close()

	// 每种 origin 取一条代表（此处正是缺陷点：详情曾把它们都返回成空串）
	rows, err := db.Query(`SELECT COALESCE(origin,'payload') AS o, MIN(id)
	                       FROM hits GROUP BY o ORDER BY o`)
	if err != nil {
		t.Skipf("查询 hits 失败：%v", err)
	}
	defer rows.Close()

	type sample struct {
		id   int64
		want string
	}
	var samples []sample
	for rows.Next() {
		var origin string
		var id int64
		if err := rows.Scan(&origin, &id); err != nil {
			t.Fatalf("扫描失败：%v", err)
		}
		samples = append(samples, sample{id: id, want: origin})
	}
	if len(samples) == 0 {
		t.Skip("库里没有命中")
	}

	s := &Server{}
	checked := 0
	for _, sm := range samples {
		idStr := strconv.FormatInt(sm.id, 10)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/oob/hits/"+idStr, nil)
		req.SetPathValue("id", idStr)
		s.oobHitDetail(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("#%d 详情非 200（%d）：%s", sm.id, rec.Code, rec.Body.String())
		}
		var payload struct {
			Hit oobHit `json:"hit"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("#%d 响应解析失败：%v", sm.id, err)
		}
		if payload.Hit.Origin == "" {
			t.Errorf("#%d 详情 origin 为空（库内为 %q）—— SELECT 是否又漏了 origin 列？",
				sm.id, sm.want)
			continue
		}
		if payload.Hit.Origin != sm.want {
			t.Errorf("#%d 详情 origin=%q，与库内 %q 不一致",
				sm.id, payload.Hit.Origin, sm.want)
			continue
		}
		checked++
	}
	t.Logf("已用 %d 种 origin 验证详情接口", checked)
}
