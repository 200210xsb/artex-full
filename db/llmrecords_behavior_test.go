package db

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// 这些测试锁的是 ListLLMRecords / DeleteLLMRecords 的**既有行为**（此前无任何测试）。
// 写它们是因为该路径有一处值得保护的设计：task_id 是 text 且允许为 NULL，
// 过滤条件统一写成 COALESCE(task_id,'') = $1，所以 "" 只能匹配 NULL/空串，
// 不能变成"不过滤"。若将来有人为了性能把 COALESCE 去掉、或改写成 task_id=$1，
// NULL 行就会漏掉，任务视图里会凭空少记录——这类回归从界面上很难发现。

// setupLLMRecords 打开测试库（经 testdb.Guard，只会是测试库），
// 并在测试结束时删掉本测试造的行。
//
// 不套事务的原因：ListLLMRecords / DeleteLLMRecords 走的是 d.Exec（连接池上
// 的独立连接），事务里的写入对它们不可见；要让它们可见就得改产品代码，
// 测试不该为了清理去改被测路径。改用唯一前缀 + 显式清理，语义等价且更诚实。
func setupLLMRecords(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		d.Close()
		t.Fatalf("ensure llm_records: %v", err)
	}
	prefix := uniqueTask(t)
	t.Cleanup(func() {
		// 清掉本测试造的所有行（含 -other / -keep 等后缀变体）
		// COALESCE 让 task_id IS NULL 的行也能被 'prefix%' 命中并删除
		if _, err := d.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'') LIKE $1`, prefix+"%"); err != nil {
			t.Logf("cleanup llm_records: %v", err)
		}
		// 探针行的 task_id 是 NULL，匹配不到上面的 LIKE，必须按 model 单独清。
		// 漏清会让每次运行都累积一条，下次的前置条件就会失败（真踩过）。
		if _, err := d.Exec(`DELETE FROM llm_records WHERE model LIKE $1 OR model LIKE $2`,
			"m-null-probe%", "m-orphan-probe%"); err != nil {
			t.Logf("cleanup probe: %v", err)
		}
		d.Close()
	})
	return d
}

// 用唯一前缀隔离：db 包的测试跑在共享库里，不能假定整张表是空的。
//
// 为什么不能只用 t.Name()：重复执行同一测试会得到相同名字，一旦前一次
// 清理没跑完（进程被杀、panic），本次就会读到残留行而随机失败。
// 加纳秒时间戳让每次运行都唯一，前缀仍含 t.Name() 便于人工排查。
func uniqueTask(t *testing.T) string {
	t.Helper()
	// 同一测试内必须始终返回同一个值：setupLLMRecords 用它算清理前缀，
	// 测试体又用它当 task_id。若每次调用都带新时间戳，两者会不相等，
	// cleanup 就永远删不到自己刚写的行（导致库里持续累积残留）。
	uniqueOnce.Lock()
	defer uniqueOnce.Unlock()
	if v, ok := uniqueByTest[t.Name()]; ok {
		return v
	}
	v := fmt.Sprintf("t-%s-%d", t.Name(), time.Now().UnixNano())
	uniqueByTest[t.Name()] = v
	return v
}

var (
	uniqueOnce   sync.Mutex
	uniqueByTest = map[string]string{}
)

func insertLLMRecord(t *testing.T, d *DB, taskID any, model string) {
	t.Helper()
	if _, err := d.Exec(
		`INSERT INTO llm_records (model, task_id, session_id, status) VALUES ($1,$2,$3,'ok')`,
		model, taskID, "sess-"+model); err != nil {
		t.Fatalf("insert: %v", err)
	}
}

// 按 task 过滤只返回该 task 的行。
func TestListLLMRecordsFiltersByTask(t *testing.T) {
	d := setupLLMRecords(t)

	task := uniqueTask(t)
	insertLLMRecord(t, d, task, "m-a")
	insertLLMRecord(t, d, task, "m-b")
	insertLLMRecord(t, d, task+"-other", "m-c")

	recs, total, err := d.ListLLMRecords("", "", task, 0, 50)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if total != 2 {
		t.Fatalf("total 应为 2，实得 %d", total)
	}
	if len(recs) != 2 {
		t.Fatalf("返回 2 条，实得 %d", len(recs))
	}
	for _, r := range recs {
		if r.TaskID != task {
			t.Fatalf("串到了别的 task: %q（期望 %q）", r.TaskID, task)
		}
	}
}

// 关键既有语义：task 传 "" 表示**不过滤**，而不是"找 task_id 为空的行"。
func TestListLLMRecordsEmptyTaskDoesNotFilter(t *testing.T) {
	d := setupLLMRecords(t)

	// 用增量比较，不用绝对值：共享库里存在其它测试留下的行
	// （含 task_id IS NULL —— 这类行永远匹配不到 LIKE 'prefix%' 的清理）。
	_, beforeAll, err := d.ListLLMRecords("", "", "", 0, 50)
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	task := uniqueTask(t)
	insertLLMRecord(t, d, task, "m-e1")
	insertLLMRecord(t, d, task, "m-e2")
	insertLLMRecord(t, d, task+"-elsewhere", "m-e3")

	_, afterAll, err := d.ListLLMRecords("", "", "", 0, 50)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	_, totalTask, err := d.ListLLMRecords("", "", task, 0, 50)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if totalTask != 2 {
		t.Fatalf("按 task 过滤应得 2，实得 %d", totalTask)
	}
	if afterAll-beforeAll != 3 {
		t.Fatalf("空 task 应返回全部（新增 3 条都要出现），增量实得 %d", afterAll-beforeAll)
	}
}

// task_id 为 NULL 的行必须能被 COALESCE(task_id,”)=” 命中，
// 否则"未归属任务"的调用记录在界面上不可见。
func TestListLLMRecordsMatchesNullTaskIDAsEmpty(t *testing.T) {
	d := setupLLMRecords(t)

	// 造一条 task_id 明确为 NULL 的记录。
	// 必须先确认它真的是 NULL：如果误写成空串，这条测试就测不到 COALESCE。
	if _, err := d.Exec(
		`INSERT INTO llm_records (model, task_id, status) VALUES ($1, NULLIF($2,''), 'ok')`,
		"m-null-probe", ""); err != nil {
		t.Fatalf("insert null: %v", err)
	}
	var probeID int64
	if err := d.QueryRow(
		`SELECT id FROM llm_records WHERE model=$1 ORDER BY id DESC LIMIT 1`, "m-null-probe").Scan(&probeID); err != nil {
		t.Fatalf("locate probe: %v", err)
	}
	var isNull bool
	if err := d.QueryRow(`SELECT task_id IS NULL FROM llm_records WHERE id=$1`, probeID).Scan(&isNull); err != nil {
		t.Fatalf("check null: %v", err)
	}
	if !isNull {
		t.Fatalf("前置条件失败：探针行的 task_id 必须为 NULL")
	}

	// 关键断言：走被测函数，task="" 不做 task 过滤时，这条 NULL 行必须出现在列表里。
	// 之前这里只比较了自己写的 COUNT(*) 增量 —— 那条 SQL 与被测代码无关，
	// 所以把 ListLLMRecords 里的 COALESCE 删掉，测试依然通过，等于没测到。
	recs, _, err := d.ListLLMRecords("", "", "", 0, 5000)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var seen bool
	for _, r := range recs {
		if r.ID == probeID {
			seen = true
			break
		}
	}
	if !seen {
		t.Fatalf("task_id 为 NULL 的行在列表里消失了（id=%d）—— 过滤条件被改坏了", probeID)
	}
}

// 分页契约：page<0 当 0，size<=0 当 50（既有兜底，不能变）。
func TestListLLMRecordsPagingDefaults(t *testing.T) {
	d := setupLLMRecords(t)

	task := uniqueTask(t)
	for i := 0; i < 3; i++ {
		insertLLMRecord(t, d, task, fmt.Sprintf("m-p%d", i))
	}

	neg, _, err := d.ListLLMRecords("", "", task, -1, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(neg) != 3 {
		t.Fatalf("page<0/size<=0 应回落为首页 50 条，实得 %d 条", len(neg))
	}

	paged, _, err := d.ListLLMRecords("", "", task, 0, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(paged) != 2 {
		t.Fatalf("size=2 应返回 2 条，实得 %d", len(paged))
	}
}

// DeleteLLMRecords 必须精确匹配单个 task，不能误删别的。
func TestDeleteLLMRecordsOnlyDeletesMatchingTask(t *testing.T) {
	d := setupLLMRecords(t)

	task := uniqueTask(t)
	other := task + "-keep"
	insertLLMRecord(t, d, task, "m-d1")
	insertLLMRecord(t, d, task, "m-d2")
	insertLLMRecord(t, d, other, "m-d3")

	n, err := d.DeleteLLMRecords(task)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if n != 2 {
		t.Fatalf("应删 2 条，实得 %d", n)
	}

	_, totalOther, err := d.ListLLMRecords("", "", other, 0, 50)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if totalOther != 1 {
		t.Fatalf("另一个 task 的记录被误删了：剩 %d 条", totalOther)
	}
}

// 删除不存在的 task 应返回 0 而不是报错（幂等）。
func TestDeleteLLMRecordsMissingTaskIsNoop(t *testing.T) {
	d := setupLLMRecords(t)

	n, err := d.DeleteLLMRecords(uniqueTask(t) + "-does-not-exist")
	if err != nil {
		t.Fatalf("删除不存在的 task 不应报错: %v", err)
	}
	if n != 0 {
		t.Fatalf("应删 0 条，实得 %d", n)
	}
}

// COALESCE 在 DeleteLLMRecords 上才有真实语义差别（实测 SQL 比对）：
//
//	COALESCE(task_id,'') = ''  → 删到 task_id 为 NULL 的行
//	task_id = ''               → 只删空串，NULL 行留下（NULL = '' 是 NULL）
//
// 若有人为性能把 COALESCE 去掉，NULL 行就会变成永远删不掉的孤儿记录。
func TestDeleteLLMRecordsEmptyTaskMatchesNullRows(t *testing.T) {
	d := setupLLMRecords(t)

	if _, err := d.Exec(
		`INSERT INTO llm_records (model, task_id, status) VALUES ($1, NULLIF($2,''), 'ok')`,
		"m-orphan-probe", ""); err != nil {
		t.Fatalf("insert null: %v", err)
	}
	// 按 id 定位本次插入的那一行，不用 count —— 历史残留会让计数断言假失败。
	var probeID int64
	if err := d.QueryRow(
		`SELECT id FROM llm_records WHERE model=$1 AND task_id IS NULL ORDER BY id DESC LIMIT 1`,
		"m-orphan-probe").Scan(&probeID); err != nil {
		t.Fatalf("前置条件失败：没找到 NULL 探针行: %v", err)
	}

	if _, err := d.DeleteLLMRecords(""); err != nil {
		t.Fatalf("delete: %v", err)
	}

	var still int
	if err := d.QueryRow(
		`SELECT count(*) FROM llm_records WHERE id=$1`, probeID).Scan(&still); err != nil {
		t.Fatalf("count after: %v", err)
	}
	if still != 0 {
		t.Fatalf("DeleteLLMRecords(\"\") 应删掉 task_id 为 NULL 的行（id=%d），仍剩 %d 条（COALESCE 被去掉了？）", probeID, still)
	}
}
