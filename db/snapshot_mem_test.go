package db

import (
	"io"
	"os"
	"strconv"
	"testing"
)

// 直接测量 SnapshotTaskArchive 在真实规模下的峰值内存。
// 627 崩在归档链路（RSS 8.5 GB），前面几次假设（zstd 并发、分批删除）
// 都被实测否掉了，所以这里直接量这条真正的路径。
//
// 数据用 generate_series 生成同等规模的 activity + side_question_sessions，
// 走与生产完全相同的 snapshotTaskArchive（含流式白名单）。
// 同样是重型基准（灌 3.6 GB 级数据、跑一分钟），默认不跑。
// 实测结论：快照路径峰值 RSS 仅 30 MB，流式白名单有效，不是 627 OOM 的来源。
func skipUnlessHeavySnapshot(t *testing.T) {
	t.Helper()
	if os.Getenv("ARTEX_PG_HEAVY") != "1" {
		t.Skip("重型基准：设 ARTEX_PG_HEAVY=1 才运行")
	}
}

func TestSnapshotArchiveMemoryAt627Scale(t *testing.T) {
	skipUnlessHeavySnapshot(t)
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("建 llm_records: %v", err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("建 llm_usage: %v", err)
	}

	var expID, taskID int64
	if err := d.QueryRow(`INSERT INTO explorations(goal,status,round_no) VALUES('','open',0) RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("造探索: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name,status,paused,description,goal,exploration_id)
		VALUES('快照内存测试','created',true,'','',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("造任务: %v", err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM activity WHERE exploration_id=$1`,
			`DELETE FROM llm_records WHERE task_id=$1`,
			`DELETE FROM side_question_sessions WHERE task_id=$1`,
			`DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1`,
		} {
			_, _ = d.Exec(q, taskID)
		}
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})

	// 近似 627 的规模：activity 约 60 万行、llm_records 约 13 万行、
	// side_question_sessions 约 1800 行且单行很大（snapshot 字段 ~700KB）。
	// activity 没有 payload 列：用真实存在的 detail 承担「每行 ~1.5KB」的体积。
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,kind,detail,is_error)
		SELECT $1,'test',repeat('x', 1500),false FROM generate_series(1, 600000)`, expID); err != nil {
		t.Fatalf("灌 activity: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO llm_records(task_id,model,request_body,response_body)
		SELECT $1,'m',repeat('y',8000),repeat('z',8000) FROM generate_series(1, 130000)`,
		strconv.FormatInt(taskID, 10)); err != nil {
		t.Fatalf("灌 llm_records: %v", err)
	}
	// snapshot 是 jsonb：塞一个 ~700KB 的字符串值，逼近 627 实测的单行体积。
	// check 约束要求：task_id 非空时 exploration_id 也必须非空（否则必须走
	// conversation_id 分支）。这里用任务分支，所以两个都填。
	if _, err := d.Exec(`INSERT INTO side_question_sessions(task_id,exploration_id,session_key,run_id,version,snapshot)
		SELECT $1,$2,'k'||g,1,1,jsonb_build_object('blob', repeat('s',700000)) FROM generate_series(1,1800) g`,
		taskID, expID); err != nil {
		t.Fatalf("灌 side_question_sessions: %v", err)
	}
	t.Logf("灌入完成，开始量快照内存")

	// 用 /dev/null 接收流式输出，只关注进程内存，不占磁盘。
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	streams := map[string]io.Writer{
		"llm_records":            devnull,
		"activity":               devnull,
		"side_question_sessions": devnull,
	}

	var snapErr error
	peakRSS, peakHeap := samplePeakGo(t, func() {
		_, snapErr = d.SnapshotTaskArchiveWithStreams(taskID, streams)
	})
	if snapErr != nil {
		t.Fatalf("快照失败: %v", snapErr)
	}
	t.Logf("SnapshotTaskArchive 峰值RSS增量≈%.0f MB  峰值Heap≈%.0f MB",
		float64(peakRSS)/1e6, float64(peakHeap)/1e6)
}
