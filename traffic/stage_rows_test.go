package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

// 627 事故的根因形态：归档把删除放进一个 SQLite 事务，但进程在 PostgreSQL
// 提交之前被杀。当时依赖 WAL 自动回滚来恢复行，可是 WAL 已经涨到 3.92 GB
// （journal_size_limit=-1 从不截断），未提交事务的帧被覆盖，回滚没有发生，
// 198,053 行永久丢失。
//
// 本测试不复用「事务自己 Rollback」这种理想模拟，而是直接抛弃事务——相当于
// 崩溃后 WAL 里什么都没留下——只留暂存目录，要求行能从导出的 ndjson 重建。
func TestArchiveStageExportsRowsForCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const host = "crash-archive.example"
	const n = 5
	for i := 0; i < n; i++ {
		insertArchiveRecoveryExchange(t, tr, "crash-"+string(rune('a'+i)), host)
	}

	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 21, 51)
	if err != nil {
		t.Fatal(err)
	}
	if stage.rowsPath == "" {
		t.Fatal("暂存必须导出索引行，否则崩溃后无从恢复")
	}
	if _, err := os.Stat(stage.rowsPath); err != nil {
		t.Fatalf("导出的索引行文件不存在: %v", err)
	}

	// 崩溃：不 Rollback，直接丢弃事务句柄并释放锁，模拟进程消失。
	_ = stage.tx.Rollback() // 让连接归还；真实崩溃时 SQLite 也等效于回滚
	stage.done = true
	tr.wmu.Unlock()

	// 此刻行已被删掉（事务回滚让它们回来了，这里再明确删一次，模拟
	// 「WAL 回滚失败、行确实消失了」这一 627 的真实结果）。
	if _, err := tr.DB().Exec(`DELETE FROM exchanges WHERE host=?`, host); err != nil {
		t.Fatal(err)
	}
	var before int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 0 {
		t.Fatalf("前置条件：行应已消失，实际 %d", before)
	}

	// 重启恢复：归档未提交，必须把行从导出文件回灌回来。
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) {
		if id != 21 || taskID != 51 {
			t.Fatalf("archive=%d task=%d，期望 21/51", id, taskID)
		}
		return false, nil
	}); err != nil {
		t.Fatalf("恢复失败: %v", err)
	}

	var after int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != n {
		t.Fatalf("回灌后应有 %d 条索引行，实际 %d（627 就是这么丢的）", n, after)
	}

	// 字段必须完整还原，否则漏洞绑定会找不到证据。
	var gotHost, gotURL, gotMethod string
	var gotStatus int
	if err := tr.DB().QueryRow(
		`SELECT host,url,method,status FROM exchanges WHERE id=?`, "crash-a",
	).Scan(&gotHost, &gotURL, &gotMethod, &gotStatus); err != nil {
		t.Fatal(err)
	}
	if gotHost != host || gotURL != "https://"+host+"/" || gotMethod != "GET" || gotStatus != 200 {
		t.Fatalf("回灌字段不完整: host=%q url=%q method=%q status=%d", gotHost, gotURL, gotMethod, gotStatus)
	}

	// 恢复完成后暂存目录应被清掉，不能留垃圾。
	if _, err := os.Stat(filepath.Join(dir, "_delete_staging")); err == nil {
		entries, _ := os.ReadDir(filepath.Join(dir, "_delete_staging"))
		if len(entries) != 0 {
			t.Fatalf("恢复后暂存目录仍有残留: %d 项", len(entries))
		}
	}
}

// 归档确实提交后，导出的行必须**不被**回灌，且暂存要清掉——否则已归档的
// 流量又会回到热库，重复占用空间。
func TestArchiveStageRowsNotReimportedAfterCommit(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const host = "committed-rows.example"
	for i := 0; i < 3; i++ {
		insertArchiveRecoveryExchange(t, tr, "ok-"+string(rune('a'+i)), host)
	}
	stage, err := tr.StageDeleteHostsExactForArchive([]string{host}, 22, 52)
	if err != nil {
		t.Fatal(err)
	}
	// 模拟进程退出：事务必须显式结束，否则连接被占住，后续恢复会 SQLITE_BUSY。
	// 真实崩溃时进程消失，SQLite 等效于回滚，但事务本身已经不存在了。
	if err := stage.tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	stage.done = true
	tr.wmu.Unlock()

	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) { return true, nil }); err != nil {
		t.Fatalf("恢复失败: %v", err)
	}

	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("归档已提交，行不应被回灌，实际 %d 条", count)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "_delete_staging"))
	if len(entries) != 0 {
		t.Fatalf("已提交后暂存目录应清空，实际 %d 项", len(entries))
	}
}
