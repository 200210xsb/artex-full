package traffic

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// 627 归档两次都停在 snapshot_traffic(38)，根因是索引里有流量、但正文行已不存在
// （历史事故留下的 106268 条孤儿行，legacy path 也为空）。以前这里直接 return 裸
// sql.ErrNoRows → 整个归档失败。修复后必须：保留该条索引、正文留空、整体不报错。
func TestExportHostsMissingBodyKeepsIndexEntry(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const id, host = "orphan-1", "booking.mgm.mo"
	// 只写索引，不写 exchange_bodies —— 精确复刻 106268 条孤儿的状态
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 2000, host, "GET", "", "https://booking.mgm.mo/", 200, "", 0, 0, ""); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "traffic")
	n, err := tr.ExportHosts([]string{host}, dir)
	if err != nil {
		t.Fatalf("正文缺失不该让整个归档失败: %v", err)
	}
	if n != 1 {
		t.Fatalf("索引条目应被保留，实得 %d", n)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got ArchiveSnapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("解析导出 JSON: %v", err)
	}
	if len(got.Exchanges) != 1 {
		t.Fatalf("应保留 1 条索引，实得 %d", len(got.Exchanges))
	}
	e := got.Exchanges[0]
	if e.ID != id || e.URL != "https://booking.mgm.mo/" || e.Status != 200 {
		t.Fatalf("索引字段不该丢: %+v", e)
	}
	if e.ReqBlob != "" || e.RespBlob != "" {
		t.Fatalf("正文缺失时不该伪造 blob: %+v", e)
	}
	if e.ReqHead != "" || e.RespHead != "" {
		t.Fatalf("正文缺失时 head 应为空: %+v", e)
	}
}

// 正常行（有正文）仍要照旧导出，修复不能影响原有行为。
func TestExportHostsWithBodyStillWorks(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const id, host = "ok-1", "www.mgm.mo"
	reqHead := "GET / HTTP/1.1\nHost: www.mgm.mo"
	respHead := "HTTP/1.1 200 OK"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1000, host, "GET", "/", "https://www.mgm.mo/", 200, "", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, reqHead, []byte("x"), respHead, []byte("y")); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "traffic")
	n, err := tr.ExportHosts([]string{host}, dir)
	if err != nil || n != 1 {
		t.Fatalf("count=%d err=%v", n, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got ArchiveSnapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Exchanges) != 1 || got.Exchanges[0].ReqHead != reqHead {
		t.Fatalf("正文完整时 head 必须保留: %+v", got.Exchanges)
	}
}

// 一条坏行不能连累同批的好行：混合场景必须全部导出。
func TestExportHostsMixedRowsAllExported(t *testing.T) {
	trafficDir := t.TempDir()
	tr, err := Open(trafficDir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const host = "www.mgm.mo"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, "good-1", 1, host, "GET", "/", "https://www.mgm.mo/a", 200, "", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, "good-1", "H", []byte("b"), "R", []byte("c")); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, "bad-1", 2, host, "GET", "/", "https://www.mgm.mo/b", 500, "", 0, 0, ""); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "traffic")
	n, err := tr.ExportHosts([]string{host}, dir)
	if err != nil {
		t.Fatalf("混合场景不该失败: %v", err)
	}
	if n != 2 {
		t.Fatalf("两条都应导出，实得 %d", n)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got ArchiveSnapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("导出 JSON 必须仍可解析: %v", err)
	}
	if len(got.Exchanges) != 2 {
		t.Fatalf("应 2 条，实得 %d", len(got.Exchanges))
	}
}
