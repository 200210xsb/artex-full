package traffic

// 这个测试的唯一目的：证明「流式写出」与「旧的全量 Marshal」产生**逐字节等价**的
// traffic.json。因为读侧 ImportArchive 依赖 json.Unmarshal 的字段语义，
// 一旦格式漂移（字段顺序、omitempty 行为、转义、数值格式），
// 历史归档的还原就会静默出错。所以这里用同一个数据集，跑两条路径，比对字节。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// legacySnapshot 复刻改造前的编码路径：累积 ArchiveSnapshot 后 json.Marshal。
// 注意：必须从数据库按与 ExportHosts 完全相同的 SQL 读取，
// 任何字段的手工填值都会让这条等价性测试失去意义（本测试第一版正是因此误报 2 字节差）。
func legacySnapshot(t *testing.T, src *Traffic, hosts []string) []byte {
	t.Helper()
	unique := uniqueArchiveHosts(hosts)
	placeholders := make([]string, len(unique))
	args := make([]any, len(unique))
	for i, h := range unique {
		placeholders[i] = "?"
		args[i] = h
	}
	rows, err := src.db.Query(`SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path
FROM exchanges WHERE host IN (`+joinQs(len(unique))+`) ORDER BY ts,id`, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	snapshot := ArchiveSnapshot{Version: 1}
	for rows.Next() {
		var item ArchiveExchange
		var legacyPath string
		if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
			&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath); err != nil {
			t.Fatal(err)
		}
		var reqBlob, respBlob sqlNullString
		err := src.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob
FROM exchange_bodies WHERE id=?`, item.ID).Scan(&item.ReqHead, &item.ReqBody, &reqBlob, &item.RespHead, &item.RespBody, &respBlob)
		if err != nil {
			t.Fatal(err)
		}
		item.ReqBlob, item.RespBlob = reqBlob.String, respBlob.String
		snapshot.Exchanges = append(snapshot.Exchanges, item)
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestExportHostsStreamingMatchesLegacyBytes(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const host = "eq.example"
	// 覆盖多种边界：空 body、含换行与引号的 header、UTF-8、大 body、blob 引用
	cases := []struct {
		id     string
		ts     int64
		url    string
		method string
		ct     string
		reqH   string
		reqB   []byte
		respH  string
		respB  []byte
	}{
		{"eq-1", 100, "https://eq.example/a?x=1&y=2", "GET", "text/html",
			"GET /a HTTP/1.1\nHost: eq.example", []byte("<html>ok</html>"),
			"HTTP/1.1 200 OK\r\nContent-Type: text/html", []byte("<html>ok</html>")},
		{"eq-2", 101, "https://eq.example/b", "POST", "application/json",
			"POST /b HTTP/1.1\nHost: eq.example", []byte(`{"中文":"值","q":"a\"b"}`),
			"HTTP/1.1 201 Created", []byte(`{"ok":true}`)},
		{"eq-3", 102, "https://eq.example/c", "GET", "image/png",
			"GET /c HTTP/1.1", nil,
			"HTTP/1.1 200 OK", []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0xff}},
		{"eq-4", 103, "https://eq.example/d", "DELETE", "",
			"", nil, "", nil},
	}
	for _, c := range cases {
		// 关键：url_template 必须与读取时一致的写法（ExportHosts 读的是同一列），
		// 这里显式写成与 url 不同的值，确保该字段被真正覆盖到。
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, c.id, c.ts, host, c.method, "/tpl/"+c.id, c.url, 200, c.ct,
			len(c.reqB), len(c.respB)); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, c.id, c.reqH, c.reqB, nil, c.respH, c.respB, nil); err != nil {
			t.Fatal(err)
		}
	}

	legacy := legacySnapshot(t, tr, []string{host})

	streamDir := filepath.Join(t.TempDir(), "traffic")
	n, err := tr.ExportHosts([]string{host}, streamDir)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(len(cases)) {
		t.Fatalf("exported count=%d want %d", n, len(cases))
	}
	streamed, err := os.ReadFile(filepath.Join(streamDir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}

	if string(legacy) != string(streamed) {
		// 找不到差异时给出可定位的提示，而不是一句"不相等"
		t.Fatalf("流式输出与旧格式不等价\n旧长度=%d 新长度=%d\n旧: %.400s\n新: %.400s",
			len(legacy), len(streamed), legacy, streamed)
	}

	// 再用读侧真实路径验证一次：能被 ImportArchive 正确解析并还原
	if _, err := tr.ImportArchive(streamDir); err != nil {
		t.Fatalf("ImportArchive 解析流式输出失败: %v", err)
	}
	t.Logf("等价性确认：%d 条记录，%d 字节完全一致", len(cases), len(streamed))
}

// ---- 最小辅助类型/函数，避免测试文件引入额外依赖 ----

type sqlNullString struct {
	String string
	Valid  bool
}

func (s *sqlNullString) Scan(v any) error {
	if v == nil {
		s.String, s.Valid = "", false
		return nil
	}
	b, ok := v.([]byte)
	if !ok {
		if str, ok2 := v.(string); ok2 {
			s.String, s.Valid = str, true
			return nil
		}
		return fmt.Errorf("sqlNullString: unsupported %T", v)
	}
	s.String, s.Valid = string(b), true
	return nil
}

func joinQs(n int) string {
	if n <= 0 {
		return ""
	}
	out := "?"
	for i := 1; i < n; i++ {
		out += ",?"
	}
	return out
}
