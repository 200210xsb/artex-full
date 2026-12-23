package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// requireNoBareNotFound 扫描包内源码，禁止 writeErr 直接使用裸 "not found"。
//
// 裸 "not found" 会被 errMsgTranslations 最泛化的 {"not found", "目标不存在"} 接住，
// 把"某个具体实体不存在"误报成"目标主机不存在"。产生错误的地方应当说清楚
// 什么没找到（hit / file / record / pending / approval / finding / task ...）。
func requireNoBareNotFound(t *testing.T) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	var bad []string
	for _, f := range files {
		// 跳过测试文件，以及本扫描器自身（它含有被查找的字面量）。
		if strings.HasSuffix(f, "_test.go") || f == "notfound_scan_helper.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, `writeErr(w, 404, "not found")`) ||
				strings.Contains(line, `writeErr(w, 400, "not found")`) {
				bad = append(bad, f+":"+itoa(i+1))
			}
		}
	}
	if len(bad) > 0 {
		t.Fatalf("发现裸 not found（应按实体具体化）：%v", bad)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
