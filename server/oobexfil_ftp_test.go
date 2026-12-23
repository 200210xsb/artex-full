package server

import (
	"strings"
	"testing"
)

// TestExtractOOBFTPExfil 锁定 FTP 通道的外带识别行为。
// 真实形态取自生产命中 #5259（VPS 回连 18402 带出的 /etc/passwd 5 行）。
func TestExtractOOBFTPExfil(t *testing.T) {
	passwd := "root:x:0:0:Super User:/root:/bin/bash\n" +
		"bin:x:1:1:bin:/bin:/usr/sbin/nologin\n" +
		"daemon:x:2:2:daemon:/sbin:/usr/sbin/nologin"

	cases := []struct {
		name     string
		body     string
		want     bool
		wantFile bool
		wantKind string
	}{
		{"真实 passwd 多行", passwd, true, true, "file"},
		{"passwd 带 CRLF", strings.ReplaceAll(passwd, "\n", "\r\n"), true, true, "file"},
		{"PEM 私钥", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...", true, true, "file"},
		{"单行 passwd", "root:x:0:0:root:/root:/bin/bash", true, true, "file"},
		{"JSON 外带", `{"k":"v"}`, true, false, "json"},
		{"普通多行文本", "hello world\nsecond line", true, false, "text"},
		{"空 body", "", false, false, ""},
		{"极短(3字)", "abc", false, false, ""},
	}

	for _, c := range cases {
		got := extractOOBFTPExfil(c.body)
		if got.Present != c.want {
			t.Errorf("%s: Present=%v want %v", c.name, got.Present, c.want)
			continue
		}
		if !c.want {
			continue
		}
		if got.LooksLikeFile != c.wantFile {
			t.Errorf("%s: LooksLikeFile=%v want %v (Kind=%q)", c.name,
				got.LooksLikeFile, c.wantFile, got.Kind)
		}
		if got.Kind != c.wantKind {
			t.Errorf("%s: Kind=%q want %q", c.name, got.Kind, c.wantKind)
		}
		if got.Source != "ftp-body" {
			t.Errorf("%s: Source=%q want ftp-body", c.name, got.Source)
		}
	}
}

// TestExtractOOBFTPExfilBinaryStaysOpaque 二进制内容不许假装读到了文件。
func TestExtractOOBFTPExfilBinaryStaysOpaque(t *testing.T) {
	bin := "\x00\x01\x02\xff\xfe\x80\x81\x82\x83\x84"
	got := extractOOBFTPExfil(bin)
	if got.Present && got.LooksLikeFile {
		t.Errorf("二进制内容被误判成文件: Kind=%q", got.Kind)
	}
	if got.Present && got.Kind != "binary" {
		t.Errorf("Kind=%q want binary", got.Kind)
	}
}

// TestHTTPPathUnaffectedByFTPExfil 确认 HTTP 路径完全没被影响：
// HTTP 的多行 body（表单/JSON）不会被误判成外带文件。
func TestHTTPPathUnaffectedByFTPExfil(t *testing.T) {
	httpBodies := []string{
		"a=1&b=2",
		`{"user":"x","pass":"y"}`,
		"line1\nline2\nline3",
		"",
	}
	for _, b := range httpBodies {
		ex := extractOOBExfil("/t/abcdef0123456789abcdef0123456789/xxe", "", b)
		if ex.Present && ex.Kind == "file" && !rePasswdLike.MatchString(b) {
			t.Errorf("HTTP body %q 被误判成文件内容: %+v", b, ex)
		}
	}
}
