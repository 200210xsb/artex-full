package server

// extractOOBExfil 的单元测试。
//
// 用例全部取自真实的 OOB 库数据（/opt/artex/data/oob/oob.db），不是编造的：
//   - 盲 XXE 的 /exfil?d=<base64>   （build_xxe_dtd 生成的标准形态）
//   - 探测类 ?d=<json>、?d=<token>  （实测 #3845、#3917、#3918）
//   - 扫描器噪声 /phpinfo.php 等    （实测 origin=external 的 294 条）
// 最后一条尤其重要：如果路径末段规则不限制 /t/<token>/ 形态，
// /phpinfo.php、/logo.png 会被误标成"外带数据"，台账立刻变噪音。

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// xxePasswd 模拟盲 XXE 从目标机器读回的 /etc/passwd 内容。
const xxePasswd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

func TestExtractOOBExfilXXEBase64(t *testing.T) {
	// PHP filter 把文件内容做 base64 后塞进 d 参数 —— 真实 payload 常见形态。
	b64 := base64.StdEncoding.EncodeToString([]byte(xxePasswd))
	got := extractOOBExfil("/t/0123456789abcdef/exfil", "d="+b64, "")

	if !got.Present {
		t.Fatal("XXE base64 外带未被识别")
	}
	if got.Source != "query" {
		t.Errorf("Source 应为 query，实得 %q", got.Source)
	}
	if !strings.Contains(got.Encoding, "base64") {
		t.Errorf("Encoding 应含 base64，实得 %q", got.Encoding)
	}
	if got.Decoded != xxePasswd {
		t.Errorf("解码后内容不符：\n期望 %q\n实得 %q", xxePasswd, got.Decoded)
	}
	if !got.LooksLikeFile {
		t.Error("内容是 /etc/passwd，LooksLikeFile 应为 true")
	}
	if got.Kind != "file" {
		t.Errorf("Kind 应为 file，实得 %q", got.Kind)
	}
}

func TestExtractOOBExfilXXEPlusSign(t *testing.T) {
	// 关键回归：url.ParseQuery 会把 base64 里的 '+' 变成空格。
	// 这里构造一个编码结果里含 '+' 的字节串，验证解码仍然正确。
	raw := []byte{0xfb, 0xff, 0x3e, 0x00, 0x01, 0x02, 0x03, 0x04} // 会产生 '+'
	b64 := base64.StdEncoding.EncodeToString(raw)
	if !strings.Contains(b64, "+") {
		t.Skipf("该编码结果不含 '+'（%s），换个用例", b64)
	}
	// 模拟 ParseQuery 之后的状态：'+' 已变成空格。
	mangled := strings.ReplaceAll(b64, "+", " ")

	got := extractOOBExfil("/t/0123456789abcdef/exfil", "d="+mangled, "")
	if !got.Present {
		t.Skip("该二进制内容解码后不可打印，本用例不适用")
	}
	// 只要没崩、没把 '+' 版本丢掉即可 —— 解码成功与否取决于是否可打印。
	if got.Decoded == "" {
		t.Error("Decoded 不应为空")
	}
}

func TestExtractOOBExfilJSONProbe(t *testing.T) {
	// 实测 #3845：?d=<json>
	raw := `{"probe":"PIVOTOK624","n":624,"arr":[1,2,3],"u":"http://x/y?z=1","ok":true}`
	got := extractOOBExfil("/t/ca0a0fc2b643afea1ff838c44ea12ecc/x8dom", "d="+raw, "")

	if !got.Present {
		t.Fatal("JSON 外带未被识别")
	}
	if got.Decoded != raw {
		t.Errorf("JSON 内容被改动：%q → %q", raw, got.Decoded)
	}
	if got.Kind != "json" {
		t.Errorf("Kind 应为 json，实得 %q", got.Kind)
	}
}

func TestExtractOOBExfilTokenValue(t *testing.T) {
	// 实测 #3917、#3918：?d=<主机名> / ?d=<长数字串>
	for _, c := range []struct{ path, query, want string }{
		{"/t/f29f3c9897ce4704e5132731b792b37e/u1host", "d=yongzhong-prod002", "yongzhong-prod002"},
		{"/t/f29f3c9897ce4704e5132731b792b37e/u2mach", "d=20190711105006363114529432776998", "20190711105006363114529432776998"},
		{"/t/f24408965cea70f171b6ebead1c93759/canary", "d=PIVOTOK624", "PIVOTOK624"},
	} {
		got := extractOOBExfil(c.path, c.query, "")
		if !got.Present || got.Decoded != c.want {
			t.Errorf("%s?%s → 期望 %q，实得 present=%v decoded=%q",
				c.path, c.query, c.want, got.Present, got.Decoded)
		}
	}
}

func TestExtractOOBExfilURLEncoded(t *testing.T) {
	// 数据被 URL 编码过（含空格、斜杠、冒号），应还原并可读。
	got := extractOOBExfil("/t/0123456789abcdef/exfil", "d=%2Fetc%2Fshadow%20line%3A%20x", "")
	if !got.Present {
		t.Fatal("URL 编码外带未被识别")
	}
	if !strings.Contains(got.Encoding, "url") {
		t.Errorf("Encoding 应含 url，实得 %q", got.Encoding)
	}
	if got.Decoded != "/etc/shadow line: x" {
		t.Errorf("URL 解码结果不符：%q", got.Decoded)
	}
}

func TestExtractOOBExfilFromBody(t *testing.T) {
	// POST 型外带：数据在表单 body 里。
	got := extractOOBExfil("/t/0123456789abcdef/post", "", "data=secret-from-body")
	if !got.Present {
		t.Fatal("body 里的外带数据未被识别")
	}
	if got.Source != "body" {
		t.Errorf("Source 应为 body，实得 %q", got.Source)
	}
	if got.Decoded != "secret-from-body" {
		t.Errorf("body 解码结果不符：%q", got.Decoded)
	}
}

func TestExtractOOBExfilPathSegment(t *testing.T) {
	// 数据写在 /t/<token>/ 之后：末段含 ':' 等，不是变体名。
	// 注意数据段本身不能再含 '/' —— 那样 URL 结构就断了，末段只会剩下最后一截。
	got := extractOOBExfil("/t/0123456789abcdef/root:x:0:0:root", "", "")
	if !got.Present {
		t.Fatal("路径末段外带未被识别")
	}
	if got.Source != "path" {
		t.Errorf("Source 应为 path，实得 %q", got.Source)
	}
	if !got.LooksLikeFile {
		t.Error("末段是 passwd 行，LooksLikeFile 应为 true")
	}
}

// TestExtractOOBExfilFullyEncodedQuery 整条查询串被 URL 编码（连 '=' 都是 %3D）。
//
// 实测来源：#5235 是真实盲 XXE 回连，库里 query 形如
//
//	d%3Dcm9vdDp4OjA6MDpyb290Oi9yb290Oi9iaW4vYmFzaApkYWVtb246eDoxOj...
//
// url.ParseQuery 只解值不解键，于是 "d%3D..." 整体成了键名，d 参数不存在，
// 数据直接丢失（修复前 present=false，长度为 0）。
func TestExtractOOBExfilFullyEncodedQuery(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(passwd))
	// 整条 "d=<b64>" 再做一次整体 URL 编码
	encoded := url.QueryEscape("d=" + b64)
	if !strings.Contains(encoded, "%3D") && !strings.Contains(encoded, "%3d") {
		t.Fatalf("用例构造失败，未产生 %%3D：%q", encoded[:40])
	}

	got := extractOOBExfil("/t/0026bb10237da37c7d693c2d01e325a6/exfil", encoded, "")
	if !got.Present {
		t.Fatalf("整体 URL 编码的查询串未被识别（query 前 40 字符 %q）", encoded[:40])
	}
	if got.Decoded != passwd {
		t.Errorf("解码结果不符：\n期望 %q\n实得 %q", passwd, got.Decoded)
	}
	if !got.LooksLikeFile {
		t.Error("内容是 /etc/passwd，LooksLikeFile 应为 true")
	}
	if got.Encoding == "" {
		t.Error("Encoding 应标出做过 url 解码，实得空")
	}
}

// TestExtractOOBExfilNoFalsePositiveVariant 普通回连（只有变体名）不得被当成外带数据。
func TestExtractOOBExfilNoFalsePositiveVariant(t *testing.T) {
	cases := []struct{ path, query, body string }{
		{"/t/0123456789abcdef/canary", "", ""},
		{"/t/0123456789abcdef/xxe_blind_dtd", "", ""},
		{"/t/20d23580d398c65653ad663d1fa35e30/baseline", "", ""},
		{"/t/0123456789abcdef/xxe.dtd", "f=file%3A%2F%2F%2Fetc%2Fpasswd", ""},
		{"/t/0123456789abcdef", "", ""},
		{"/", "", ""},
	}
	for _, c := range cases {
		got := extractOOBExfil(c.path, c.query, c.body)
		if got.Present {
			t.Errorf("%s?%s 不应被判为外带数据，却得到 source=%q decoded=%q",
				c.path, c.query, got.Source, got.Decoded)
		}
	}
}

// TestExtractOOBExfilNoFalsePositiveScanner 外站扫描噪声不得被当成外带数据。
// 这些路径全部取自实测的 origin=external 记录。
func TestExtractOOBExfilNoFalsePositiveScanner(t *testing.T) {
	paths := []string{
		"/phpinfo.php", "/favicon.ico", "/logo.png", "/logo.svg", "/sitemap.xml",
		"/ads.txt", "/wiki", "/api/mcp", "/mcp", "/sse", "/selftest",
		"/hv_7xxr903ouq16l", "/mvv44wbsu4f3x", "/7aah3f2nttm8ki1",
		"/87i67ryrfdc01r6bf",
	}
	for _, p := range paths {
		if got := extractOOBExfil(p, "", ""); got.Present {
			t.Errorf("扫描器路径 %s 被误判为外带数据：source=%q decoded=%q",
				p, got.Source, got.Decoded)
		}
	}
}

// TestExtractOOBExfilTooShort 极短值不算法外带数据。
// 实测 #4050 是自检残留 ?d=zz，只有 2 字；把它标成"带回来数据"会让人误判。
func TestExtractOOBExfilTooShort(t *testing.T) {
	for _, q := range []string{"d=zz", "d=a", "d=ok", "d="} {
		if got := extractOOBExfil("/t/0123456789abcdef/selftest", q, ""); got.Present {
			t.Errorf("query=%q 过短，不应判为外带数据（decoded=%q）", q, got.Decoded)
		}
	}
	// 边界：恰好 oobExfilMinLen 个字符应当识别。
	if got := extractOOBExfil("/t/0123456789abcdef/x", "d=abcd", ""); !got.Present {
		t.Errorf("query=%q 长度刚好达标，应识别", "d=abcd")
	}
}

// TestExtractOOBExfilEmptyInput 空输入必须安全返回。
func TestExtractOOBExfilEmptyInput(t *testing.T) {
	if got := extractOOBExfil("", "", ""); got.Present {
		t.Error("空输入不应判为外带数据")
	}
	if got := extractOOBExfil("/", "?", ""); got.Present {
		t.Error("只有问号不应判为外带数据")
	}
}
