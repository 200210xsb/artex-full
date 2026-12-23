package server

// OOB 回连命中的「外带数据」提取。
//
// 背景：盲 XXE / 盲 SSRF 的回连只证明「目标能出网」，真正有用的是**带回来了什么**。
// 数据本身一直存在 hits 表里（query/body/path），但以前台账只把 path?query 原样
// 显示给用户，等于让人自己从一串 URL 里肉眼找数据；而 Python 侧的
// _exfil_from_hit 只认路径里含 "/exfil" 的情况，且只在 oob_probe 内部用了一次，
// 台账压根没走它。实测生产 73 条 payload 命中里 /exfil 一条都没有 —— 那条判断
// 从来没命中过真实数据。
//
// 这里改成按「数据长什么样」识别，而不是按「某个固定路径」识别：
//   1. /exfil?d=...      —— XXE 托管 DTD 的标准外带形态
//   2. 任意 ?d=/data=/file=/content=/out=/oob=  —— 各种 payload 的通用外带参数
//   3. 路径末段夹带         —— /t/<token>/<长串>，长串本身就是数据
//   4. body 里带 data 字段  —— POST 型外带
// 并对明显的编码做还原（URL 编码、Base64），把「原文」和「解码后」都留给前端显示，
// 由人判断哪一个是真正想看的内容。

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
)

// OOBExfil 是一次回连里识别出的外带数据。
type OOBExfil struct {
	// Present 是否识别出外带数据。
	Present bool `json:"present"`
	// Raw 原始形态（未解码，可能含 URL 编码）。
	Raw string `json:"raw,omitempty"`
	// Decoded 尽量还原后的可读形态；无法还原时与 Raw 相同。
	Decoded string `json:"decoded,omitempty"`
	// Encoding 说明做过哪些还原，例如 "url"、"base64"、"url+base64"、""(未解码)。
	Encoding string `json:"encoding,omitempty"`
	// Source 数据来自哪里：query / path / body / exfil。
	Source string `json:"source,omitempty"`
	// Kind 猜测的用途：file(像文件内容) / json / text / token。
	Kind string `json:"kind,omitempty"`
	// LooksLikeFile 强烈暗示是文件内容（例如 /etc/passwd 的 root:x:0:0）。
	LooksLikeFile bool `json:"looks_like_file,omitempty"`
}

// oobExfilMinLen 外带数据的最短长度。
// 实测库里 24 条带 ?d= 的命中，除自检残留的 "zz"（2 字）外最短 10 字；
// 极短值多半是形态探测的残留，标成"带回来数据"只会让人误判。
const oobExfilMinLen = 4

// 常见外带参数名。按优先级排列：越靠前越可能是真正的外带内容。
var oobExfilKeys = []string{
	"d", "data", "file", "content", "out", "oob", "exfil", "result", "payload", "b64", "base64",
}

// 像文件内容的特征：/etc/passwd 的 root:x:0:0、私钥头。
var (
	rePasswdLike = regexp.MustCompile(`(?m)^(root|daemon|bin|sys|sync|nobody):[^:]*:\d+:\d+:`)
	rePEMHeader  = regexp.MustCompile(`-----BEGIN [A-Z ]+-----`)
	reJSONObject = regexp.MustCompile(`^\s*[\{\[]`)
	reB64Like    = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	// 我们自己的回连路径形态 /t/<token>/<末段>。只有这种路径才允许把末段当数据，
	// 否则外站扫描噪声会被误判（实测有 /phpinfo.php、/favicon.ico、/sitemap.xml）。
	reTokenPath = regexp.MustCompile(`^/t/[0-9a-f]{8,64}/.+$`)
)

// extractOOBExfil 从一次命中的 path / query / body 中提取外带数据。
// 三者都可为空；返回值的 Present 为 false 时，其它字段无意义。
func extractOOBExfil(path, query, body string) OOBExfil {
	// ── 1. query 参数：最标准的外带位置 ──
	if v, encoded, ok := pickExfilQuery(query); ok {
		return buildExfil(v, "query", encoded)
	}

	// ── 2. body 里的同名参数（POST 型外带，可能是表单也可能是 JSON）──
	if v, encoded, ok := pickExfilQuery(body); ok {
		return buildExfil(v, "body", encoded)
	}

	// ── 3. 路径里 /exfil 之后夹带的数据 ──
	if i := strings.Index(strings.ToLower(path), "/exfil"); i >= 0 {
		rest := strings.Trim(path[i+len("/exfil"):], "/")
		if len(rest) >= oobExfilMinLen && !looksLikeVariantName(rest) {
			return buildExfil(rest, "exfil", false)
		}
	}

	// ── 4. 路径末段夹带的数据 ──
	// 必须先确认是 /t/<token>/<末段> 形态：外站扫描器会打 /phpinfo.php、/logo.png、
	// /sitemap.xml 这些路径，末段含 "." 就能绕过"变体名"判断，被误标成外带数据。
	if reTokenPath.MatchString(path) {
		if seg, ok := lastPathSegmentAsData(path); ok {
			return buildExfil(seg, "path", false)
		}
	}

	return OOBExfil{}
}

// pickExfilQuery 从查询串（或表单串）里找外带参数。
// 返回解码后的值，以及该参数在原始串里是否带 %XX 编码。
// 第二个返回值只用于展示"这条数据被编码过"，不参与解码（ParseQuery 已解开）。
func pickExfilQuery(raw string) (value string, wasEncoded bool, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false, false
	}
	// 去掉可能的行首 "?"，兼容 body 直接是 "d=xxx" 的形态。
	s := strings.TrimPrefix(raw, "?")

	// 有些 payload 会把整条查询串都 URL 编码，连 '=' 都变成 %3D
	// （实测命中 #5235：query 是 d%3Dcm9vdDp4...，ParseQuery 之后
	//  'd%3D...' 整体成了一个键名，d 参数不存在，数据直接丢失）。
	// 所以先整体解一层；只有解出来确实多了 '=' 才采用，避免误改合法串。
	if un, err := url.QueryUnescape(s); err == nil && un != s &&
		strings.Count(un, "=") > strings.Count(s, "=") {
		s = un
	}

	vals, err := url.ParseQuery(s)
	if err != nil || len(vals) == 0 {
		return "", false, false
	}
	for _, k := range oobExfilKeys {
		if vs, ok := vals[k]; ok {
			for _, v := range vs {
				if v = strings.TrimSpace(v); len(v) >= oobExfilMinLen {
					// 在原串里定位 "k=" 之后到下一个 & 之间的片段，看有没有 %XX。
					return v, rawValueWasEncoded(raw, k), true
				}
			}
		}
	}
	return "", false, false
}

// rawValueWasEncoded 检查原始查询串里参数 k 的值是否含 %XX 转义。
// 需要它是因为 url.ParseQuery 会静默解码，之后就看不出"原本是编码的"。
func rawValueWasEncoded(raw, key string) bool {
	raw = strings.TrimPrefix(strings.TrimSpace(raw), "?")
	// 整体编码时原串里是 "d%3Dxxx" 而不是 "d=xxx"，先解一层才切得动。
	if un, err := url.QueryUnescape(raw); err == nil && un != raw &&
		strings.Count(un, "=") > strings.Count(raw, "=") {
		return true // 连等号都被编码，值必然也被编码过
	}
	for _, pair := range strings.Split(raw, "&") {
		name, val, found := strings.Cut(pair, "=")
		if !found || name != key {
			continue
		}
		upper := strings.ToUpper(val)
		for i := 0; i+2 < len(upper); i++ {
			if upper[i] == '%' && isHex(upper[i+1]) && isHex(upper[i+2]) {
				return true
			}
		}
	}
	return false
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')
}

// lastPathSegmentAsData 判断路径末段是否像一个被夹带的数据串。
// 排除正常的变体名（如 xxe_blind_dtd、canary），只认明显不像人取名的长串。
func lastPathSegmentAsData(path string) (string, bool) {
	seg := path
	if i := strings.LastIndex(seg, "/"); i >= 0 {
		seg = seg[i+1:]
	}
	seg, _ = url.PathUnescape(seg)
	seg = strings.TrimSpace(seg)
	if len(seg) < 8 || looksLikeVariantName(seg) {
		return "", false
	}
	// 变体名是 [A-Za-z0-9_-]，数据串通常含 = + / : . 或明显更长。
	if strings.ContainsAny(seg, "=:+/.") || len(seg) > 40 {
		return seg, true
	}
	return "", false
}

// looksLikeVariantName 判断是不是我们自己的变体名（不该被当成数据）。
// extractOOBFTPExfil 从 FTP 回连的 body 里提取文件内容。
//
// FTP 通道的语义和 HTTP 完全不同：body 就是**被外带文件的原文**（多行），
// 不是请求体、也不是 "d=xxx" 这种键值对。所以这里不解析参数，直接判内容形状。
//
// 只在 scheme=="ftp" 时被调用，HTTP 命中永远不会走到这里 —— 否则普通 POST 的
// 多行表单/JSON 会被误标成「带回了文件」。
func extractOOBFTPExfil(body string) OOBExfil {
	body = strings.TrimSpace(body)
	if len(body) < oobExfilMinLen {
		return OOBExfil{}
	}

	// 统一换行：FTP 客户端常把行尾补成 CRLF。
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")

	out := OOBExfil{
		Present: true,
		Raw:     body,
		Decoded: norm,
		Source:  "ftp-body",
	}

	// 二进制/非文本内容不装作"读到了文件"：printableText 对不可打印占比高的
	// 输入返回空串，此时只标记收到了字节，不猜类型。
	if printableText([]byte(norm)) == "" {
		out.Kind = "binary"
		return out
	}

	out.Kind = guessExfilKind(norm)
	out.LooksLikeFile = out.Kind == "file"
	// guessExfilKind 只在整串命中 passwd/PEM 特征时给 file；FTP 场景下
	// 文件特征可能只出现在某一行（例如多行 passwd 里第一行就够），
	// 这里再逐行兜一次，避免"多行文件被当成普通 text"。
	if !out.LooksLikeFile {
		for _, ln := range strings.Split(norm, "\n") {
			if rePasswdLike.MatchString(ln) || rePEMHeader.MatchString(ln) {
				out.LooksLikeFile = true
				out.Kind = "file"
				break
			}
		}
	}
	return out
}

func looksLikeVariantName(s string) bool {
	if len(s) > 40 {
		return false
	}
	for _, r := range s {
		ok := r == '_' || r == '-' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// buildExfil 组装结果：先 URL 解码，再尝试 Base64 解码，记录做过的还原。
func buildExfil(raw, source string, wasEncoded bool) OOBExfil {
	out := OOBExfil{Present: true, Raw: raw, Source: source}
	decoded := raw
	enc := []string{}

	// URL 编码还原。
	// 注意：pickExfilQuery 走 ParseQuery，值已被自动解码，所以 raw 通常已是明文；
	// 这里再解一次是为了 path/body 来的值（它们不经过 ParseQuery）。
	// 于是"是否被编码过"只能靠调用方传进来的 wasEncoded 判断，不能比 raw 与结果。
	if d, err := url.QueryUnescape(raw); err == nil && d != raw {
		decoded = d
	}
	if wasEncoded && len(enc) == 0 {
		enc = append(enc, "url")
	}

	// Base64 解码：只有当结果看起来像文本时才采用，避免把随机串解成乱码。
	if s := strings.TrimSpace(decoded); len(s) >= 8 && len(s)%4 == 0 && reB64Like.MatchString(s) {
		if txt, ok := tryBase64(s); ok {
			decoded = txt
			enc = append(enc, "base64")
		}
	}

	out.Decoded = decoded
	out.Encoding = strings.Join(enc, "+")
	out.Kind = guessExfilKind(decoded)
	out.LooksLikeFile = rePasswdLike.MatchString(decoded) || rePEMHeader.MatchString(decoded)
	return out
}

// tryBase64 尝试 Base64 解码，并做两处容错：
//   - url.ParseQuery 会把 Base64 里的 '+' 当成空格，这里把空格换回 '+' 重试；
//   - 只接受"几乎全是可打印字符"的结果，避免把随机串解成二进制乱码。
func tryBase64(s string) (string, bool) {
	cands := []string{s}
	if strings.Contains(s, " ") {
		cands = append(cands, strings.ReplaceAll(s, " ", "+"))
	}
	for _, c := range cands {
		if b, err := base64.StdEncoding.DecodeString(c); err == nil {
			if txt := printableText(b); txt != "" {
				return txt, true
			}
		}
	}
	return "", false
}

// printableText 只接受"几乎全是可打印字符"的解码结果，否则返回空。
func printableText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	bad := 0
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 0x20 || c > 0x7e {
			bad++
		}
	}
	if bad*10 > len(b) { // 超过 10% 不可打印，就当二进制，不采用
		return ""
	}
	return string(b)
}

// guessExfilKind 粗略判断数据形态，给前端一个提示。
func guessExfilKind(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return ""
	case reJSONObject.MatchString(s):
		return "json"
	case rePasswdLike.MatchString(s) || rePEMHeader.MatchString(s):
		return "file"
	case strings.Contains(s, "\n"):
		return "text"
	case len(s) <= 40 && !strings.ContainsAny(s, " \t"):
		return "token"
	default:
		return "text"
	}
}
