package server

// 静态资源完整性测试（"文件真的在"层面，与 webui_assets_test.go 的 "?v= 剥离" 互补）。
//
// 起因（真实线上缺陷）：构建树 /root/staging-web 漏了 public/ 目录，
// next build 因此没把 public/logo.png、public/logo.svg 写进 out/。
// 侧边栏是 <img src="/logo.png">，取不到时服务端 SPA fallback 返回
// index.html，而 HTTP 状态码仍是 200 —— 浏览器把 HTML 当图片解，
// 左上角 logo 变成空白方块。只测状态码完全发现不了这件事。
//
// 所以这里不测状态码，直接测三件事：
//   1. 页面/JS 里引用的每个静态资源，在 dist 里必须真实存在；
//   2. logo 必须是真图片（魔数正确、尺寸合理）；
//   3. 静态资源内容不得与 index.html 相同（fallback 顶替的确凿特征）。

import (
	"crypto/md5"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const webuiDist = "webui/dist"

// 真正的静态资源后缀；/api/ 前缀是后端接口，不属于静态资源。
var staticAssetRef = regexp.MustCompile(
	`["'(]/((?:[A-Za-z0-9_.\-]+/)*[A-Za-z0-9_\-]+\.(?:png|svg|jpe?g|gif|webp|ico|woff2?|ttf|otf))`)

func requireWebuiDist(t *testing.T) {
	t.Helper()
	st, err := os.Stat(webuiDist)
	if os.IsNotExist(err) {
		t.Skipf("未构建前端（%s 不存在），跳过静态资源完整性测试", webuiDist)
	}
	if err != nil {
		t.Fatalf("stat %s: %v", webuiDist, err)
	}
	if !st.IsDir() {
		t.Fatalf("%s 不是目录", webuiDist)
	}
}

// referencedAssets 收集 dist 内被引用的静态资源，返回 相对路径 → 引用次数。
func referencedAssets(t *testing.T) map[string]int {
	t.Helper()
	refs := map[string]int{}
	scanned := 0
	err := filepath.WalkDir(webuiDist, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".js") && !strings.HasSuffix(path, ".html") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for _, m := range staticAssetRef.FindAllStringSubmatch(string(b), -1) {
			// /api/ 是后端接口路径（例如 /api/devices/pair.png 由 Go 处理），
			// 不属于 embed 的静态资源。
			if strings.HasPrefix(m[1], "api/") {
				continue
			}
			refs[m[1]]++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("遍历 %s: %v", webuiDist, err)
	}
	if scanned == 0 {
		t.Fatalf("%s 里没有任何 .js/.html，前端似乎没有构建", webuiDist)
	}
	return refs
}

// TestWebUIDistReferencedAssetsExist 页面/JS 引用的静态资源必须真实存在。
func TestWebUIDistReferencedAssetsExist(t *testing.T) {
	requireWebuiDist(t)
	refs := referencedAssets(t)
	if len(refs) == 0 {
		t.Fatal("没有扫描到任何静态资源引用，正则或产物可能异常")
	}

	var missing []string
	for ref, n := range refs {
		if _, err := os.Stat(filepath.Join(webuiDist, filepath.FromSlash(ref))); err != nil {
			missing = append(missing, ref+"（"+itoa(n)+" 处引用）")
		}
	}
	if len(missing) > 0 {
		t.Fatalf("以下静态资源被引用但在 %s 里不存在：\n  %s\n"+
			"（历史上曾因构建树缺 public/ 导致 logo.png 丢失，"+
			"而 SPA fallback 仍返回 200 把问题藏住）",
			webuiDist, strings.Join(missing, "\n  "))
	}
	t.Logf("检查了 %d 个被引用的静态资源，全部存在", len(refs))
}

// TestWebUIDistLogoIsRealImage logo 必须是真图片，不能被 HTML 顶替。
func TestWebUIDistLogoIsRealImage(t *testing.T) {
	requireWebuiDist(t)

	png := filepath.Join(webuiDist, "logo.png")
	b, err := os.ReadFile(png)
	if err != nil {
		t.Fatalf("读不到 %s：%v（侧边栏与登录/初始化页都引用它）", png, err)
	}
	// PNG 魔数：89 50 4E 47 0D 0A 1A 0A
	pngMagic := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}
	if len(b) < 8 || string(b[:8]) != string(pngMagic) {
		n := len(b)
		if n > 8 {
			n = 8
		}
		t.Fatalf("%s 的开头不是 PNG 魔数（前 8 字节 % x），"+
			"极可能被 SPA fallback 返回的 index.html 顶替了", png, b[:n])
	}
	if len(b) < 10_000 {
		t.Fatalf("%s 只有 %d 字节，不像正常 logo（源码里的真图近 500KB）", png, len(b))
	}

	svg := filepath.Join(webuiDist, "logo.svg")
	s, err := os.ReadFile(svg)
	if err != nil {
		t.Fatalf("读不到 %s：%v", svg, err)
	}
	head := strings.ToLower(string(s))
	if len(head) > 512 {
		head = head[:512]
	}
	if !strings.Contains(head, "<svg") && !strings.Contains(head, "<?xml") {
		t.Fatalf("%s 不像 SVG（开头 200 字节：%.200q）", svg, head)
	}
	t.Logf("logo.png %d 字节（PNG 魔数正确）、logo.svg %d 字节", len(b), len(s))
}

// TestWebUIDistAssetsNotSPAFallback 静态资源的内容不能等于 index.html。
// 这是"文件不存在、被 fallback 顶替"最确凿的证据。
func TestWebUIDistAssetsNotSPAFallback(t *testing.T) {
	requireWebuiDist(t)

	idx, err := os.ReadFile(filepath.Join(webuiDist, "index.html"))
	if err != nil {
		t.Fatalf("读不到 index.html：%v", err)
	}
	idxSum := md5.Sum(idx)

	for ref := range referencedAssets(t) {
		p := filepath.Join(webuiDist, filepath.FromSlash(ref))
		b, err := os.ReadFile(p)
		if err != nil {
			continue // 缺失由 TestWebUIDistReferencedAssetsExist 负责报告
		}
		if md5.Sum(b) == idxSum {
			t.Errorf("%s 的内容与 index.html 完全相同 —— 说明它被 SPA fallback 顶替了，"+
				"不是真正的资源文件", ref)
		}
	}
}
