package llmpool

import (
	"errors"
	"strings"
	"testing"
)

func trimOf(s string) string { return trimErr(errors.New(s)) }

// 核心场景：LLM 端点 4xx body 回显请求头，Authorization 带真实密钥。
// 生产日志会长期留存，凭据一旦进去只能轮换，所以这条必须脱。
func TestTrimErrRedactsBearerToken(t *testing.T) {
	out := trimOf(`Post "https://api.example.com/v1": 401 requestHeaders="Authorization: Bearer sk-proj-AbCdEf1234567890XyZ"`)
	if strings.Contains(out, "sk-proj-AbCdEf1234567890XyZ") {
		t.Fatalf("密钥泄漏到日志: %s", out)
	}
	if !strings.Contains(out, "Authorization") {
		t.Fatalf("应保留头名便于排障: %s", out)
	}
}

// 各类常见凭据形态逐一验证
func TestTrimErrRedactsCommonCredentialShapes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		leak string
	}{
		{"api_key", `{"api_key":"abcdef123456"}`, "abcdef123456"},
		{"access_key_id", `access_key_id=AKIAIOSFODNN7EXAMPLE`, "AKIAIOSFODNN7EXAMPLE"},
		{"aliyun_akid", `AKIDz8krbsJ5yKBZQpn74WF`, "AKIDz8krbsJ5yKBZQpn74WF"},
		{"password", `password=hunter2pass`, "hunter2pass"},
		{"secret", `secret_key="s3cr3t-value"`, "s3cr3t-value"},
		{"url_credential", `dial tcp://admin:p@ssw0rd@db:5432 failed`, "p@ssw0rd"},
		{"basic_auth", `Authorization: Basic dXNlcjpwYXNz`, "dXNlcjpwYXNz"},
	}
	for _, c := range cases {
		out := trimOf(c.in)
		if strings.Contains(out, c.leak) {
			t.Errorf("%s: 泄漏 %q -> %s", c.name, c.leak, out)
		}
	}
}

// PEM 私钥整块必须被抹掉（含换行，所以要在 TrimSpace/ReplaceAll 之后仍有效）
func TestTrimErrRedactsPEMPrivateKey(t *testing.T) {
	in := "parse failed: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	out := trimOf(in)
	if strings.Contains(out, "MIIEowIBAAKCAQEA") {
		t.Fatalf("私钥体泄漏: %s", out)
	}
}

// 普通错误不能被误伤——过度脱敏会让日志失去排障价值
func TestTrimErrKeepsOrdinaryErrors(t *testing.T) {
	cases := []string{
		"context deadline exceeded",
		"HTTP 502: upstream returned invalid JSON",
		"connection reset by peer",
		`unsupported model "gpt-4o"`,
	}
	for _, in := range cases {
		if got := trimOf(in); got != in {
			t.Errorf("普通错误被改动: %q -> %q", in, got)
		}
	}
}

// 截断仍然生效（原有行为不能丢）
func TestTrimErrStillTruncates(t *testing.T) {
	out := trimOf(strings.Repeat("a", 500))
	if len([]rune(out)) > 302 {
		t.Fatalf("应截断到 300 字符左右，实得 %d", len([]rune(out)))
	}
}

// 开关必须真的能关（排障需要原文时用）
func TestRedactCanBeDisabled(t *testing.T) {
	t.Setenv("ARTEX_LOG_REDACT", "0")
	in := `Authorization: Bearer sk-proj-AbCdEf1234567890XyZ`
	if got := redactSecrets(in); got != in {
		t.Fatalf("关闭后应原样返回，实得 %q", got)
	}
}

// 默认必须开启（不设环境变量时）
func TestRedactOnByDefault(t *testing.T) {
	in := `Authorization: Bearer sk-proj-AbCdEf1234567890XyZ`
	if got := redactSecrets(in); strings.Contains(got, "sk-proj-AbCdEf1234567890XyZ") {
		t.Fatalf("默认必须脱敏，实得 %q", got)
	}
}
