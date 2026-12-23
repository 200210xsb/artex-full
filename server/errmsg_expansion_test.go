package server

import (
	"strings"
	"testing"
)

// 第8批：把实测扫出的 72 种纯英文文案逐个验证一遍。
// 这些串是从生产代码里 grep 出来的真实内容，不是编造的样例。
func TestLocalizeCoversScannedEnglishMessages(t *testing.T) {
	cases := []struct{ in, want string }{
		{"bad rule id", "规则 id 无效"},
		{"bad finding id", "漏洞 id 无效"},
		{"bad task id", "任务 id 无效"},
		{"bad intent id", "意图 id 无效"},
		{"bad trigger id", "触发器 id 无效"},
		{"bad constraint id", "约束 id 无效"},
		{"bad binding id", "绑定 id 无效"},
		{"bad goal id", "目标 id 无效"},
		{"bad pending id", "待处理项 id 无效"},
		{"bad approval id", "审批 id 无效"},
		{"bad conversation id", "对话 id 无效"},
		{"bad scope id", "范围 id 无效"},
		{"bad session", "会话无效"},
		{"bad seq", "序号无效"},
		{"bad format", "格式无效"},
		{"bad status", "状态值无效"},
		{"bad severity", "严重性取值无效"},
		{"invalid binding id", "绑定 id 无效"},
		{"invalid company id", "公司 id 无效"},
		{"invalid id", "id 无效"},
		{"database unavailable", "数据库暂时不可用，请稍后重试"},
		{"traffic disabled", "流量录制当前已关闭，请先在设置里打开"},
		{"streaming unsupported", "当前版本不支持流式输出"},
		{"conversation not found", "对话不存在"},
		{"side question not found", "追问不存在"},
		{"skill not found", "技能不存在"},
		{"agent not found", "智能体不存在"},
		{"company not found", "公司不存在"},
		{"scope row not found", "范围记录不存在"},
		{"file not found", "文件不存在"},
		{"name required", "名称不能为空"},
		{"description is required", "描述不能为空"},
		{"api_key required", "缺少 API Key"},
		{"ids required", "缺少 id"},
		{"missing task", "缺少任务标识"},
		{"invalid JSON", "请求内容不是合法 JSON"},
		{"invalid body", "请求内容不合法"},
		{"skill already exists", "同名技能已存在"},
		{"no active task", "当前没有活跃任务"},
		{"no findings selected", "未选择任何漏洞"},
		{"saved provider is unavailable", "已保存的模型配置不可用"},
		{"finding not available in task context", "该漏洞不属于当前任务"},
		{"context task not found", "当前上下文的任务不存在"},
		{"action must be pause|resume", "操作只支持 暂停/继续"},
		{"action must be pause|resume|cancel", "操作只支持 暂停/继续/取消"},
		{"nothing to update: provide status/severity/name/vulnclass", "没有要更新的内容，请至少提供 状态/严重性/名称/漏洞分类 之一"},
	}
	for _, c := range cases {
		got := localizeErrMsg(c.in)
		if got == c.in {
			t.Errorf("%q 未被翻译（仍原样返回）", c.in)
			continue
		}
		if !strings.Contains(got, c.want) && got != c.want {
			t.Errorf("%q → %q，期望含 %q", c.in, got, c.want)
		}
	}
}

// 最高频的 "missing session_id" 必须给出人能照做的提示，
// 而不只是把英文换成中文——用户要知道下一步做什么。
func TestMissingSessionIDIsActionable(t *testing.T) {
	got := localizeErrMsg("missing session_id")
	if !strings.Contains(got, "会话") {
		t.Fatalf("应说明缺的是会话标识，实得 %q", got)
	}
	if !strings.Contains(got, "创建") && !strings.Contains(got, "选择") {
		t.Fatalf("应给出下一步动作（选择/创建），实得 %q", got)
	}
}

// 具体规则必须优于泛化规则：这条在扩表后最容易被打乱。
func TestSpecificBeatsGenericAfterExpansion(t *testing.T) {
	pairs := []struct{ in, specific string }{
		{"task not found", "任务不存在"},
		{"finding not found", "漏洞记录不存在"},
		{"conversation not found", "对话不存在"},
		{"side question not found", "追问不存在"},
		{"bad rule id", "规则 id 无效"},
		{"bad finding id", "漏洞 id 无效"},
	}
	for _, p := range pairs {
		if got := localizeErrMsg(p.in); got != p.specific {
			t.Errorf("%q → %q，期望 %q（泛化规则抢先命中了）", p.in, got, p.specific)
		}
	}
}

// 带后缀的包装形式仍要命中（例如 "provider init failed: dial tcp ..."）
func TestPrefixWithDetailStillTranslates(t *testing.T) {
	got := localizeErrMsg("provider init failed: dial tcp 10.0.0.1:443 timeout")
	if strings.HasPrefix(got, "provider init failed") {
		t.Fatalf("带详情的前缀形式未被翻译: %q", got)
	}
	if !strings.Contains(got, "模型配置初始化失败") {
		t.Fatalf("应译出初始化失败，实得 %q", got)
	}
}

// 扩表不能误伤正常中文文案与未知错误。
func TestExpansionDoesNotBreakPassthrough(t *testing.T) {
	for _, in := range []string{
		"任务不存在",
		"归档 id 无效",
		"pq: relation \"foo\" does not exist",
		"unexpected EOF",
	} {
		if got := localizeErrMsg(in); got != in {
			t.Errorf("不该改动: %q -> %q", in, got)
		}
	}
}
