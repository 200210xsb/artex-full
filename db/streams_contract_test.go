package db

// 这组测试覆盖 format_version 4 的流式表契约。
// 它们不连接 PostgreSQL —— 契约本身是纯函数，必须在没有数据库时也能验证。
// 背景：627 归档因 activity 表 59.9 万行 / 940MB 整表驻留内存而 OOM，
// 修法是把 activity 与 llm_records 一起改成多表流式（v3 -> v4）。
// 这次改动放宽了"只允许 1 个流式表"的旧限制，因此必须证明：
//   (a) 旧包（v2/v3，仅 llm_records）仍然完全可恢复；
//   (b) 新包（v4，多表）被接受；
//   (c) 篡改包（未知表、路径不符、缺 reader、旧版本却声明多表）一律拒绝。

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func streams(tables ...string) map[string]io.Reader {
	out := make(map[string]io.Reader, len(tables))
	for _, t := range tables {
		out[t] = strings.NewReader("")
	}
	return out
}

func TestValidateArchiveStreamsAcceptsLegacySingleTable(t *testing.T) {
	// v2/v3 的既有包：只有 llm_records 一个流式表，必须继续可用。
	for _, version := range []int{2, 3} {
		snapshot := &TaskArchiveSnapshot{
			FormatVersion:  version,
			StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath},
		}
		if err := validateArchiveStreams(snapshot, streams("llm_records")); err != nil {
			t.Fatalf("v%d single-table archive rejected: %v", version, err)
		}
	}
}

func TestValidateArchiveStreamsAcceptsV4MultiTable(t *testing.T) {
	snapshot := &TaskArchiveSnapshot{
		FormatVersion: 4,
		StreamedTables: map[string]string{
			"llm_records": TaskArchiveLLMRecordsPath,
			"activity":    TaskArchiveActivityPath,
		},
	}
	if err := validateArchiveStreams(snapshot, streams("llm_records", "activity")); err != nil {
		t.Fatalf("v4 multi-table archive rejected: %v", err)
	}
}

func TestValidateArchiveStreamsAcceptsV4ThreeStreams(t *testing.T) {
	// 627 的真实形态：三张表同时流式。这是本次修复的验收场景。
	snapshot := &TaskArchiveSnapshot{
		FormatVersion: 4,
		StreamedTables: map[string]string{
			"llm_records":            TaskArchiveLLMRecordsPath,
			"activity":               TaskArchiveActivityPath,
			"side_question_sessions": TaskArchiveSideSessionsPath,
		},
	}
	if err := validateArchiveStreams(snapshot,
		streams("llm_records", "activity", "side_question_sessions")); err != nil {
		t.Fatalf("v4 three-table archive rejected: %v", err)
	}
}

func TestValidateArchiveStreamsAcceptsV4ActivityOnly(t *testing.T) {
	// 某个任务可能没有 llm_records 但 activity 很大，细则上应允许单独流式 activity。
	snapshot := &TaskArchiveSnapshot{
		FormatVersion:  4,
		StreamedTables: map[string]string{"activity": TaskArchiveActivityPath},
	}
	if err := validateArchiveStreams(snapshot, streams("activity")); err != nil {
		t.Fatalf("v4 activity-only archive rejected: %v", err)
	}
}

func TestValidateArchiveStreamsRejectsTampered(t *testing.T) {
	cases := []struct {
		name     string
		snapshot *TaskArchiveSnapshot
		readers  map[string]io.Reader
	}{
		{
			name: "v1 cannot stream",
			snapshot: &TaskArchiveSnapshot{
				FormatVersion:  1,
				StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath},
			},
			readers: streams("llm_records"),
		},
		{
			name: "unknown table",
			snapshot: &TaskArchiveSnapshot{
				FormatVersion:  4,
				StreamedTables: map[string]string{"users": "database/users.ndjson"},
			},
			readers: streams("users"),
		},
		{
			name: "path mismatch for known table",
			snapshot: &TaskArchiveSnapshot{
				FormatVersion:  4,
				StreamedTables: map[string]string{"activity": "../../etc/passwd"},
			},
			readers: streams("activity"),
		},
		{
			name: "missing reader",
			snapshot: &TaskArchiveSnapshot{
				FormatVersion:  4,
				StreamedTables: map[string]string{"activity": TaskArchiveActivityPath},
			},
			readers: map[string]io.Reader{},
		},
		{
			name: "v3 declares two tables",
			snapshot: &TaskArchiveSnapshot{
				FormatVersion: 3,
				StreamedTables: map[string]string{
					"llm_records": TaskArchiveLLMRecordsPath,
					"activity":    TaskArchiveActivityPath,
				},
			},
			readers: streams("llm_records", "activity"),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateArchiveStreams(c.snapshot, c.readers)
			if !errors.Is(err, ErrTaskArchiveFormatMismatch) {
				t.Fatalf("expected ErrTaskArchiveFormatMismatch, got %v", err)
			}
		})
	}
}

func TestValidateArchiveStreamsNoStreamsIsFine(t *testing.T) {
	// 没有流式表（全部内联在 manifest 里）对任何受支持版本都合法。
	for _, version := range []int{1, 2, 3, 4} {
		snapshot := &TaskArchiveSnapshot{FormatVersion: version}
		if err := validateArchiveStreams(snapshot, nil); err != nil {
			t.Fatalf("v%d inline archive rejected: %v", version, err)
		}
	}
}

func TestTaskArchiveStreamPathsAreCanonical(t *testing.T) {
	// 导出给 server 层使用的路径必须与白名单一致，否则写出与恢复会不一致。
	if got := TaskArchiveStreamPath("llm_records"); got != TaskArchiveLLMRecordsPath {
		t.Fatalf("llm_records path = %q", got)
	}
	if got := TaskArchiveStreamPath("activity"); got != TaskArchiveActivityPath {
		t.Fatalf("activity path = %q", got)
	}
	if got := TaskArchiveStreamPath("side_question_sessions"); got != TaskArchiveSideSessionsPath {
		t.Fatalf("side_question_sessions path = %q", got)
	}
	if got := TaskArchiveStreamPath("not_a_table"); got != "" {
		t.Fatalf("non-streamable table returned %q", got)
	}
	if !TaskArchiveStreamPathAllowed("activity", TaskArchiveActivityPath) {
		t.Fatal("canonical activity path should be allowed")
	}
	if TaskArchiveStreamPathAllowed("activity", "database/other.ndjson") {
		t.Fatal("non-canonical path must be rejected")
	}
	if TaskArchiveStreamPathAllowed("users", "database/users.ndjson") {
		t.Fatal("unknown table must be rejected")
	}
	// 顺序稳定，便于写出侧按固定顺序创建文件。
	names := TaskArchiveStreamTables()
	want := []string{"llm_records", "activity", "side_question_sessions"}
	if len(names) != len(want) {
		t.Fatalf("stream table order = %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("stream table order = %v, want %v", names, want)
		}
	}
	// 白名单与顺序表必须完全一致，否则写出侧会漏建某个流式文件。
	for _, name := range names {
		if TaskArchiveStreamPath(name) == "" {
			t.Fatalf("table %q is listed but has no canonical path", name)
		}
	}
	if len(taskArchiveStreamableTables) != len(names) {
		t.Fatalf("whitelist (%d) and ordered list (%d) disagree",
			len(taskArchiveStreamableTables), len(names))
	}
}

// 旧归档缺少 memory/context_info 时，两条恢复路径都必须补成 {}。
// 这条测试把「整表路径」与「流式路径」的兼容行为钉在一起，
// 防止将来只改一条路径导致另一条静默写入 NULL。
func TestArchiveSideQuestionDefaultsApplyToBothPaths(t *testing.T) {
	cases := []struct {
		table string
		field string
	}{
		{"side_question_sessions", "memory"},
		{"side_question_requests", "context_info"},
	}
	for _, c := range cases {
		t.Run(c.table, func(t *testing.T) {
			if got := archiveSideQuestionDefaultField(c.table); got != c.field {
				t.Fatalf("default field for %s = %q, want %q", c.table, got, c.field)
			}
			// 缺失 -> 补 {}（并报告已修改）
			row := map[string]json.RawMessage{"session_key": json.RawMessage(`"s1"`)}
			if !fillArchiveRowDefaults(c.table, row) {
				t.Fatal("missing field should be reported as patched")
			}
			if string(row[c.field]) != "{}" {
				t.Fatalf("missing field patched to %s, want {}", row[c.field])
			}
			// 显式 null -> 也补 {}，否则 json_populate_record 会写 NULL 并违反 NOT NULL
			row = map[string]json.RawMessage{c.field: json.RawMessage(`null`)}
			if !fillArchiveRowDefaults(c.table, row) {
				t.Fatal("null field should be reported as patched")
			}
			if string(row[c.field]) != "{}" {
				t.Fatalf("null field patched to %s, want {}", row[c.field])
			}
			// 已有真实值 -> 不动
			row = map[string]json.RawMessage{c.field: json.RawMessage(`{"k":1}`)}
			if fillArchiveRowDefaults(c.table, row) {
				t.Fatal("existing value must not be overwritten")
			}
			if string(row[c.field]) != `{"k":1}` {
				t.Fatalf("existing value changed to %s", row[c.field])
			}
		})
	}
	// 无关表不受影响
	if archiveSideQuestionDefaultField("activity") != "" {
		t.Fatal("activity must have no default-field patch")
	}
}
