package server

import (
	"database/sql"
	"fmt"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// guardBlockedDSN is deliberately unopenable (port 1). Tests that need a
// database skip themselves when Open fails; nothing can reach a real server.
const guardBlockedDSN = "postgres://blocked:@127.0.0.1:1/blocked?sslmode=disable&connect_timeout=1"

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
//
// It also enforces the test-database guard. That enforcement has to happen
// BEFORE m.Run(), by making the DSN unusable, not by printing a warning: the
// suite's fixtures delete rows (chat_llm_resolve_test.go deletes every LLM
// profile) and they reach PostgreSQL through NewManager/db.Open directly, so a
// warning plus m.Run() left the live database fully writable. That is how one
// `go test ./server` against the production DSN wiped the running server's LLM
// profiles.
func TestMain(m *testing.M) {
	dsn, _, err := db.TestDSN() // already guard-checked: err != nil means "not a test DB"
	if err != nil {
		fmt.Fprintf(os.Stderr, "[test] %v\n[test] 已阻断数据库访问：全部数据库用例将被跳过\n", err)
		if serr := os.Setenv("ARTEX_PG_DSN", guardBlockedDSN); serr != nil {
			os.Exit(1)
		}
		for _, k := range []string{"ARTEX_PG_HOST", "ARTEX_PG_USER", "ARTEX_PG_DBNAME", "ARTEX_PG_PASSWORD"} {
			_ = os.Unsetenv(k)
		}
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
