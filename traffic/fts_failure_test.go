package traffic

import (
	"strings"
	"testing"
)

func countExchanges(t *testing.T, tr *Traffic) int {
	t.Helper()
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchanges`).Scan(&n); err != nil {
		t.Fatalf("统计 exchanges 出错：%v", err)
	}
	return n
}

// TestRecordSurvivesFullTextWriteError: a full-text insert that fails for a
// non-corruption reason only loses that index row; the exchange is still stored
// and full-text indexing stays on.
func TestRecordSurvivesFullTextWriteError(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("驱动未启用 FTS5")
	}
	if _, err := tr.db.Exec(`DROP TABLE ex_fts`); err != nil {
		t.Fatal(err)
	}
	const host = "api.example.com"
	tr.record(newFlow(host, "GET", "/v1/health", nil, []byte(`{"status":"ok"}`)))

	if n := countExchanges(t, tr); n != 1 {
		t.Fatalf("全文索引写入失败后 exchanges 有 %d 条，应为 1", n)
	}
	if tr.ftsBroken.Load() {
		t.Fatal("非损坏类错误不应停用全文索引")
	}
	rows, err := tr.query(host, "health", "", 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("元数据搜索应命中 1 条，得到 %d 条，err=%v", len(rows), err)
	}
}

// TestRecordSurvivesCorruptFullTextIndex is the failure seen in production: the
// fts5 index reports SQLITE_CORRUPT. Recording must continue, full-text indexing
// must switch off for the process, and body search must say why.
func TestRecordSurvivesCorruptFullTextIndex(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("驱动未启用 FTS5")
	}
	const host = "api.example.com"
	tr.record(newFlow(host, "POST", "/v1/login", []byte(`{"user":"admin"}`), []byte(`{"token":"abc123"}`)))

	// Overwrite the fts5 structure record (id 10) so the next index write fails
	// with SQLITE_CORRUPT_VTAB.
	if _, err := tr.db.Exec(`UPDATE ex_fts_data SET block = x'ffffffffffffffff' WHERE id = 10`); err != nil {
		t.Fatalf("无法破坏全文索引结构：%v", err)
	}

	tr.record(newFlow(host, "GET", "/v1/health", nil, []byte(`{"status":"ok"}`)))
	tr.record(newFlow(host, "GET", "/v1/me", nil, []byte(`{"id":1}`)))

	if !tr.ftsBroken.Load() {
		t.Fatal("全文索引损坏后应在本进程内停用")
	}
	if n := countExchanges(t, tr); n != 3 {
		t.Fatalf("全文索引损坏后 exchanges 有 %d 条，应为 3（不得丢请求）", n)
	}
	rows, err := tr.query(host, "", "", 0, 10)
	if err != nil || len(rows) != 3 {
		t.Fatalf("元数据搜索应命中 3 条，得到 %d 条，err=%v", len(rows), err)
	}
	if _, err := tr.query(host, "", "token", 0, 10); err == nil || !strings.Contains(err.Error(), "损坏") {
		t.Fatalf("全文索引停用后按正文搜索应返回损坏提示，得到 err=%v", err)
	}
}
