package store

import (
	"bytes"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func pragma(t *testing.T, s *Store, name string) int64 {
	t.Helper()
	var v int64
	if err := s.db.QueryRow("PRAGMA " + name).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

var caps = Caps{MaxItems: 20_000, MaxBytes: 256 << 20, StrangerMaxItems: 10_000, StrangerMaxBytes: 128 << 20,
	NetworkMaxItems: 5_000, NetworkMaxBytes: 64 << 20}
var life = Lifetimes{Known: 30 * 86400, Unknown: 86400}

func mb(n int) string { return fmt.Sprintf("%043d", n) }

// The file returns freed pages and keeps its WAL bounded.
func TestVacuumAndWALSettings(t *testing.T) {
	s := open(t)
	if v := pragma(t, s, "auto_vacuum"); v != 2 {
		t.Fatalf("auto_vacuum %d, want 2 (incremental)", v)
	}
	if v := pragma(t, s, "journal_size_limit"); v != walLimit {
		t.Fatalf("journal_size_limit %d", v)
	}
	if err := s.Touch(mb(1), 1000, nil); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1000, 0)
	for i := range 40 {
		if _, err := s.Send(mb(2), 1, []string{mb(1)}, bytes.Repeat([]byte{byte(i)}, 256<<10), at, caps, life); err != nil {
			t.Fatal(err)
		}
	}
	before := pragma(t, s, "page_count")
	if _, err := s.Expire(1000+30*86400, Retention{IdleTTL: 1 << 40, JoinGrace: 600}); err != nil {
		t.Fatal(err)
	}
	if after := pragma(t, s, "page_count"); after > before/4 {
		t.Fatalf("pages %d → %d: freed pages were not returned", before, after)
	}
	if free := pragma(t, s, "freelist_count"); free != 0 {
		t.Fatalf("%d free pages left after the vacuum", free)
	}
}

// Last use is kept to the hour.
func TestTouchKeepsTheHour(t *testing.T) {
	s := open(t)
	if err := s.Touch(mb(1), 7*3600+1234, nil); err != nil {
		t.Fatal(err)
	}
	var last int64
	s.db.QueryRow(`SELECT last_seen FROM mailboxes WHERE id = ?`, mb(1)).Scan(&last)
	if last != 7*3600 {
		t.Fatalf("last_seen %d, want %d", last, 7*3600)
	}
	if err := s.Touch(mb(1), 9*3600+5, nil); err != nil {
		t.Fatal(err)
	}
	s.db.QueryRow(`SELECT last_seen FROM mailboxes WHERE id = ?`, mb(1)).Scan(&last)
	if last != 9*3600 {
		t.Fatalf("last_seen %d, want %d", last, 9*3600)
	}
	if err := s.SetPush(mb(3), PushTarget{Platform: "apns", Token: "ab"}, 5*3600+17); err != nil {
		t.Fatal(err)
	}
	s.db.QueryRow(`SELECT last_seen FROM mailboxes WHERE id = ?`, mb(3)).Scan(&last)
	if last != 5*3600 {
		t.Fatalf("SetPush last_seen %d", last)
	}
	if err := s.Touch(mb(4), 1, func() bool { return false }); err != ErrNewMailboxRefused {
		t.Fatalf("refused creation: %v", err)
	}
}

// Expiry runs in batches and the usage counters stay exact through every path.
func TestBatchedExpiryAndCounters(t *testing.T) {
	s := open(t)
	at := time.Unix(10_000, 0)
	recipients := []string{mb(1), mb(2), mb(3)}
	if err := s.Touch(mb(1), 10_000, nil); err != nil {
		t.Fatal(err)
	}
	// mb(1) has sent to mb(9), so mb(9)'s items for mb(1) are not a stranger's.
	if _, err := s.Send(mb(1), 2, []string{mb(9)}, []byte{9}, at, caps, life); err != nil {
		t.Fatal(err)
	}
	n := batchSize*2 + 7
	for i := range n {
		if _, err := s.Send(mb(9), 1, recipients, []byte{byte(i), 1, 2, 3}, at, caps, life); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string) {
		t.Helper()
		var bad int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM (
			SELECT recipient, COUNT(*) AS c, SUM(size) AS b, SUM(stranger) AS sc, SUM(size * stranger) AS sb
			FROM items GROUP BY recipient) AS i
			FULL OUTER JOIN usage AS u USING (recipient)
			WHERE i.c IS NOT u.items OR i.b IS NOT u.bytes OR i.sc IS NOT u.s_items OR i.sb IS NOT u.s_bytes`).Scan(&bad); err != nil {
			t.Fatal(err)
		}
		if bad != 0 {
			t.Fatalf("%s: %d recipients whose usage disagrees with items", when, bad)
		}
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM (
			SELECT recipient, tag, COUNT(*) AS c, SUM(size) AS b FROM items WHERE stranger = 1 GROUP BY recipient, tag) AS i
			FULL OUTER JOIN stranger_usage AS u USING (recipient, tag)
			WHERE i.c IS NOT u.items OR i.b IS NOT u.bytes`).Scan(&bad); err != nil {
			t.Fatal(err)
		}
		if bad != 0 {
			t.Fatalf("%s: %d pairs whose usage disagrees with items", when, bad)
		}
	}
	check("after sends")
	var strangers int64
	s.db.QueryRow(`SELECT s_items FROM usage WHERE recipient = ?`, mb(1)).Scan(&strangers)
	if strangers != 0 {
		t.Fatalf("a peer's items counted as a stranger's: %d", strangers)
	}
	items, err := s.Inbox(mb(1), "", 3, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ack(mb(1), []string{items[0].ID, items[1].ID}, 10_000*1_000_000); err != nil {
		t.Fatal(err)
	}
	check("after ack")
	// Day two: the two unknown recipients' items (2n) go, in batches; the known one's stay.
	e, err := s.Expire(10_000+86400, Retention{IdleTTL: 1 << 40, JoinGrace: 600})
	if err != nil {
		t.Fatal(err)
	}
	if e.Items != int64(2*n+1) { // and mb(9), which never made a request, loses mb(1)'s item
		t.Fatalf("expired %d items, want %d", e.Items, 2*n+1)
	}
	check("after expiry")
	if err := s.DeleteMailbox(mb(1), (10_000+86400)*1_000_000); err != nil {
		t.Fatal(err)
	}
	check("after delete")
	var items0, blobs int64
	s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM items), (SELECT COUNT(*) FROM blobs)`).Scan(&items0, &blobs)
	if items0 != 0 || blobs != 0 {
		t.Fatalf("left %d items, %d blobs", items0, blobs)
	}
	if orphans, err := s.SafetyNet((10_000 + 86400) * 1_000_000); err != nil || orphans != 0 {
		t.Fatalf("safety net: %d, %v", orphans, err)
	}
}

// The safety net finds a blob left without items and a stale last id.
func TestSafetyNet(t *testing.T) {
	s := open(t)
	for i := range 3000 {
		if _, err := s.db.Exec(`INSERT INTO blobs (data) VALUES (?)`, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO seqs (recipient, last) VALUES (?, 1)`, mb(5)); err != nil {
		t.Fatal(err)
	}
	n, err := s.SafetyNet(10 * hourMicros)
	if err != nil || n != 3000 {
		t.Fatalf("removed %d, %v", n, err)
	}
	var seqs int
	s.db.QueryRow(`SELECT COUNT(*) FROM seqs`).Scan(&seqs)
	if seqs != 0 {
		t.Fatal("stale last id kept")
	}
}

// A file from before schema version 1 opens with its items and their 30-day expiry.
func TestMigratesVersionZero(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE mailboxes (id TEXT PRIMARY KEY, last_seen INTEGER NOT NULL, push_platform TEXT,
			push_token TEXT, push_sandbox INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
		CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB NOT NULL);
		CREATE TABLE items (seq INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL, id TEXT NOT NULL,
			sender TEXT NOT NULL, at INTEGER NOT NULL, blob_id INTEGER NOT NULL, size INTEGER NOT NULL,
			UNIQUE (recipient, id));
		CREATE INDEX items_by_at ON items (at);
		INSERT INTO blobs (id, data) VALUES (1, x'0102');
		INSERT INTO items (recipient, id, sender, at, blob_id, size) VALUES ('r', '0000000000000001', 's', 100, 1, 2);`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var expires, items, bytes, sItems, nItems int64
	s.db.QueryRow(`SELECT expires FROM items`).Scan(&expires)
	s.db.QueryRow(`SELECT items, bytes, s_items FROM usage WHERE recipient = 'r'`).Scan(&items, &bytes, &sItems)
	s.db.QueryRow(`SELECT items FROM stranger_usage WHERE recipient = 'r'`).Scan(&nItems)
	if expires != 100+30*86400 || items != 1 || bytes != 2 || sItems != 1 || nItems != 1 {
		t.Fatalf("migrated: expires %d, usage %d/%d, strangers %d/%d", expires, items, bytes, sItems, nItems)
	}
	if v := pragma(t, s, "auto_vacuum"); v != 2 {
		t.Fatalf("auto_vacuum %d after migration", v)
	}
	if v := pragma(t, s, "user_version"); v != schemaVersion {
		t.Fatalf("user_version %d", v)
	}
}

// A version-1 file has no peers. A and B sent to each other, so after the
// migration neither is a stranger to the other, while C, who never sent, still is to A.
func TestMigratesVersionOnePeers(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE mailboxes (id TEXT PRIMARY KEY, last_seen INTEGER NOT NULL, push_platform TEXT,
			push_token TEXT, push_sandbox INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
		CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB NOT NULL);
		CREATE TABLE items (seq INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL, id TEXT NOT NULL,
			sender TEXT NOT NULL, at INTEGER NOT NULL, expires INTEGER NOT NULL, blob_id INTEGER NOT NULL,
			size INTEGER NOT NULL, UNIQUE (recipient, id));
		CREATE TABLE usage (recipient TEXT PRIMARY KEY, items INTEGER NOT NULL, bytes INTEGER NOT NULL) WITHOUT ROWID;
		CREATE TABLE pair_usage (recipient TEXT NOT NULL, sender TEXT NOT NULL, items INTEGER NOT NULL,
			bytes INTEGER NOT NULL, PRIMARY KEY (recipient, sender)) WITHOUT ROWID;
		CREATE TABLE seqs (recipient TEXT PRIMARY KEY, last INTEGER NOT NULL) WITHOUT ROWID;
		INSERT INTO mailboxes (id, last_seen) VALUES ('A', 0), ('B', 0);
		INSERT INTO blobs (id, data) VALUES (1, x'01'), (2, x'0203');
		INSERT INTO items (recipient, id, sender, at, expires, blob_id, size) VALUES
			('B', '0000000000000001', 'A', 7300, 99999999, 1, 1),
			('C', '0000000000000001', 'A', 7300, 99999999, 1, 1),
			('A', '0000000000000001', 'B', 3700, 99999999, 2, 2);
		INSERT INTO usage VALUES ('A', 1, 2), ('B', 1, 1), ('C', 1, 1);
		PRAGMA user_version = 1;`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var peers string
	s.db.QueryRow(`SELECT group_concat(owner || '>' || peer || '@' || at, ' ') FROM
		(SELECT * FROM peers ORDER BY owner, peer)`).Scan(&peers)
	if peers != "A>B@7200 A>C@7200 B>A@3600" {
		t.Fatalf("peers %q", peers)
	}
	sItems := func(r string) (n int64) {
		s.db.QueryRow(`SELECT s_items FROM usage WHERE recipient = ?`, r).Scan(&n)
		return n
	}
	if a, b, c := sItems("A"), sItems("B"), sItems("C"); a != 0 || b != 0 || c != 1 {
		t.Fatalf("stranger items A %d, B %d, C %d; want 0, 0, 1", a, b, c)
	}
	if held, networks, err := s.NetworkUse(0); err != nil || held != 3 || networks != 1 {
		t.Fatalf("old blobs under tag 0: %d bytes, %d networks, %v", held, networks, err)
	}
	// A stranger is still held to the strangers' share; B, an old peer, is not.
	tight := Caps{MaxItems: 10, MaxBytes: 1 << 20, StrangerMaxItems: 0, StrangerMaxBytes: 0,
		NetworkMaxItems: 0, NetworkMaxBytes: 0}
	now := time.Unix(10_000, 0)
	if _, err := s.Send("B", 1, []string{"A"}, []byte{1}, now, tight, life); err != nil {
		t.Fatalf("old peer B to A: %v", err)
	}
	if _, err := s.Send("Z", 1, []string{"A"}, []byte{1}, now, tight, life); err != ErrFull {
		t.Fatalf("stranger Z to A: %v, want ErrFull", err)
	}
}

// Totals reads the byte counts the store keeps; it never measures a blob.
func TestTotalsUseKeptByteCounts(t *testing.T) {
	s := open(t)
	// A row whose size differs from its data's length shows which of the two Totals reads.
	if _, err := s.db.Exec(`INSERT INTO blobs (data, tag, size) VALUES (x'01', 7, 777)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO blobs (data, tag, size) VALUES (x'02', 8, 23)`); err != nil {
		t.Fatal(err)
	}
	tot, err := s.Totals()
	if err != nil || tot.Blobs != 2 || tot.ChargedBytes != 800 {
		t.Fatalf("totals %+v, %v; want 2 blobs, 800 bytes", tot, err)
	}
	if _, err := s.db.Exec(`DELETE FROM blobs WHERE tag = 7`); err != nil {
		t.Fatal(err)
	}
	if tot, err = s.Totals(); err != nil || tot.ChargedBytes != 23 {
		t.Fatalf("totals after a delete %+v, %v; want 23 bytes", tot, err)
	}
}

func TestPushesReadsManyTokensInOneCall(t *testing.T) {
	s := open(t)
	if err := s.SetPush(mb(1), PushTarget{Platform: "apns", Token: "t1", Sandbox: true}, 1000); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPush(mb(2), PushTarget{Platform: "fcm", Token: "t2"}, 1000); err != nil {
		t.Fatal(err)
	}
	if err := s.Touch(mb(3), 1000, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.Pushes([]string{mb(1), mb(2), mb(3), mb(4)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[mb(1)] != (PushTarget{Platform: "apns", Token: "t1", Sandbox: true}) || got[mb(2)].Token != "t2" {
		t.Fatalf("Pushes = %+v", got)
	}
	if got, err := s.Pushes(nil); err != nil || len(got) != 0 {
		t.Fatalf("Pushes(nil) = %v, %v", got, err)
	}
}

// An empty mailbox keeps its last item id only to the hour, ids still rise
// strictly across emptying, a clock stepped back, and the mailbox being deleted and made again,
// and emptying it over and over never drives ids more than an hour ahead of the clock.
func TestIdleLastIDKeepsOnlyTheHour(t *testing.T) {
	s := open(t)
	const sec = 1_000_000
	t0 := int64(1_765_100_000) // not on an hour
	at := func(us int64) time.Time { return time.UnixMicro(us) }
	last := func() int64 {
		t.Helper()
		var v int64
		if err := s.db.QueryRow(`SELECT last FROM seqs WHERE recipient = ?`, mb(1)).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	var prev string
	deliver := func(arrive, ack int64) string {
		t.Helper()
		if _, err := s.Send(mb(2), 1, []string{mb(1)}, []byte{1}, at(arrive), caps, life); err != nil {
			t.Fatal(err)
		}
		items, err := s.Inbox(mb(1), "", 10, 1<<20)
		if err != nil || len(items) != 1 {
			t.Fatalf("inbox %v, %v", items, err)
		}
		id := items[0].ID
		if id <= prev {
			t.Fatalf("id %s not above %s", id, prev)
		}
		prev = id
		if _, err := s.Ack(mb(1), []string{id}, ack); err != nil {
			t.Fatal(err)
		}
		return id
	}
	if err := s.Touch(mb(1), t0, nil); err != nil {
		t.Fatal(err)
	}

	// Emptied with its last id behind the clock: kept as the next whole hour.
	deliver(t0*sec, t0*sec+sec)
	boundary := (t0*sec/hourMicros + 1) * hourMicros
	if got := last(); got != boundary {
		t.Fatalf("idle last id %d, want the hour %d", got, boundary)
	}

	// Emptied many times within that hour: ids follow the boundary, a microsecond each, and the
	// stored value is the boundary plus the count, never another hour.
	for i := range 100 {
		deliver((t0+2+int64(i))*sec, (t0+2+int64(i))*sec+sec/2)
	}
	if got := last(); got != boundary+100 {
		t.Fatalf("after 100 emptyings ahead of the clock: %d, want %d", got, boundary+100)
	}

	// Once the clock passes the boundary, ids come from the arrival time again and the next
	// emptying rounds to the following hour.
	later := boundary + 10*sec
	if id := deliver(later, later+sec); id != fmt.Sprintf("%016d", later) {
		t.Fatalf("id after the boundary %s, want the arrival time %d", id, later)
	}
	if got := last(); got != boundary+hourMicros {
		t.Fatalf("idle last id %d, want %d", got, boundary+hourMicros)
	}

	// A clock stepped back three hours still gets ids above every earlier one, and leaves the
	// stored value where it is.
	back := later - 3*hourMicros
	deliver(back, back+sec)
	if got := last(); got != boundary+hourMicros+1 {
		t.Fatalf("after a clock step back: %d", got)
	}

	// Deleted and made again within the hour: the last id stays, so new ids are above it; the
	// safety net drops it only once it is two hours behind the clock.
	if err := s.DeleteMailbox(mb(1), later+2*sec); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SafetyNet(later + 3*sec); err != nil {
		t.Fatal(err)
	}
	if err := s.Touch(mb(1), (later+4*sec)/sec, nil); err != nil {
		t.Fatal(err)
	}
	deliver(later+4*sec, later+5*sec)
	if err := s.DeleteMailbox(mb(1), later+6*sec); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SafetyNet(boundary + 5*hourMicros); err != nil {
		t.Fatal(err)
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM seqs WHERE recipient = ?`, mb(1)).Scan(&n)
	if n != 0 {
		t.Fatal("a deleted mailbox's last id outlived the margin")
	}
}

// Items that expire leave the last id exact; the hourly safety net rounds it.
func TestSafetyNetRoundsAfterExpiry(t *testing.T) {
	s := open(t)
	const sec = 1_000_000
	t0 := int64(1_765_100_000)
	if err := s.Touch(mb(1), t0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Send(mb(2), 1, []string{mb(1)}, []byte{1}, time.Unix(t0, 0), caps, Lifetimes{Known: 60, Unknown: 60}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Expire(t0+60, Retention{IdleTTL: 1 << 40, PeerTTL: 1 << 40, JoinGrace: 600}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SafetyNet((t0 + 61) * sec); err != nil {
		t.Fatal(err)
	}
	var v int64
	s.db.QueryRow(`SELECT last FROM seqs WHERE recipient = ?`, mb(1)).Scan(&v)
	if v%hourMicros != 0 || v < t0*sec {
		t.Fatalf("last id after expiry and the safety net: %d, want a whole hour above %d", v, t0*sec)
	}
}
