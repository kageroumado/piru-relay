// Package store keeps the relay's state in one SQLite file: mailboxes (last use and push
// token), sealed blobs stored once, one item per recipient, and join slots.
//
// Every method runs on a single connection, so each call is serialized with every other and a
// transaction never waits on a sibling. Times are unix seconds supplied by the caller, which is
// how tests drive expiry with a fake clock.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, registered as "sqlite"
)

// Store is the relay's persistent state.
type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS mailboxes (
	id            TEXT PRIMARY KEY,
	last_seen     INTEGER NOT NULL,
	push_platform TEXT,
	push_token    TEXT,
	push_sandbox  INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS blobs (
	id   INTEGER PRIMARY KEY,
	data BLOB NOT NULL,
	tag  INTEGER NOT NULL DEFAULT 0, -- the sender's network, keyed per process (Send)
	size INTEGER NOT NULL DEFAULT 0  -- charged to tag: the blob's length plus Caps.ItemCharge per item
);

-- The bytes each sender network is charged for what it stores, kept by the triggers below, so a
-- send can be held to its network's share of the relay's storage (relay.Server.admitStore).
CREATE TABLE IF NOT EXISTS network_usage (
	tag   INTEGER PRIMARY KEY,
	bytes INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS blobs_added AFTER INSERT ON blobs BEGIN
	INSERT INTO network_usage (tag, bytes) VALUES (NEW.tag, NEW.size)
		ON CONFLICT (tag) DO UPDATE SET bytes = bytes + NEW.size;
END;

CREATE TRIGGER IF NOT EXISTS blobs_removed AFTER DELETE ON blobs BEGIN
	UPDATE network_usage SET bytes = bytes - OLD.size WHERE tag = OLD.tag;
	DELETE FROM network_usage WHERE tag = OLD.tag AND bytes <= 0;
END;

CREATE TABLE IF NOT EXISTS items (
	seq       INTEGER PRIMARY KEY AUTOINCREMENT,
	recipient TEXT NOT NULL,
	id        TEXT NOT NULL,
	sender    TEXT NOT NULL,
	at        INTEGER NOT NULL,
	expires   INTEGER NOT NULL,
	blob_id   INTEGER NOT NULL,
	size      INTEGER NOT NULL,
	stranger  INTEGER NOT NULL DEFAULT 1, -- 1 when the recipient had never sent to the sender
	tag       INTEGER NOT NULL DEFAULT 0, -- the sender's network, keyed per process (Send)
	UNIQUE (recipient, id)
);
CREATE INDEX IF NOT EXISTS items_by_recipient ON items (recipient, seq, size);
CREATE INDEX IF NOT EXISTS items_by_expires ON items (expires);
CREATE INDEX IF NOT EXISTS items_by_blob ON items (blob_id);

-- What waits for each recipient: in all, from strangers (senders it has never sent to), and
-- from strangers on each network. The triggers below keep all three in step with items on
-- every insert and delete, so a send checks its caps with a few key lookups.
CREATE TABLE IF NOT EXISTS usage (
	recipient TEXT PRIMARY KEY,
	items     INTEGER NOT NULL,
	bytes     INTEGER NOT NULL,
	s_items   INTEGER NOT NULL,
	s_bytes   INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS stranger_usage (
	recipient TEXT NOT NULL,
	tag       INTEGER NOT NULL,
	items     INTEGER NOT NULL,
	bytes     INTEGER NOT NULL,
	PRIMARY KEY (recipient, tag)
) WITHOUT ROWID;

CREATE TRIGGER IF NOT EXISTS items_added AFTER INSERT ON items BEGIN
	INSERT INTO usage (recipient, items, bytes, s_items, s_bytes)
		VALUES (NEW.recipient, 1, NEW.size, NEW.stranger, NEW.size * NEW.stranger)
		ON CONFLICT (recipient) DO UPDATE SET items = items + 1, bytes = bytes + NEW.size,
			s_items = s_items + NEW.stranger, s_bytes = s_bytes + NEW.size * NEW.stranger;
	INSERT INTO stranger_usage (recipient, tag, items, bytes)
		SELECT NEW.recipient, NEW.tag, 1, NEW.size WHERE NEW.stranger = 1
		ON CONFLICT (recipient, tag) DO UPDATE SET items = items + 1, bytes = bytes + NEW.size;
END;

-- A deleted item takes its counts with it, and its blob when no other item refers to it.
CREATE TRIGGER IF NOT EXISTS items_removed AFTER DELETE ON items BEGIN
	UPDATE usage SET items = items - 1, bytes = bytes - OLD.size,
		s_items = s_items - OLD.stranger, s_bytes = s_bytes - OLD.size * OLD.stranger
		WHERE recipient = OLD.recipient;
	DELETE FROM usage WHERE recipient = OLD.recipient AND items <= 0;
	UPDATE stranger_usage SET items = items - 1, bytes = bytes - OLD.size
		WHERE OLD.stranger = 1 AND recipient = OLD.recipient AND tag = OLD.tag;
	DELETE FROM stranger_usage WHERE recipient = OLD.recipient AND tag = OLD.tag AND items <= 0;
	DELETE FROM blobs WHERE id = OLD.blob_id
		AND NOT EXISTS (SELECT 1 FROM items WHERE blob_id = OLD.blob_id);
END;

-- The mailboxes each mailbox has sent to (at most maxPeers, the most recent, each for
-- Retention.PeerTTL from its last send, to the hour): those are not strangers when they send
-- back. Written at send time only, so no third party can join it.
CREATE TABLE IF NOT EXISTS peers (
	owner TEXT NOT NULL,
	peer  TEXT NOT NULL,
	at    INTEGER NOT NULL,
	PRIMARY KEY (owner, peer)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS peers_by_at ON peers (at);

-- The last item id given to each recipient mailbox, or once nothing waits in it, that id rounded
-- up to a whole hour of microseconds (roundIdle), so at rest it tells only the hour. A row
-- outlives its mailbox until every id it could have given is two hours behind the clock
-- (SafetyNet); ids given afterwards start from the arrival time and stay above it.
CREATE TABLE IF NOT EXISTS seqs (
	recipient TEXT PRIMARY KEY,
	last      INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS join_slots (
	slot    TEXT PRIMARY KEY,
	expires INTEGER NOT NULL,
	spent   INTEGER NOT NULL DEFAULT 0,
	sender1 TEXT,
	sender2 TEXT
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS join_msgs (
	slot   TEXT NOT NULL,
	n      INTEGER NOT NULL,
	sender TEXT NOT NULL,
	msg    BLOB NOT NULL,
	PRIMARY KEY (slot, n)
) WITHOUT ROWID;
`

// schemaVersion is stored in PRAGMA user_version once the file has the current schema.
const schemaVersion = 3

// walLimit is what a checkpointed WAL file is truncated back to.
const walLimit = 64 << 20

// Open opens (creating if needed) relay.db inside dir. The directory is created with mode 0700.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: data dir: %w", err)
	}
	path := filepath.Join(dir, "relay.db")
	// secure_delete zeroes freed pages, so an acknowledged blob does not linger in the file.
	// auto_vacuum must come before anything creates a table, or SQLite ignores it until a VACUUM.
	dsn := "file:" + path +
		"?_pragma=auto_vacuum(INCREMENTAL)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=secure_delete(1)" +
		"&_pragma=journal_size_limit(" + fmt.Sprint(walLimit) + ")" +
		"&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: schema: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: chmod: %w", err)
	}
	return s, nil
}

// migrate brings a file of any earlier layout to schemaVersion in one transaction, then turns
// on incremental vacuum. A file from before version 1 gains item expiry (30 days from arrival,
// the only lifetime it knew); one from before version 2 gains peers, seeded from the senders and
// recipients of what waits, and the usage counters, filled from what waits. The nonces table of
// version 2 holds nothing the relay reads, and is dropped; blobs from before version 3 gain
// their size and count under network tag 0, which no caller has.
func (s *Store) migrate() error {
	err := s.tx(func(tx *sql.Tx) error {
		var version int
		if err := tx.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
			return err
		}
		var hasItems bool
		if err := tx.QueryRow(`SELECT COUNT(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'items'`).
			Scan(&hasItems); err != nil {
			return err
		}
		old := hasItems && version < 1
		if hasItems && version < 2 {
			for _, col := range []string{"stranger INTEGER NOT NULL DEFAULT 1", "tag INTEGER NOT NULL DEFAULT 0"} {
				name := strings.Fields(col)[0]
				var has bool
				if err := tx.QueryRow(`SELECT COUNT(*) > 0 FROM pragma_table_info('items') WHERE name = ?`, name).
					Scan(&has); err != nil {
					return err
				}
				if !has {
					if _, err := tx.Exec(`ALTER TABLE items ADD COLUMN ` + col); err != nil {
						return err
					}
				}
			}
			if _, err := tx.Exec(`DROP TRIGGER IF EXISTS items_added; DROP TRIGGER IF EXISTS items_removed;
				DROP TABLE IF EXISTS usage; DROP TABLE IF EXISTS pair_usage;`); err != nil {
				return err
			}
		}
		if old {
			var hasExpires bool
			if err := tx.QueryRow(`SELECT COUNT(*) > 0 FROM pragma_table_info('items') WHERE name = 'expires'`).
				Scan(&hasExpires); err != nil {
				return err
			}
			if !hasExpires {
				if _, err := tx.Exec(`ALTER TABLE items ADD COLUMN expires INTEGER NOT NULL DEFAULT 0`); err != nil {
					return err
				}
				if _, err := tx.Exec(`UPDATE items SET expires = at + 2592000`); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(`DROP INDEX IF EXISTS items_by_at`); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DROP TABLE IF EXISTS nonces`); err != nil {
			return err
		}
		if hasItems && version < 3 {
			for _, col := range []string{"tag INTEGER NOT NULL DEFAULT 0", "size INTEGER NOT NULL DEFAULT 0"} {
				if _, err := tx.Exec(`ALTER TABLE blobs ADD COLUMN ` + col); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(`UPDATE blobs SET size = LENGTH(data)`); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		if hasItems && version < 2 {
			// The items still waiting are the only record of who sent to whom before peers were
			// kept, so they seed peers, and an item whose recipient has sent to its sender stops
			// counting as a stranger's before the counters are filled.
			if _, err := tx.Exec(fmt.Sprintf(`
				INSERT INTO peers (owner, peer, at)
					SELECT sender, recipient, MAX(at) - MAX(at) %% %[1]d FROM items WHERE true
					GROUP BY sender, recipient
					ON CONFLICT (owner, peer) DO UPDATE SET at = MAX(at, excluded.at);
				DELETE FROM peers WHERE (owner, peer) IN (SELECT owner, peer FROM
					(SELECT owner, peer, ROW_NUMBER() OVER (PARTITION BY owner ORDER BY at DESC, peer) AS n
					FROM peers) WHERE n > %[2]d);
				UPDATE items SET stranger = 0
					WHERE EXISTS (SELECT 1 FROM peers WHERE owner = items.recipient AND peer = items.sender);`,
				touchGranularity, maxPeers)); err != nil {
				return err
			}
			if _, err := tx.Exec(`
				DELETE FROM usage;
				DELETE FROM stranger_usage;
				INSERT INTO usage (recipient, items, bytes, s_items, s_bytes)
					SELECT recipient, COUNT(*), SUM(size), SUM(stranger), SUM(size * stranger)
					FROM items GROUP BY recipient;
				INSERT INTO stranger_usage (recipient, tag, items, bytes)
					SELECT recipient, tag, COUNT(*), SUM(size) FROM items WHERE stranger = 1
					GROUP BY recipient, tag;`); err != nil {
				return err
			}
		}
		if hasItems && version < 3 {
			if _, err := tx.Exec(`DELETE FROM network_usage;
				INSERT INTO network_usage (tag, bytes) SELECT tag, SUM(size) FROM blobs GROUP BY tag;`); err != nil {
				return err
			}
		}
		_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion))
		return err
	})
	if err != nil {
		return err
	}
	var autoVacuum int
	if err := s.db.QueryRow(`PRAGMA auto_vacuum`).Scan(&autoVacuum); err != nil {
		return err
	}
	if autoVacuum != 2 {
		// A file created before auto_vacuum was set needs one VACUUM to switch, which takes
		// about the file's size in free disk. If that fails the relay still runs: freed pages
		// are reused, only not returned to the file system, and the next start tries again.
		if _, err := s.db.Exec(`PRAGMA auto_vacuum = INCREMENTAL`); err == nil {
			_, _ = s.db.Exec(`VACUUM`)
		}
	}
	return nil
}

// Close checkpoints and closes the database.
func (s *Store) Close() error {
	_, _ = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return s.db.Close()
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Used is the bytes of database pages holding data: the file's size less its free pages.
func (s *Store) Used() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT (p.page_count - f.freelist_count) * z.page_size
		FROM pragma_page_count() AS p, pragma_freelist_count() AS f, pragma_page_size() AS z`).Scan(&n)
	return n, err
}

// NetworkUse is the bytes charged to senders on network tag (Send), and how many networks hold any.
func (s *Store) NetworkUse(tag int64) (bytes, networks int64, err error) {
	err = s.db.QueryRow(`SELECT COALESCE((SELECT bytes FROM network_usage WHERE tag = ?), 0),
		(SELECT COUNT(*) FROM network_usage)`, tag).Scan(&bytes, &networks)
	return bytes, networks, err
}

// hourMicros is an hour in the unit of item ids.
const hourMicros = 3600 * 1_000_000

// seqsMargin is how far behind the clock, in microseconds, a deleted recipient's last id must be
// before its row may go: an id is at most an hour ahead of its arrival (roundIdle), so ids
// started from the arrival time afterwards are above every id the row gave.
const seqsMargin = 2 * hourMicros

// roundIdle rounds recipient's last item id up to the next whole hour once nothing waits for it,
// unless that id is at or ahead of now (both in microseconds): ids run ahead of the clock only
// after a round, and rounding again would push them another hour ahead on every emptying. Ids
// given later are above the rounded value, since each is at least last + 1.
func roundIdle(tx *sql.Tx, recipient string, now int64) error {
	_, err := tx.Exec(fmt.Sprintf(`UPDATE seqs SET last = (last / %[1]d + 1) * %[1]d
		WHERE recipient = ? AND last %% %[1]d != 0 AND last < ?
		AND NOT EXISTS (SELECT 1 FROM items WHERE recipient = ?)`, hourMicros), recipient, now, recipient)
	return err
}

// touchGranularity is the resolution of a mailbox's last use: the 90-day idle rule needs
// nothing finer than an hour, so the relay keeps nothing finer, and writes it at most hourly.
const touchGranularity = 3600

// ErrNewMailboxRefused reports that Touch would have created a mailbox and mayCreate said no.
var ErrNewMailboxRefused = errors.New("store: new mailbox refused")

// Touch records that mailbox made an authenticated request at now, to the hour. A mailbox that
// does not exist yet is created only if mayCreate allows it (ErrNewMailboxRefused otherwise).
func (s *Store) Touch(mailbox string, now int64, mayCreate func() bool) error {
	hour := now - now%touchGranularity
	var last int64
	err := s.db.QueryRow(`SELECT last_seen FROM mailboxes WHERE id = ?`, mailbox).Scan(&last)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if mayCreate != nil && !mayCreate() {
			return ErrNewMailboxRefused
		}
		_, err = s.db.Exec(`INSERT INTO mailboxes (id, last_seen) VALUES (?, ?) ON CONFLICT (id) DO NOTHING`, mailbox, hour)
		return err
	case err != nil:
		return err
	case last < hour:
		_, err = s.db.Exec(`UPDATE mailboxes SET last_seen = ? WHERE id = ? AND last_seen < ?`, hour, mailbox, hour)
		return err
	}
	return nil
}

// Sent is what a send stored: the recipients that had no room (Full), and of those that took
// the item, the ones to whom the sender is a stranger (they have not sent to it in PeerTTL).
type Sent struct {
	Full, Strangers []string
}

// ErrFull reports that a send stored nothing: every recipient was at its caps.
var ErrFull = errors.New("store: recipient mailbox full")

// Caps are the limits on what waits in one mailbox. Senders the mailbox has itself sent to may
// fill all of it; strangers share StrangerMax*, and strangers on one network NetworkMax*. The
// rest is reserved for the mailbox's own peers.
type Caps struct {
	MaxItems         int
	MaxBytes         int64
	StrangerMaxItems int
	StrangerMaxBytes int64
	NetworkMaxItems  int
	NetworkMaxBytes  int64
	// ItemCharge is what each stored item adds to its blob's charge against the sending
	// network's storage (network_usage): the item's own rows, which a blob's length does not count.
	ItemCharge int64
}

// maxPeers bounds the peers kept per mailbox: the most recent it sent to.
const maxPeers = 256

// Lifetimes are how long an item may wait: for a mailbox that exists (has made a request), and
// for an id that has not, which may never.
type Lifetimes struct {
	Known, Unknown int64 // seconds
}

// Send stores blob once and an item for each recipient with room: below its caps in all and,
// when sender is a stranger to it (the recipient has never sent to sender), below the strangers'
// share and the share of strangers on network tag. It returns the recipients without room and the
// strangers among the rest (Sent), and ErrFull with them when none had room (then nothing is
// stored). It records each recipient as a
// peer of sender. Each item's id is max(the recipient's last id + 1, the arrival time in unix
// microseconds), as 16 zero-padded digits (wire.ItemIDLen). The last id may have been rounded up
// to an hour (roundIdle), so an id is an ordered cursor and at most an hour ahead of its arrival.
// Ids rise strictly within a mailbox, sort bytewise by arrival, stay above any id a deleted and
// recreated mailbox once had, and say nothing about traffic to other mailboxes.
func (s *Store) Send(sender string, tag int64, recipients []string, blob []byte, arrival time.Time, caps Caps, life Lifetimes) (Sent, error) {
	now := arrival.Unix()
	micros := arrival.UnixMicro()
	size := int64(len(blob))
	var full, strangers []string
	err := s.tx(func(tx *sql.Tx) error {
		type room struct {
			recipient string
			expires   int64
			stranger  int
		}
		var fits []room
		for _, r := range recipients {
			var items, bytes, sItems, sBytes, nItems, nBytes int64
			err := tx.QueryRow(`SELECT items, bytes, s_items, s_bytes FROM usage WHERE recipient = ?`, r).
				Scan(&items, &bytes, &sItems, &sBytes)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			var peer bool
			if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM peers WHERE owner = ? AND peer = ?)`, r, sender).
				Scan(&peer); err != nil {
				return err
			}
			roomy := items+1 <= int64(caps.MaxItems) && bytes+size <= caps.MaxBytes
			if roomy && !peer {
				err = tx.QueryRow(`SELECT items, bytes FROM stranger_usage WHERE recipient = ? AND tag = ?`, r, tag).
					Scan(&nItems, &nBytes)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				roomy = sItems+1 <= int64(caps.StrangerMaxItems) && sBytes+size <= caps.StrangerMaxBytes &&
					nItems+1 <= int64(caps.NetworkMaxItems) && nBytes+size <= caps.NetworkMaxBytes
			}
			if !roomy {
				full = append(full, r)
				continue
			}
			var known bool
			if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM mailboxes WHERE id = ?)`, r).Scan(&known); err != nil {
				return err
			}
			ttl := life.Unknown
			if known {
				ttl = life.Known
			}
			stranger := 1
			if peer {
				stranger = 0
			} else {
				strangers = append(strangers, r)
			}
			fits = append(fits, room{r, now + ttl, stranger})
		}
		if err := recordPeers(tx, sender, recipients, now-now%touchGranularity); err != nil {
			return err
		}
		if len(fits) == 0 {
			return ErrFull
		}
		charged := size + int64(len(fits))*caps.ItemCharge
		res, err := tx.Exec(`INSERT INTO blobs (data, tag, size) VALUES (?, ?, ?)`, blob, tag, charged)
		if err != nil {
			return err
		}
		blobID, err := res.LastInsertId()
		if err != nil {
			return err
		}
		for _, f := range fits {
			var seq int64
			if err := tx.QueryRow(`
				INSERT INTO seqs (recipient, last) VALUES (?, ?)
				ON CONFLICT (recipient) DO UPDATE SET last = MAX(last + 1, excluded.last)
				RETURNING last`, f.recipient, micros).Scan(&seq); err != nil {
				return err
			}
			id := fmt.Sprintf("%016d", seq)
			if _, err := tx.Exec(`INSERT INTO items (recipient, id, sender, at, expires, blob_id, size, stranger, tag)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				f.recipient, id, sender, now, f.expires, blobID, size, f.stranger, tag); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, ErrFull) {
		// The peers were recorded in the rolled-back transaction; record them on their own.
		if perr := s.tx(func(tx *sql.Tx) error {
			return recordPeers(tx, sender, recipients, now-now%touchGranularity)
		}); perr != nil {
			return Sent{}, perr
		}
		return Sent{Full: full}, ErrFull
	}
	if err != nil {
		return Sent{}, err
	}
	return Sent{Full: full, Strangers: strangers}, nil
}

// recordPeers notes that sender sent to each recipient at hour, keeping its maxPeers most recent.
func recordPeers(tx *sql.Tx, sender string, recipients []string, hour int64) error {
	for _, r := range recipients {
		if _, err := tx.Exec(`INSERT INTO peers (owner, peer, at) VALUES (?, ?, ?)
			ON CONFLICT (owner, peer) DO UPDATE SET at = excluded.at WHERE at < excluded.at`, sender, r, hour); err != nil {
			return err
		}
	}
	_, err := tx.Exec(fmt.Sprintf(`DELETE FROM peers WHERE owner = ? AND peer NOT IN
		(SELECT peer FROM peers WHERE owner = ? ORDER BY at DESC, peer LIMIT %d)`, maxPeers), sender, sender)
	return err
}

// HasItems reports whether anything waits in mailbox with an id after after ("" for any).
func (s *Store) HasItems(mailbox, after string) (bool, error) {
	var ok bool
	err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM items WHERE recipient = ? AND id > ?)`, mailbox, after).Scan(&ok)
	return ok, err
}

// Item is one waiting blob as a recipient sees it.
type Item struct {
	ID   string
	From string
	Blob []byte
}

// Inbox returns the oldest waiting items for mailbox whose id sorts after after ("" for all): at
// most maxItems, and no more blob bytes than maxBytes except that the first item is always
// returned. The after item need not exist any more.
func (s *Store) Inbox(mailbox, after string, maxItems int, maxBytes int64) ([]Item, error) {
	type head struct {
		item   Item
		blobID int64
	}
	var heads []head
	err := s.tx(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, sender, blob_id, size FROM items
			WHERE recipient = ? AND id > ? ORDER BY id LIMIT ?`,
			mailbox, after, maxItems)
		if err != nil {
			return err
		}
		var total int64
		for rows.Next() {
			var h head
			var size int64
			if err := rows.Scan(&h.item.ID, &h.item.From, &h.blobID, &size); err != nil {
				rows.Close()
				return err
			}
			if len(heads) > 0 && total+size > maxBytes {
				break
			}
			total += size
			heads = append(heads, h)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i := range heads {
			if err := tx.QueryRow(`SELECT data FROM blobs WHERE id = ?`, heads[i].blobID).Scan(&heads[i].item.Blob); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	items := make([]Item, len(heads))
	for i, h := range heads {
		items[i] = h.item
	}
	return items, nil
}

// Ack deletes the items with these ids from mailbox only; the items_removed trigger takes every
// blob that lost its last item. Unknown ids are ignored. A mailbox it empties keeps its last id
// to the hour (roundIdle; now is in microseconds).
func (s *Store) Ack(mailbox string, ids []string, now int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var n int64
	err := s.tx(func(tx *sql.Tx) error {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
		args := make([]any, 0, len(ids)+1)
		args = append(args, mailbox)
		for _, id := range ids {
			args = append(args, id)
		}
		res, err := tx.Exec(`DELETE FROM items WHERE recipient = ? AND id IN (`+ph+`)`, args...)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return roundIdle(tx, mailbox, now)
	})
	return n, err
}

// PushTarget is a mailbox's registered push token.
type PushTarget struct {
	Platform string
	Token    string
	Sandbox  bool
}

// SetPush registers mailbox's push token, replacing any earlier one.
func (s *Store) SetPush(mailbox string, t PushTarget, now int64) error {
	_, err := s.db.Exec(`
		INSERT INTO mailboxes (id, last_seen, push_platform, push_token, push_sandbox) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET push_platform = excluded.push_platform,
			push_token = excluded.push_token, push_sandbox = excluded.push_sandbox`,
		mailbox, now-now%touchGranularity, t.Platform, t.Token, t.Sandbox)
	return err
}

// ClearPush forgets mailbox's push token.
func (s *Store) ClearPush(mailbox string) error {
	_, err := s.db.Exec(`UPDATE mailboxes SET push_platform = NULL, push_token = NULL, push_sandbox = 0 WHERE id = ?`, mailbox)
	return err
}

// ClearPushToken forgets mailbox's push token only if it is still token, so a token the push
// service rejected never erases a newer registration.
func (s *Store) ClearPushToken(mailbox, token string) error {
	_, err := s.db.Exec(`UPDATE mailboxes SET push_platform = NULL, push_token = NULL, push_sandbox = 0 WHERE id = ? AND push_token = ?`,
		mailbox, token)
	return err
}

// Pushes returns the push token of each listed mailbox that has one, in one query.
func (s *Store) Pushes(mailboxes []string) (map[string]PushTarget, error) {
	out := make(map[string]PushTarget, len(mailboxes))
	if len(mailboxes) == 0 {
		return out, nil
	}
	args := make([]any, len(mailboxes))
	marks := make([]string, len(mailboxes))
	for i, m := range mailboxes {
		args[i], marks[i] = m, "?"
	}
	rows, err := s.db.Query(`SELECT id, push_platform, push_token, push_sandbox FROM mailboxes
		WHERE push_token IS NOT NULL AND push_platform IS NOT NULL AND id IN (`+strings.Join(marks, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var t PushTarget
		if err := rows.Scan(&id, &t.Platform, &t.Token, &t.Sandbox); err != nil {
			return nil, err
		}
		out[id] = t
	}
	return out, rows.Err()
}

// Push returns mailbox's push token, if it has one.
func (s *Store) Push(mailbox string) (PushTarget, bool, error) {
	var t PushTarget
	var platform, token sql.NullString
	err := s.db.QueryRow(`SELECT push_platform, push_token, push_sandbox FROM mailboxes WHERE id = ?`, mailbox).
		Scan(&platform, &token, &t.Sandbox)
	if errors.Is(err, sql.ErrNoRows) {
		return t, false, nil
	}
	if err != nil {
		return t, false, err
	}
	if !platform.Valid || !token.Valid {
		return t, false, nil
	}
	t.Platform, t.Token = platform.String, token.String
	return t, true, nil
}

// DeleteMailbox deletes mailbox and its push token at once, and the items waiting in it in
// batches of batchSize (with the blobs only they held), so a full mailbox never holds the
// connection for long. Its last item id stays, to the hour, until SafetyNet finds it behind the
// clock, so a mailbox made again with the same key numbers above it (now is in microseconds).
func (s *Store) DeleteMailbox(mailbox string, now int64) error {
	if err := s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM peers WHERE owner = ?`, mailbox); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM mailboxes WHERE id = ?`, mailbox)
		return err
	}); err != nil {
		return err
	}
	if _, err := s.deleteBatched(`recipient = ?`, mailbox); err != nil {
		return err
	}
	return s.tx(func(tx *sql.Tx) error { return roundIdle(tx, mailbox, now) })
}

// batchSize bounds the items one delete transaction removes. With 1 MiB blobs and
// secure_delete zeroing each freed page, 128 items is at most ~128 MiB of writes per transaction.
const batchSize = 128

// deleteBatched deletes the items matching where (a clause over items) in transactions of at
// most batchSize, releasing the connection between them, and returns how many went.
func (s *Store) deleteBatched(where string, args ...any) (int64, error) {
	var total int64
	for {
		var n int64
		err := s.tx(func(tx *sql.Tx) error {
			res, err := tx.Exec(`DELETE FROM items WHERE seq IN (SELECT seq FROM items WHERE `+where+
				fmt.Sprintf(` LIMIT %d)`, batchSize), args...)
			if err != nil {
				return err
			}
			n, _ = res.RowsAffected()
			return nil
		})
		total += n
		if err != nil || n < batchSize {
			return total, err
		}
	}
}

// ErrSlotClosed reports a join slot that is spent or expired, is held by two other
// mailboxes, or already holds its maximum number of messages.
var ErrSlotClosed = errors.New("store: join slot closed")

// JoinLimits bound one join slot.
type JoinLimits struct {
	TTL     int64 // seconds from the first message
	MaxMsgs int
}

// JoinMsg is one message in a join slot, numbered from 1 in arrival order.
type JoinMsg struct {
	N    int
	From string
	Msg  []byte
}

// A join slot has at most two participants, the two devices joining. The first poster opens
// the slot and takes the first seat; the second seat goes to the first other mailbox that posts
// to the slot or reads it, because the device showing the code must read the new device's commit
// before it posts anything. Once both seats are taken, every other mailbox is refused.
type slotRow struct {
	expires int64
	spent   bool
	seats   [2]sql.NullString
}

func readSlot(tx *sql.Tx, slot string) (slotRow, bool, error) {
	var r slotRow
	err := tx.QueryRow(`SELECT expires, spent, sender1, sender2 FROM join_slots WHERE slot = ?`, slot).
		Scan(&r.expires, &r.spent, &r.seats[0], &r.seats[1])
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// seat reports whether mailbox holds a seat, and whether a seat is still free.
func (r slotRow) seat(mailbox string) (held, free bool) {
	for _, v := range r.seats {
		if !v.Valid {
			free = true
		} else if v.String == mailbox {
			held = true
		}
	}
	return held, free
}

// admit returns nil if mailbox holds a seat or takes the free one, and ErrSlotClosed otherwise.
func admit(tx *sql.Tx, slot string, r slotRow, mailbox string) error {
	held, free := r.seat(mailbox)
	if held {
		return nil
	}
	if !free {
		return ErrSlotClosed
	}
	col := "sender1"
	if r.seats[0].Valid {
		col = "sender2"
	}
	_, err := tx.Exec(`UPDATE join_slots SET `+col+` = ? WHERE slot = ?`, mailbox, slot)
	return err
}

// JoinPost appends msg from sender to slot, opening the slot (and giving sender the first seat)
// if this is its first message. It returns ErrSlotClosed when the slot is spent or expired,
// sender holds no seat and none is free, or the slot already holds MaxMsgs messages.
func (s *Store) JoinPost(slot, sender string, msg []byte, now int64, lim JoinLimits) (int, error) {
	var n int
	err := s.tx(func(tx *sql.Tx) error {
		r, ok, err := readSlot(tx, slot)
		if err != nil {
			return err
		}
		if !ok {
			if _, err := tx.Exec(`INSERT INTO join_slots (slot, expires, sender1) VALUES (?, ?, ?)`,
				slot, now+lim.TTL, sender); err != nil {
				return err
			}
		} else {
			if r.spent || now >= r.expires {
				return ErrSlotClosed
			}
			if err := admit(tx, slot, r, sender); err != nil {
				return err
			}
		}
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM join_msgs WHERE slot = ?`, slot).Scan(&count); err != nil {
			return err
		}
		if count >= lim.MaxMsgs {
			return ErrSlotClosed
		}
		n = count + 1
		_, err = tx.Exec(`INSERT INTO join_msgs (slot, n, sender, msg) VALUES (?, ?, ?, ?)`, slot, n, sender, msg)
		return err
	})
	return n, err
}

// JoinRead returns slot's messages numbered above after, for reader. An unknown slot reads as
// empty. Reading an open slot gives reader the free seat if it holds none; a slot that is spent,
// expired, or held by two other mailboxes returns ErrSlotClosed.
func (s *Store) JoinRead(slot, reader string, after int, now int64) ([]JoinMsg, error) {
	var msgs []JoinMsg
	err := s.tx(func(tx *sql.Tx) error {
		r, ok, err := readSlot(tx, slot)
		if err != nil || !ok {
			return err
		}
		if r.spent || now >= r.expires {
			return ErrSlotClosed
		}
		if err := admit(tx, slot, r, reader); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT n, sender, msg FROM join_msgs WHERE slot = ? AND n > ? ORDER BY n`, slot, after)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m JoinMsg
			if err := rows.Scan(&m.N, &m.From, &m.Msg); err != nil {
				return err
			}
			msgs = append(msgs, m)
		}
		return rows.Err()
	})
	return msgs, err
}

// JoinSpend spends slot for mailbox: its messages are deleted and it refuses every later post
// and read until it is swept. Only a seat holder may spend an opened slot (ErrSlotClosed for
// anyone else). A slot that never opened is recorded as spent for ttl from now, so a code
// cancelled before anyone posted cannot be used either.
func (s *Store) JoinSpend(slot, mailbox string, now, ttl int64) error {
	return s.tx(func(tx *sql.Tx) error {
		r, ok, err := readSlot(tx, slot)
		if err != nil {
			return err
		}
		if !ok {
			_, err := tx.Exec(`INSERT INTO join_slots (slot, expires, spent) VALUES (?, ?, 1)`, slot, now+ttl)
			return err
		}
		if held, _ := r.seat(mailbox); !held && (r.seats[0].Valid || r.seats[1].Valid) {
			return ErrSlotClosed
		}
		if _, err := tx.Exec(`UPDATE join_slots SET spent = 1 WHERE slot = ?`, slot); err != nil {
			return err
		}
		_, err = tx.Exec(`DELETE FROM join_msgs WHERE slot = ?`, slot)
		return err
	})
}

// Retention is what Expire removes.
type Retention struct {
	IdleTTL   int64 // a mailbox with no request for this long is deleted
	PeerTTL   int64 // a peer the owner has not sent to for this long is forgotten
	JoinGrace int64 // a closed slot's tombstone outlives its expiry by this much
}

// Expired counts what one Expire pass removed.
type Expired struct {
	Items, Mailboxes, JoinSlots int64
}

// vacuumPages bounds how many free pages one Expire pass hands back to the file system.
const vacuumPages = 16384

// Expire deletes items past their expiry, mailboxes idle past IdleTTL with their items and push
// tokens, peers not sent to for PeerTTL, the messages of expired join slots, and slot tombstones
// past their grace; then it
// returns up to vacuumPages free pages to the file system. Items go in batches (deleteBatched),
// so the pass never holds the connection for long.
func (s *Store) Expire(now int64, r Retention) (Expired, error) {
	var e Expired
	var err error
	if e.Items, err = s.deleteBatched(`expires <= ?`, now); err != nil {
		return e, err
	}
	idle := now - r.IdleTTL
	for {
		var ids []string
		rows, err := s.db.Query(fmt.Sprintf(`SELECT id FROM mailboxes WHERE last_seen <= ? LIMIT %d`, batchSize), idle)
		if err != nil {
			return e, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return e, err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return e, err
		}
		for _, id := range ids {
			// The row goes first, guarded by its idleness, so a mailbox that makes a request
			// meanwhile keeps its row and its items.
			var gone int64
			if err := s.tx(func(tx *sql.Tx) error {
				res, err := tx.Exec(`DELETE FROM mailboxes WHERE id = ? AND last_seen <= ?`, id, idle)
				if err != nil {
					return err
				}
				if gone, _ = res.RowsAffected(); gone == 0 {
					return nil
				}
				_, err = tx.Exec(`DELETE FROM peers WHERE owner = ?`, id)
				return err
			}); err != nil {
				return e, err
			}
			if gone == 0 {
				continue
			}
			e.Mailboxes++
			n, err := s.deleteBatched(`recipient = ?`, id)
			e.Items += n
			if err != nil {
				return e, err
			}
			if err := s.tx(func(tx *sql.Tx) error { return roundIdle(tx, id, now*1_000_000) }); err != nil {
				return e, err
			}
		}
		if len(ids) < batchSize {
			break
		}
	}
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM peers WHERE at <= ?`, now-r.PeerTTL); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM join_msgs WHERE slot IN (SELECT slot FROM join_slots WHERE expires <= ?)`, now); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM join_slots WHERE expires <= ?`, now-r.JoinGrace)
		if err != nil {
			return err
		}
		e.JoinSlots, _ = res.RowsAffected()
		return nil
	})
	if err != nil {
		return e, err
	}
	_, err = s.db.Exec(fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, vacuumPages))
	return e, err
}

// SafetyNet removes what no path should leave behind, a page of keys per transaction: blobs no
// item refers to (every delete takes its blob through the items_removed trigger). For each
// recipient with nothing waiting it rounds the last item id to the hour (roundIdle: items that
// expired leave it exact), and drops it once the mailbox is gone and the id is seqsMargin behind
// now (in microseconds). It scans whole tables, so the janitor runs it hourly.
func (s *Store) SafetyNet(now int64) (blobs int64, err error) {
	const page = 1024
	var after int64
	for {
		var last int64
		var n int64
		err := s.tx(func(tx *sql.Tx) error {
			if err := tx.QueryRow(fmt.Sprintf(`SELECT COALESCE(MAX(id), -1) FROM (SELECT id FROM blobs WHERE id > ? ORDER BY id LIMIT %d)`, page), after).
				Scan(&last); err != nil {
				return err
			}
			if last < 0 {
				return nil
			}
			res, err := tx.Exec(`DELETE FROM blobs WHERE id > ? AND id <= ?
				AND NOT EXISTS (SELECT 1 FROM items WHERE items.blob_id = blobs.id)`, after, last)
			if err != nil {
				return err
			}
			n, _ = res.RowsAffected()
			return nil
		})
		if err != nil {
			return blobs, err
		}
		blobs += n
		if last < 0 {
			break
		}
		after = last
	}
	cursor := ""
	for {
		var last sql.NullString
		err := s.tx(func(tx *sql.Tx) error {
			if err := tx.QueryRow(fmt.Sprintf(`SELECT MAX(recipient) FROM (SELECT recipient FROM seqs WHERE recipient > ? ORDER BY recipient LIMIT %d)`, page), cursor).
				Scan(&last); err != nil {
				return err
			}
			if !last.Valid {
				return nil
			}
			if _, err := tx.Exec(fmt.Sprintf(`UPDATE seqs SET last = (last / %[1]d + 1) * %[1]d
				WHERE recipient > ? AND recipient <= ? AND last %% %[1]d != 0 AND last < ?
				AND NOT EXISTS (SELECT 1 FROM items WHERE items.recipient = seqs.recipient)`, hourMicros),
				cursor, last.String, now); err != nil {
				return err
			}
			_, err := tx.Exec(`DELETE FROM seqs WHERE recipient > ? AND recipient <= ? AND last < ?
				AND NOT EXISTS (SELECT 1 FROM mailboxes WHERE mailboxes.id = seqs.recipient)
				AND NOT EXISTS (SELECT 1 FROM items WHERE items.recipient = seqs.recipient)`, cursor, last.String, now-seqsMargin)
			return err
		})
		if err != nil || !last.Valid {
			return blobs, err
		}
		cursor = last.String
	}
}

// Totals are aggregate counts for the periodic log line.
type Totals struct {
	Mailboxes, Items, Blobs, ChargedBytes, JoinSlots int64
}

// Totals counts what the store holds. Charged bytes (blob lengths plus Caps.ItemCharge per item
// stored with them) come from network_usage, which the blob triggers keep, so no blob is read.
func (s *Store) Totals() (Totals, error) {
	var t Totals
	err := s.db.QueryRow(`SELECT
		(SELECT COUNT(*) FROM mailboxes),
		(SELECT COUNT(*) FROM items),
		(SELECT COUNT(*) FROM blobs),
		(SELECT COALESCE(SUM(bytes), 0) FROM network_usage),
		(SELECT COUNT(*) FROM join_slots)`).Scan(&t.Mailboxes, &t.Items, &t.Blobs, &t.ChargedBytes, &t.JoinSlots)
	return t, err
}
