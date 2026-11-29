package server

import (
	"encoding/binary"
	"hash/maphash"
	"maps"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"

	"github.com/safing/portmaster/mgmt/policy"
)

// The page "Blocks" sums the blocks of all computers. Summing the
// per-computer rows (blocks: up to 200 per computer and hour) took 15 seconds
// with 11,000 computers, under the lock. So the reports also add to:
//
//   - block_keys: each distinct entry once, with a number;
//   - block_sums: the sum per hour, group (at the time) and entry;
//   - block_last: the last hour each computer had each entry, for the number
//     of computers in a time.
//
// The sums are collected in memory and written every BlockFlushEvery in small
// batches, and the last hour of an entry once per computer and hour, so a
// report writes no more rows than before.
const schemaBlockSums = `
CREATE TABLE IF NOT EXISTS block_keys (
	id      INTEGER PRIMARY KEY,
	app     TEXT NOT NULL,
	reason  TEXT NOT NULL,
	lists   TEXT NOT NULL,
	target  TEXT NOT NULL,
	inbound INTEGER NOT NULL,
	UNIQUE (app, reason, lists, target, inbound)
);
CREATE TABLE IF NOT EXISTS block_sums (
	hour  INTEGER NOT NULL,
	grp   TEXT NOT NULL,
	key   INTEGER NOT NULL,
	count INTEGER NOT NULL,
	PRIMARY KEY (hour, grp, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS block_last (
	key      INTEGER NOT NULL,
	computer TEXT NOT NULL,
	last     INTEGER NOT NULL,
	PRIMARY KEY (key, computer)
) WITHOUT ROWID;
`

// BlockFlushEvery is how often the server writes the block sums.
const BlockFlushEvery = 30 * time.Second

// flushBatch is the number of rows written per lock: a few milliseconds, so
// pulls and reports do not wait long for a flush.
const flushBatch = 250

// blockKey is an entry of a block summary.
type blockKey struct {
	app, reason, lists, target string
	inbound                    bool
}

type sumKey struct {
	hour int64
	grp  string
	key  int64
}

type lastKey struct {
	key      int64
	computer string
}

// blockSums are the block sums of the reports since the last flush.
type blockSums struct {
	// ids caches the numbers of the entries in block_keys.
	ids  map[blockKey]int64
	sums map[sumKey]int64
	last map[lastKey]int64
	// hour and written are the current hour and the entries of computers
	// whose last hour is already written for it.
	hour    int64
	written map[uint64]struct{}
	seed    maphash.Seed
}

// keyID returns the number of an entry, adding it if it is new. The caller
// holds the lock.
func (s *Store) keyID(k blockKey) (int64, error) {
	if id, ok := s.sums.ids[k]; ok {
		return id, nil
	}
	if s.sums.ids == nil {
		s.sums.ids, s.sums.sums, s.sums.last = map[blockKey]int64{}, map[sumKey]int64{}, map[lastKey]int64{}
		s.sums.written, s.sums.seed = map[uint64]struct{}{}, maphash.MakeSeed()
	}
	err := s.exec(`INSERT INTO block_keys (app, reason, lists, target, inbound) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		k.app, k.reason, k.lists, k.target, k.inbound)
	if err != nil {
		return 0, err
	}
	var id int64
	err = sqlitex.Execute(s.conn, `SELECT id FROM block_keys WHERE app = ? AND reason = ? AND lists = ? AND target = ? AND inbound = ?`,
		&sqlitex.ExecOptions{
			Args:       []any{k.app, k.reason, k.lists, k.target, k.inbound},
			ResultFunc: func(stmt *sqlite.Stmt) error { id = stmt.ColumnInt64(0); return nil },
		})
	if err != nil {
		return 0, err
	}
	s.sums.ids[k] = id
	return id, nil
}

// addSum adds a block of a report to the sums in memory. The caller holds
// the lock.
func (s *Store) addSum(computer, grp string, hour int64, b policy.Block) error {
	id, err := s.keyID(blockKey{b.App, b.Reason, b.Lists, b.Target, b.Inbound})
	if err != nil {
		return err
	}
	bs := &s.sums
	bs.sums[sumKey{hour, grp, id}] += int64(b.Count)
	lk := lastKey{id, computer}
	if hour < bs.hour {
		// A late report of an older hour.
		bs.last[lk] = max(bs.last[lk], hour)
		return nil
	}
	if hour > bs.hour {
		bs.hour = hour
		clear(bs.written)
	}
	var h maphash.Hash
	h.SetSeed(bs.seed)
	_, _ = h.WriteString(computer)
	_, _ = h.Write(binary.LittleEndian.AppendUint64(nil, uint64(id))) //nolint:gosec // Row IDs are positive.
	sum := h.Sum64()
	if _, ok := bs.written[sum]; ok {
		return nil
	}
	bs.written[sum] = struct{}{}
	bs.last[lk] = hour
	return nil
}

// FlushBlockSums writes the block sums collected since the last flush, in
// batches with the lock released between them. The server calls it every
// BlockFlushEvery; Blocks calls it before it reads.
func (s *Store) FlushBlockSums() error {
	s.mu.Lock()
	sums, last := s.sums.sums, s.sums.last
	if len(sums) == 0 && len(last) == 0 {
		s.mu.Unlock()
		return nil
	}
	s.sums.sums, s.sums.last = map[sumKey]int64{}, map[lastKey]int64{}
	s.mu.Unlock()

	for len(sums) > 0 || len(last) > 0 {
		s.mu.Lock()
		err := s.writeSums(sums, last, flushBatch)
		s.mu.Unlock()
		if err != nil {
			// Keep the rest for the next flush.
			s.mu.Lock()
			for k, n := range sums {
				s.sums.sums[k] += n
			}
			for k, h := range last {
				s.sums.last[k] = max(s.sums.last[k], h)
			}
			s.mu.Unlock()
			return err
		}
	}
	return nil
}

// flushBlockSums writes all sums at once; the caller holds the lock.
func (s *Store) flushBlockSums() error {
	if len(s.sums.sums) == 0 && len(s.sums.last) == 0 {
		return nil
	}
	err := s.writeSums(s.sums.sums, s.sums.last, len(s.sums.sums)+len(s.sums.last))
	if err == nil {
		clear(s.sums.sums)
		clear(s.sums.last)
	}
	return err
}

// writeSums writes up to n entries of sums and last in one transaction and
// removes them from the maps. The caller holds the lock.
func (s *Store) writeSums(sums map[sumKey]int64, last map[lastKey]int64, n int) (err error) {
	defer sqlitex.Save(s.conn)(&err)
	done := 0
	for k, c := range sums {
		if done == n {
			return nil
		}
		err = s.exec(`INSERT INTO block_sums (hour, grp, key, count) VALUES (?, ?, ?, ?)
			ON CONFLICT (hour, grp, key) DO UPDATE SET count = count + excluded.count`, k.hour, k.grp, k.key, c)
		if err != nil {
			return err
		}
		delete(sums, k)
		done++
	}
	for k, h := range last {
		if done == n {
			return nil
		}
		err = s.exec(`INSERT INTO block_last (key, computer, last) VALUES (?, ?, ?)
			ON CONFLICT (key, computer) DO UPDATE SET last = max(last, excluded.last)`, k.key, k.computer, h)
		if err != nil {
			return err
		}
		delete(last, k)
		done++
	}
	return nil
}

// dropComputerSums removes a computer from block_last and from the sums in
// memory; its blocks stay in block_sums. The caller holds the lock.
func (s *Store) dropComputerSums(computer string) error {
	maps.DeleteFunc(s.sums.last, func(k lastKey, _ int64) bool { return k.computer == computer })
	return s.exec(`DELETE FROM block_last WHERE computer = ?`, computer)
}

// pruneBlockSums removes the sums before hour, the last hours before it and
// the entries no longer used, in batches.
func (s *Store) pruneBlockSums(hour int64) error {
	err := s.FlushBlockSums()
	if err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM block_sums WHERE (hour, grp, key) IN (SELECT hour, grp, key FROM block_sums WHERE hour < ? LIMIT ?)`,
		`DELETE FROM block_last WHERE (key, computer) IN (SELECT key, computer FROM block_last WHERE last < ? LIMIT ?)`,
	} {
		for {
			n, err := s.deleteBatch(q, hour)
			if err != nil {
				return err
			}
			if n < pruneBatch {
				break
			}
		}
	}
	// Entries without a computer in the retention: no sum uses them either
	// (except of removed computers, which then drop out).
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.flushBlockSums()
	if err != nil {
		return err
	}
	err = s.exec(`DELETE FROM block_keys WHERE id NOT IN (SELECT key FROM block_last)`)
	if err != nil {
		return err
	}
	if s.conn.Changes() > 0 {
		clear(s.sums.ids)
	}
	return nil
}

// metaBlockSums marks a database whose block sums were filled from blocks.
const metaBlockSums = "block_sums"

// fillBlockSums fills the block sums from the blocks of a database of an
// older version, once.
func fillBlockSums(conn *sqlite.Conn) error {
	return immediate(conn, func() error {
		// Checked in the transaction: the server and a command may start at once.
		var done bool
		err := sqlitex.Execute(conn, `SELECT 1 FROM meta WHERE key = ?`, &sqlitex.ExecOptions{
			Args:       []any{metaBlockSums},
			ResultFunc: func(*sqlite.Stmt) error { done = true; return nil },
		})
		if err != nil || done {
			return err
		}
		for _, q := range []string{
			`INSERT OR IGNORE INTO block_keys (app, reason, lists, target, inbound)
			SELECT DISTINCT app, reason, lists, target, inbound FROM blocks`,
			`INSERT OR REPLACE INTO block_sums (hour, grp, key, count)
			SELECT b.hour, c.grp, k.id, SUM(b.count)
			FROM blocks b JOIN computers c ON c.id = b.computer
			JOIN block_keys k ON k.app = b.app AND k.reason = b.reason AND k.lists = b.lists AND k.target = b.target AND k.inbound = b.inbound
			GROUP BY b.hour, c.grp, k.id`,
			`INSERT OR REPLACE INTO block_last (key, computer, last)
			SELECT k.id, b.computer, MAX(b.hour)
			FROM blocks b
			JOIN block_keys k ON k.app = b.app AND k.reason = b.reason AND k.lists = b.lists AND k.target = b.target AND k.inbound = b.inbound
			GROUP BY k.id, b.computer`,
		} {
			err = sqlitex.Execute(conn, q, nil)
			if err != nil {
				return err
			}
		}
		return sqlitex.Execute(conn, `INSERT INTO meta (key, value) VALUES (?, 1)`, &sqlitex.ExecOptions{Args: []any{metaBlockSums}})
	})
}

// blockArgs are the named arguments of the block queries.
func blockArgs(f BlockFilter) map[string]any {
	return map[string]any{
		":since":  f.Since.Truncate(time.Hour).Unix(),
		":group":  f.Group,
		":app":    f.App,
		":list":   f.List,
		":target": f.Target,
		":limit":  f.Limit,
	}
}

// sumBlocks returns the summed blocks of all computers (of a group).
// The caller holds the lock.
func (s *Store) sumBlocks(f BlockFilter) ([]*BlockRow, error) {
	since := f.Since.Truncate(time.Hour).Unix()
	var rows []*BlockRow
	var keys []int64
	err := sqlitex.Execute(s.conn, `SELECT k.app, k.reason, k.lists, k.target, k.inbound, SUM(b.count), MAX(b.hour), k.id
		FROM block_sums b JOIN block_keys k ON k.id = b.key
		WHERE b.hour >= :since AND (:group = '' OR b.grp = :group)
			AND (:app = '' OR k.app = :app)
			AND (:list = '' OR instr(','||k.lists||',', ','||:list||',') > 0)
			AND (:target = '' OR instr(k.target, :target) > 0)
		GROUP BY k.id
		ORDER BY SUM(b.count) DESC, k.app, k.target
		LIMIT :limit`, &sqlitex.ExecOptions{
		Named: blockArgs(f),
		ResultFunc: func(stmt *sqlite.Stmt) error {
			rows = append(rows, &BlockRow{
				App: stmt.ColumnText(0), Reason: stmt.ColumnText(1), Lists: stmt.ColumnText(2), Target: stmt.ColumnText(3),
				Inbound: stmt.ColumnBool(4), Count: stmt.ColumnInt64(5), Last: time.Unix(stmt.ColumnInt64(6), 0).UTC(),
			})
			keys = append(keys, stmt.ColumnInt64(7))
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	// The computers of the shown rows only, those still enrolled; with a
	// group, its computers now.
	for i, r := range rows {
		err = sqlitex.Execute(s.conn, `SELECT COUNT(*) FROM block_last l JOIN computers c ON c.id = l.computer
			WHERE l.key = ? AND l.last >= ? AND (? = '' OR c.grp = ?)`,
			&sqlitex.ExecOptions{
				Args:       []any{keys[i], since, f.Group, f.Group},
				ResultFunc: func(stmt *sqlite.Stmt) error { r.Computers = stmt.ColumnInt(0); return nil },
			})
		if err != nil {
			return nil, err
		}
	}
	return rows, nil
}
