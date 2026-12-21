//! SQLite store (DESIGN 8): paired clients, archive interests, archived channel data, kv.
//! Public keys only; no private keys, no client secrets.

use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;

/// Schema of `state.db` (`PRAGMA user_version`). Migrations only go forward: an older binary refuses
/// a newer file, so rolling back a build that raised this needs the `state.db` backed up before it.
pub const SCHEMA_VERSION: i64 = 2;
/// `data_type` stored for a subscription without `dataTypes` (the API only allows 1..65535).
const ANY_TYPE: i64 = -1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    /// base64 of raw X||Y, as sent by the client.
    pub public_key: String,
    pub name: String,
    pub fingerprint: String,
    pub permissions: Vec<String>,
    pub paired_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub received_at_ms: i64,
    pub channel: String,
    pub channel_index: u8,
    pub data_type: u16,
    pub payload: Vec<u8>,
    /// JSON object with the receive metadata fields (`snrDb`, `hops`, ...), merged into the event.
    pub meta: serde_json::Value,
}

/// A received text event kept for replay. `body` is the complete event JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct TextRow {
    pub received_at_ms: i64,
    pub kind: String,
    pub channel: Option<String>,
    pub channel_index: Option<u8>,
    pub pubkey: Option<String>,
    pub body: serde_json::Value,
}

/// What a subscription asks the archive for.
#[derive(Clone, Copy)]
pub struct ReplayQuery<'a> {
    pub since_ms: i64,
    pub channel: Option<&'a str>,
    pub channel_index: Option<u8>,
    pub data_types: &'a [u16],
    pub now_ms: i64,
    pub max_age_ms: i64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

type R<T> = rusqlite::Result<T>;

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Store> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // WAL + NORMAL: a commit is not fsynced (the WAL is, at checkpoint). A power cut can lose the
        // last commits but never corrupts the file (F22).
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let store = Self::init(conn)?;
        // The database holds direct-message texts in clear: owner only (F21). The WAL and shm files
        // exist once the connection has written; tighten those too.
        restrict_permissions(path);
        Ok(store)
    }

    pub fn open_memory() -> anyhow::Result<Store> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> anyhow::Result<Store> {
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            anyhow::bail!("state.db has schema {version}, this build knows {SCHEMA_VERSION}");
        }
        if version < 1 {
            conn.execute_batch(
                "CREATE TABLE clients(public_key TEXT PRIMARY KEY, name TEXT NOT NULL, fingerprint TEXT NOT NULL,
                                      permissions TEXT NOT NULL, paired_at INTEGER NOT NULL);
                 CREATE TABLE interests(public_key TEXT NOT NULL, channel TEXT NOT NULL, data_type INTEGER NOT NULL,
                                        PRIMARY KEY(public_key, channel, data_type));
                 CREATE TABLE archive(id INTEGER PRIMARY KEY AUTOINCREMENT, received_at INTEGER NOT NULL,
                                      channel TEXT NOT NULL, channel_index INTEGER NOT NULL, data_type INTEGER NOT NULL,
                                      payload BLOB NOT NULL, meta TEXT NOT NULL);
                 CREATE INDEX archive_time ON archive(received_at);
                 CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);",
            )?;
            conn.pragma_update(None, "user_version", 1)?;
        }
        if version < 2 {
            // M2: archive of received texts (so `since` works for the bot) and the airtime ledger.
            conn.execute_batch(
                "CREATE TABLE text_archive(id INTEGER PRIMARY KEY AUTOINCREMENT, received_at INTEGER NOT NULL,
                                           kind TEXT NOT NULL, channel TEXT, channel_index INTEGER, pubkey TEXT,
                                           body TEXT NOT NULL);
                 CREATE INDEX text_archive_time ON text_archive(received_at);
                 CREATE TABLE airtime(at INTEGER NOT NULL, ms REAL NOT NULL);
                 CREATE INDEX airtime_at ON airtime(at);",
            )?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        Ok(Store { conn: Mutex::new(conn) })
    }

    /// `PRAGMA user_version` of the open database.
    pub fn schema_version(&self) -> R<i64> {
        self.c().pragma_query_value(None, "user_version", |r| r.get(0))
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }

    // --- clients

    pub fn upsert_client(&self, c: &ClientRow) -> R<()> {
        self.c().execute(
            "INSERT INTO clients(public_key,name,fingerprint,permissions,paired_at) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(public_key) DO UPDATE SET name=?2, fingerprint=?3, permissions=?4",
            params![c.public_key, c.name, c.fingerprint, c.permissions.join(","), c.paired_at_ms],
        )?;
        Ok(())
    }

    fn row(r: &rusqlite::Row<'_>) -> R<ClientRow> {
        let perms: String = r.get(3)?;
        Ok(ClientRow {
            public_key: r.get(0)?,
            name: r.get(1)?,
            fingerprint: r.get(2)?,
            permissions: perms.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
            paired_at_ms: r.get(4)?,
        })
    }

    pub fn get_client(&self, public_key: &str) -> R<Option<ClientRow>> {
        self.c()
            .query_row(
                "SELECT public_key,name,fingerprint,permissions,paired_at FROM clients WHERE public_key=?1",
                [public_key],
                Self::row,
            )
            .optional()
    }

    pub fn list_clients(&self) -> R<Vec<ClientRow>> {
        let c = self.c();
        let mut st = c.prepare("SELECT public_key,name,fingerprint,permissions,paired_at FROM clients ORDER BY paired_at")?;
        let rows = st.query_map([], Self::row)?.collect();
        rows
    }

    /// Forgets the client, its interests and every archived frame only it wanted.
    pub fn remove_client(&self, public_key: &str) -> R<()> {
        let c = self.c();
        c.execute("DELETE FROM clients WHERE public_key=?1", [public_key])?;
        c.execute("DELETE FROM interests WHERE public_key=?1", [public_key])?;
        c.execute(
            "DELETE FROM archive WHERE NOT EXISTS (SELECT 1 FROM interests i WHERE i.channel=archive.channel
               AND (i.data_type=?1 OR i.data_type=archive.data_type))",
            [ANY_TYPE],
        )?;
        Ok(())
    }

    // --- archive

    /// `types` empty means every data type on the channel.
    pub fn note_interest(&self, public_key: &str, channel: &str, types: &[u16]) -> R<()> {
        let c = self.c();
        let mut ins = c.prepare("INSERT OR IGNORE INTO interests(public_key,channel,data_type) VALUES(?1,?2,?3)")?;
        if types.is_empty() {
            ins.execute(params![public_key, channel, ANY_TYPE])?;
        }
        for t in types {
            ins.execute(params![public_key, channel, *t as i64])?;
        }
        Ok(())
    }

    /// Keeps a received frame only if some paired client registered an interest; prunes by count and age.
    /// Returns whether it was stored.
    pub fn record_frame(&self, f: &Frame, max_entries: usize, max_age_ms: i64, now_ms: i64) -> R<bool> {
        let mut guard = self.c();
        // One transaction per event: one commit instead of three (F22).
        let c = guard.transaction()?;
        let wanted: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM interests WHERE channel=?1 AND (data_type=?2 OR data_type=?3))",
            params![f.channel, f.data_type as i64, ANY_TYPE],
            |r| r.get(0),
        )?;
        if !wanted {
            return Ok(false);
        }
        c.execute(
            "INSERT INTO archive(received_at,channel,channel_index,data_type,payload,meta) VALUES(?1,?2,?3,?4,?5,?6)",
            params![f.received_at_ms, f.channel, f.channel_index, f.data_type as i64, f.payload, f.meta.to_string()],
        )?;
        c.execute("DELETE FROM archive WHERE received_at < ?1", [now_ms - max_age_ms])?;
        c.execute(
            "DELETE FROM archive WHERE id <= (SELECT id FROM archive ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            [max_entries as i64],
        )?;
        c.commit()?;
        Ok(true)
    }

    /// Frames this client registered an interest in, received at or after `since_ms` (inclusive),
    /// oldest first, narrowed to a channel (name and slot) and data types.
    pub fn replay(&self, public_key: &str, q: &ReplayQuery<'_>) -> R<Vec<Frame>> {
        let ReplayQuery { since_ms, channel, channel_index, data_types, now_ms, max_age_ms } = *q;
        let c = self.c();
        let mut st = c.prepare(
            "SELECT received_at,channel,channel_index,data_type,payload,meta FROM archive a
             WHERE received_at >= ?1 AND received_at >= ?2 AND (?3 IS NULL OR channel = ?3) AND (?4 IS NULL OR channel_index = ?4)
               AND EXISTS(SELECT 1 FROM interests i WHERE i.public_key=?5 AND i.channel=a.channel
                          AND (i.data_type=?6 OR i.data_type=a.data_type))
             ORDER BY received_at, id",
        )?;
        let rows = st.query_map(
            params![since_ms, now_ms - max_age_ms, channel, channel_index, public_key, ANY_TYPE],
            |r| {
                let meta: String = r.get(5)?;
                Ok(Frame {
                    received_at_ms: r.get(0)?,
                    channel: r.get(1)?,
                    channel_index: r.get(2)?,
                    data_type: r.get::<_, i64>(3)? as u16,
                    payload: r.get(4)?,
                    meta: serde_json::from_str(&meta).unwrap_or(serde_json::Value::Null),
                })
            },
        )?;
        let mut out = Vec::new();
        for f in rows {
            let f = f?;
            if data_types.is_empty() || data_types.contains(&f.data_type) {
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Latest `receivedAt` in either archive (the restart cursor must not depend on the `kv` write,
    /// which happens at most once a second; F18).
    pub fn max_received_at(&self) -> R<i64> {
        self.c().query_row(
            "SELECT MAX((SELECT COALESCE(MAX(received_at),0) FROM archive), (SELECT COALESCE(MAX(received_at),0) FROM text_archive))",
            [],
            |r| r.get(0),
        )
    }

    pub fn archive_len(&self) -> R<i64> {
        self.c().query_row("SELECT COUNT(*) FROM archive", [], |r| r.get(0))
    }

    pub fn clear_archive(&self) -> R<()> {
        self.c().execute("DELETE FROM archive", [])?;
        Ok(())
    }

    // --- text archive (extension of `since` to channel.text and direct.text)

    /// Keeps a received text event (`kind` is `channel.text` or `direct.text`); prunes by count and age.
    pub fn record_text(&self, t: &TextRow, max_entries: usize, max_age_ms: i64, now_ms: i64) -> R<()> {
        let mut guard = self.c();
        let c = guard.transaction()?;
        c.execute(
            "INSERT INTO text_archive(received_at,kind,channel,channel_index,pubkey,body) VALUES(?1,?2,?3,?4,?5,?6)",
            params![t.received_at_ms, t.kind, t.channel, t.channel_index, t.pubkey, t.body.to_string()],
        )?;
        c.execute("DELETE FROM text_archive WHERE received_at < ?1", [now_ms - max_age_ms])?;
        c.execute(
            "DELETE FROM text_archive WHERE id <= (SELECT id FROM text_archive ORDER BY id DESC LIMIT 1 OFFSET ?1)",
            [max_entries as i64],
        )?;
        c.commit()
    }

    /// Texts received at or after `since_ms` (inclusive), oldest first. Filtering by subscription
    /// (channel, pubkeys, event types) is up to the caller.
    pub fn replay_texts(&self, since_ms: i64, min_ms: i64) -> R<Vec<TextRow>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT received_at,kind,channel,channel_index,pubkey,body FROM text_archive
             WHERE received_at >= ?1 AND received_at >= ?2 ORDER BY received_at, id",
        )?;
        let rows = st
            .query_map(params![since_ms, min_ms], |r| {
                let body: String = r.get(5)?;
                Ok(TextRow {
                    received_at_ms: r.get(0)?,
                    kind: r.get(1)?,
                    channel: r.get(2)?,
                    channel_index: r.get(3)?,
                    pubkey: r.get(4)?,
                    body: serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
                })
            })?
            .collect();
        rows
    }

    pub fn text_len(&self) -> R<i64> {
        self.c().query_row("SELECT COUNT(*) FROM text_archive", [], |r| r.get(0))
    }

    // --- airtime ledger

    pub fn airtime_load(&self, since_ms: i64) -> R<Vec<(i64, f64)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT at, ms FROM airtime WHERE at > ?1 ORDER BY at")?;
        let rows = st.query_map([since_ms], |r| Ok((r.get(0)?, r.get(1)?)))?.collect();
        rows
    }

    pub fn airtime_add(&self, at_ms: i64, ms: f64, prune_before_ms: i64) -> R<()> {
        let c = self.c();
        c.execute("INSERT INTO airtime(at, ms) VALUES(?1, ?2)", params![at_ms, ms])?;
        c.execute("DELETE FROM airtime WHERE at <= ?1", [prune_before_ms])?;
        Ok(())
    }

    // --- kv

    pub fn kv_set(&self, k: &str, v: &str) -> R<()> {
        self.c().execute("INSERT INTO kv(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2", [k, v])?;
        Ok(())
    }

    pub fn kv_get(&self, k: &str) -> R<Option<String>> {
        self.c().query_row("SELECT v FROM kv WHERE k=?1", [k], |r| r.get(0)).optional()
    }
}

/// chmod 0600 on the database and its WAL/shm companions; logs instead of failing.
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut files = vec![path.to_path_buf()];
    for ext in ["-wal", "-shm"] {
        let mut p = path.as_os_str().to_owned();
        p.push(ext);
        files.push(p.into());
    }
    for f in files {
        if f.exists() {
            if let Err(e) = std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)) {
                tracing::warn!("cannot restrict permissions of {}: {e}", f.display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn q<'a>(since_ms: i64, channel: Option<&'a str>, channel_index: Option<u8>) -> ReplayQuery<'a> {
        ReplayQuery { since_ms, channel, channel_index, data_types: &[], now_ms: 30, max_age_ms: 1 << 40 }
    }

    fn frame(t: i64, ch: &str, dt: u16) -> Frame {
        Frame {
            received_at_ms: t,
            channel: ch.into(),
            channel_index: 1,
            data_type: dt,
            payload: vec![1, 2],
            meta: json!({"snrDb":-7.25,"hops":2}),
        }
    }

    #[test]
    fn only_wanted_frames_are_kept_and_replay_is_inclusive_and_ordered() {
        let s = Store::open_memory().unwrap();
        assert!(!s.record_frame(&frame(10, "#a", 5), 200, 1 << 40, 10).unwrap());
        s.note_interest("k1", "#a", &[5]).unwrap();
        assert!(s.record_frame(&frame(20, "#a", 5), 200, 1 << 40, 20).unwrap());
        assert!(!s.record_frame(&frame(21, "#a", 6), 200, 1 << 40, 21).unwrap());
        assert!(s.record_frame(&frame(30, "#a", 5), 200, 1 << 40, 30).unwrap());
        let r = s.replay("k1", &q(20, Some("#a"), Some(1))).unwrap();
        assert_eq!(r.iter().map(|f| f.received_at_ms).collect::<Vec<_>>(), vec![20, 30]);
        assert_eq!(r[0].meta["hops"], 2);
        assert_eq!(s.replay("k1", &q(21, Some("#a"), Some(1))).unwrap().len(), 1);
        assert!(s.replay("other", &q(0, Some("#a"), Some(1))).unwrap().is_empty());
        assert!(s.replay("k1", &q(0, Some("#a"), Some(2))).unwrap().is_empty());
        assert_eq!(s.replay("k1", &q(0, None, None)).unwrap().len(), 2);
    }

    #[test]
    fn prunes_by_count_and_age_and_forgets_client() {
        let s = Store::open_memory().unwrap();
        s.note_interest("k1", "#a", &[]).unwrap();
        s.note_interest("k2", "#b", &[]).unwrap();
        for t in 1..=5 {
            s.record_frame(&frame(t * 100, "#a", 1), 3, 1 << 40, t * 100).unwrap();
        }
        assert_eq!(s.archive_len().unwrap(), 3);
        s.record_frame(&frame(1000, "#b", 1), 10, 400, 1000).unwrap();
        assert_eq!(s.archive_len().unwrap(), 1, "older than max age dropped");
        s.record_frame(&frame(1001, "#a", 1), 10, 400, 1001).unwrap();
        s.remove_client("k1").unwrap();
        assert_eq!(s.archive_len().unwrap(), 1, "frames only k1 wanted are gone");
    }

    fn text(t: i64) -> TextRow {
        TextRow {
            received_at_ms: t,
            kind: "channel.text".into(),
            channel: Some("#a".into()),
            channel_index: Some(1),
            pubkey: None,
            body: json!({"text": "hi"}),
        }
    }

    #[test]
    fn restart_cursor_covers_both_archives() {
        let s = Store::open_memory().unwrap();
        assert_eq!(s.max_received_at().unwrap(), 0);
        s.note_interest("k1", "#a", &[]).unwrap();
        s.record_frame(&frame(100, "#a", 1), 10, 1 << 40, 100).unwrap();
        assert_eq!(s.max_received_at().unwrap(), 100);
        s.record_text(&text(250), 10, 1 << 40, 250).unwrap();
        assert_eq!(s.max_received_at().unwrap(), 250, "a newer text counts");
        s.clear_archive().unwrap();
        assert_eq!(s.max_received_at().unwrap(), 250, "texts alone keep the cursor");
    }

    #[test]
    fn text_archive_prunes_by_count_and_age_in_one_transaction() {
        let s = Store::open_memory().unwrap();
        for t in 1..=5 {
            s.record_text(&text(t * 100), 3, 1 << 40, t * 100).unwrap();
        }
        assert_eq!(s.text_len().unwrap(), 3);
        s.record_text(&text(1000), 10, 400, 1000).unwrap();
        assert_eq!(s.text_len().unwrap(), 1);
    }

    #[test]
    fn file_store_is_owner_only_and_reports_its_schema() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        std::fs::write(&db, b"").unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        let s = Store::open(&db).unwrap();
        s.kv_set("a", "1").unwrap();
        assert_eq!(std::fs::metadata(&db).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
        let sync: i64 = s.c().pragma_query_value(None, "synchronous", |r| r.get(0)).unwrap();
        assert_eq!(sync, 1, "synchronous = NORMAL");
    }

    #[test]
    fn clients_roundtrip_and_kv() {
        let s = Store::open_memory().unwrap();
        let c = ClientRow {
            public_key: "pk".into(),
            name: "n".into(),
            fingerprint: "AB12".into(),
            permissions: vec!["raw".into()],
            paired_at_ms: 5,
        };
        s.upsert_client(&c).unwrap();
        assert_eq!(s.get_client("pk").unwrap().unwrap(), c);
        assert_eq!(s.list_clients().unwrap().len(), 1);
        s.remove_client("pk").unwrap();
        assert!(s.get_client("pk").unwrap().is_none());
        s.kv_set("a", "1").unwrap();
        assert_eq!(s.kv_get("a").unwrap().as_deref(), Some("1"));
    }
}
