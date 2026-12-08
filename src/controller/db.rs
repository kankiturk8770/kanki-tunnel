//! The controller's storage: agents and tunnels in SQLite (WAL, foreign keys, busy timeout), versioned
//! forward-only migrations in one transaction each. Every call is blocking: the server runs them through
//! `spawn_blocking`.
use crate::api::Tunnel;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::sync::Mutex;

#[derive(Debug)]
pub enum DbError {
    Sql(rusqlite::Error),
    Json(serde_json::Error),
    /// a rule of the data was broken (shown to the admin as it is)
    Refused(String),
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::Sql(e) => write!(f, "database: {}", e),
            DbError::Json(e) => write!(f, "stored data: {}", e),
            DbError::Refused(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        DbError::Sql(e)
    }
}

impl From<serde_json::Error> for DbError {
    fn from(e: serde_json::Error) -> Self {
        DbError::Json(e)
    }
}

pub type Res<T> = Result<T, DbError>;

/// The migrations, in order; `PRAGMA user_version` is the number applied
const MIGRATIONS: &[&str] = &[
    // 1: agents and tunnels
    "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
     CREATE TABLE agents (
        id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 32),
        name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
        ref TEXT NOT NULL DEFAULT '',
        addr TEXT NOT NULL DEFAULT '',
        secret TEXT NOT NULL DEFAULT '',
        join_hash TEXT NOT NULL DEFAULT '',
        join_exp INTEGER NOT NULL DEFAULT 0,
        seen_ip TEXT NOT NULL DEFAULT '',
        seen_at INTEGER NOT NULL DEFAULT 0,
        version TEXT NOT NULL DEFAULT '',
        created INTEGER NOT NULL
     );
     CREATE UNIQUE INDEX agents_ref ON agents(ref) WHERE ref <> '';
     CREATE TABLE tunnels (
        id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 32),
        entry TEXT NOT NULL REFERENCES agents(id),
        exit TEXT NOT NULL REFERENCES agents(id),
        body TEXT NOT NULL CHECK (json_valid(body)),
        CHECK (entry <> exit)
     );
     CREATE INDEX tunnels_entry ON tunnels(entry);
     CREATE INDEX tunnels_exit ON tunnels(exit);",
];

/// An enrolled (or waiting) agent as the admin API shows it; its secret never leaves the database
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Agent {
    pub id: String,
    pub name: String,
    /// the panel's id for the same machine ("" = none)
    #[serde(rename = "ref")]
    pub reference: String,
    /// the address other agents dial (empty = the address it was last seen from)
    pub addr: String,
    pub enrolled: bool,
    /// a join token is waiting until then (0 = none)
    pub join_exp: i64,
    pub seen_ip: String,
    pub seen_at: i64,
    pub version: String,
    pub created: i64,
}

impl Agent {
    /// The address the other side dials: the written one, else the one it was last seen from
    pub fn dial_host(&self) -> &str {
        if self.addr.trim().is_empty() {
            &self.seen_ip
        } else {
            self.addr.trim()
        }
    }
}

pub struct Db {
    conn: Mutex<Connection>,
}

fn agent_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Agent> {
    Ok(Agent {
        id: r.get(0)?,
        name: r.get(1)?,
        reference: r.get(2)?,
        addr: r.get(3)?,
        enrolled: !r.get::<_, String>(4)?.is_empty(),
        join_exp: r.get(5)?,
        seen_ip: r.get(6)?,
        seen_at: r.get(7)?,
        version: r.get(8)?,
        created: r.get(9)?,
    })
}

const AGENT_COLS: &str =
    "id, name, ref, addr, secret, join_exp, seen_ip, seen_at, version, created";

impl Db {
    /// Opens (or makes) the database and brings it to the newest schema
    pub fn open(path: &str) -> Res<Db> {
        let c = Connection::open(path)?;
        Self::setup(c)
    }

    /// An empty database in memory (tests)
    pub fn memory() -> Res<Db> {
        Self::setup(Connection::open_in_memory()?)
    }

    fn setup(mut c: Connection) -> Res<Db> {
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.pragma_update(None, "foreign_keys", "ON")?;
        c.pragma_update(None, "synchronous", "NORMAL")?;
        let have: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let have = usize::try_from(have).unwrap_or(usize::MAX);
        if have > MIGRATIONS.len() {
            return Err(DbError::Refused(format!(
                "the database is at schema {} but this program knows {}: run the newer version",
                have,
                MIGRATIONS.len()
            )));
        }
        for (i, m) in MIGRATIONS.iter().enumerate().skip(have) {
            let tx = c.transaction()?;
            tx.execute_batch(m)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(Db {
            conn: Mutex::new(c),
        })
    }

    /// Runs `f` with the connection (blocking)
    pub fn with<T>(&self, f: impl FnOnce(&mut Connection) -> Res<T>) -> Res<T> {
        let mut c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut c)
    }
}

pub fn meta_get(c: &Connection, k: &str) -> Res<Option<String>> {
    Ok(
        c.query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
            .optional()?,
    )
}

pub fn meta_set(c: &Connection, k: &str, v: &str) -> Res<()> {
    c.execute(
        "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        [k, v],
    )?;
    Ok(())
}

pub fn agents(c: &Connection) -> Res<Vec<Agent>> {
    let mut st = c.prepare(&format!(
        "SELECT {} FROM agents ORDER BY created, id",
        AGENT_COLS
    ))?;
    let v = st
        .query_map([], agent_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(v)
}

pub fn agent(c: &Connection, id: &str) -> Res<Option<Agent>> {
    Ok(c.query_row(
        &format!("SELECT {} FROM agents WHERE id = ?1", AGENT_COLS),
        [id],
        agent_row,
    )
    .optional()?)
}

/// An agent by its id or by the panel's id for it
pub fn agent_by_key(c: &Connection, key: &str) -> Res<Option<Agent>> {
    if let Some(a) = agent(c, key)? {
        return Ok(Some(a));
    }
    if key.is_empty() {
        return Ok(None);
    }
    Ok(c.query_row(
        &format!("SELECT {} FROM agents WHERE ref = ?1", AGENT_COLS),
        [key],
        agent_row,
    )
    .optional()?)
}

/// The secret of an enrolled agent ("" = not enrolled)
pub fn agent_secret(c: &Connection, id: &str) -> Res<Option<String>> {
    Ok(
        c.query_row("SELECT secret FROM agents WHERE id = ?1", [id], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
        .filter(|s| !s.is_empty()),
    )
}

pub fn agent_insert(c: &Connection, a: &Agent) -> Res<()> {
    let n = c.execute(
        "INSERT INTO agents (id, name, ref, addr, created) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT DO NOTHING",
        params![a.id, a.name, a.reference, a.addr, a.created],
    )?;
    if n == 0 {
        return Err(DbError::Refused(
            "an agent with this id or ref already exists".into(),
        ));
    }
    Ok(())
}

pub fn agent_update(c: &Connection, id: &str, name: &str, reference: &str, addr: &str) -> Res<()> {
    let n = c
        .execute(
            "UPDATE agents SET name = ?2, ref = ?3, addr = ?4 WHERE id = ?1",
            params![id, name, reference, addr],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                DbError::Refused("another agent has this ref".into())
            }
            e => DbError::Sql(e),
        })?;
    if n == 0 {
        return Err(DbError::Refused("no such agent".into()));
    }
    Ok(())
}

/// Deletes an agent; with `with_tunnels` its tunnels go too, otherwise an agent with tunnels is refused
pub fn agent_delete(c: &mut Connection, id: &str, with_tunnels: bool) -> Res<Vec<String>> {
    let tx = c.transaction()?;
    let used: Vec<String> = {
        let mut st =
            tx.prepare("SELECT id FROM tunnels WHERE entry = ?1 OR exit = ?1 ORDER BY id")?;
        let v = st
            .query_map([id], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        v
    };
    if !used.is_empty() && !with_tunnels {
        return Err(DbError::Refused(format!(
            "tunnels use this agent: {}",
            used.join(", ")
        )));
    }
    tx.execute("DELETE FROM tunnels WHERE entry = ?1 OR exit = ?1", [id])?;
    if tx.execute("DELETE FROM agents WHERE id = ?1", [id])? == 0 {
        return Err(DbError::Refused("no such agent".into()));
    }
    tx.commit()?;
    Ok(used)
}

/// A new join token for an agent (its hash and end); the old one stops working
pub fn set_join(c: &Connection, id: &str, hash: &str, exp: i64) -> Res<()> {
    if c.execute(
        "UPDATE agents SET join_hash = ?2, join_exp = ?3 WHERE id = ?1",
        params![id, hash, exp],
    )? == 0
    {
        return Err(DbError::Refused("no such agent".into()));
    }
    Ok(())
}

/// Takes a join token once: the agent gets `secret` (an earlier secret stops working) when the hash matches
/// and the token has not ended. True when it was taken; a token taken before (a replay) gives false.
pub fn enroll(c: &Connection, id: &str, hash: &str, now: i64, secret: &str) -> Res<bool> {
    let n = c.execute(
        "UPDATE agents SET secret = ?4, join_hash = '', join_exp = 0
         WHERE id = ?1 AND join_hash <> '' AND join_hash = ?2 AND join_exp >= ?3",
        params![id, hash, now, secret],
    )?;
    Ok(n == 1)
}

/// Where and when an agent was last heard
pub fn seen(c: &Connection, id: &str, ip: &str, version: &str, now: i64) -> Res<()> {
    c.execute(
        "UPDATE agents SET seen_ip = ?2, version = ?3, seen_at = ?4 WHERE id = ?1",
        params![id, ip, version, now],
    )?;
    Ok(())
}

pub fn tunnels(c: &Connection) -> Res<Vec<Tunnel>> {
    let mut st = c.prepare("SELECT body FROM tunnels ORDER BY id")?;
    let rows = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut v = Vec::with_capacity(rows.len());
    for b in rows {
        v.push(serde_json::from_str(&b)?);
    }
    Ok(v)
}

pub fn tunnel(c: &Connection, id: &str) -> Res<Option<Tunnel>> {
    let b: Option<String> = c
        .query_row("SELECT body FROM tunnels WHERE id = ?1", [id], |r| r.get(0))
        .optional()?;
    Ok(match b {
        Some(b) => Some(serde_json::from_str(&b)?),
        None => None,
    })
}

/// Saves a tunnel (new or changed)
pub fn tunnel_put(c: &Connection, t: &Tunnel) -> Res<()> {
    let body = serde_json::to_string(t)?;
    c.execute(
        "INSERT INTO tunnels (id, entry, exit, body) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(id) DO UPDATE SET entry = excluded.entry, exit = excluded.exit, body = excluded.body",
        params![t.id, t.entry, t.exit, body],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            DbError::Refused("entry and exit must be two known agents".into())
        }
        e => DbError::Sql(e),
    })?;
    Ok(())
}

pub fn tunnel_delete(c: &Connection, id: &str) -> Res<bool> {
    Ok(c.execute("DELETE FROM tunnels WHERE id = ?1", [id])? == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(id: &str, r: &str) -> Agent {
        Agent {
            id: id.into(),
            name: id.to_uppercase(),
            reference: r.into(),
            created: 1,
            ..Default::default()
        }
    }

    #[test]
    fn a_join_token_is_taken_once_and_only_before_it_ends() {
        let db = Db::memory().expect("db");
        db.with(|c| {
            agent_insert(c, &a("ir1", "node-7"))?;
            assert!(agent_insert(c, &a("ir1", "")).is_err());
            assert!(agent_insert(c, &a("ir2", "node-7")).is_err());
            set_join(c, "ir1", "h1", 100)?;
            // wrong hash, ended token: refused
            assert!(!enroll(c, "ir1", "h2", 50, "s1")?);
            assert!(!enroll(c, "ir1", "h1", 101, "s1")?);
            assert!(enroll(c, "ir1", "h1", 100, "s1")?);
            // the same token again (a replay): refused, the secret stays
            assert!(!enroll(c, "ir1", "h1", 50, "s2")?);
            assert_eq!(agent_secret(c, "ir1")?.as_deref(), Some("s1"));
            // an empty hash never matches a cleared token
            assert!(!enroll(c, "ir1", "", 50, "s3")?);
            assert_eq!(agent_by_key(c, "node-7")?.map(|x| x.id), Some("ir1".into()));
            Ok(())
        })
        .expect("flow");
    }

    #[test]
    fn tunnels_need_two_known_agents_and_hold_their_agents() {
        let db = Db::memory().expect("db");
        db.with(|c| {
            agent_insert(c, &a("ir1", ""))?;
            agent_insert(c, &a("de1", ""))?;
            let mut t = Tunnel {
                id: "t1".into(),
                entry: "ir1".into(),
                exit: "xx".into(),
                ..Default::default()
            };
            assert!(matches!(tunnel_put(c, &t), Err(DbError::Refused(_))));
            t.exit = "de1".into();
            tunnel_put(c, &t)?;
            assert_eq!(tunnels(c)?.len(), 1);
            assert!(matches!(
                agent_delete(c, "de1", false),
                Err(DbError::Refused(_))
            ));
            assert_eq!(agent_delete(c, "de1", true)?, vec!["t1".to_string()]);
            assert!(tunnels(c)?.is_empty());
            Ok(())
        })
        .expect("flow");
    }

    #[test]
    fn a_newer_schema_is_refused() {
        let dir = std::env::temp_dir().join(format!("kt-db-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let p = dir.join("c.db");
        let p = p.to_string_lossy().to_string();
        drop(Db::open(&p).expect("first open"));
        let c = Connection::open(&p).expect("raw");
        c.pragma_update(None, "user_version", 99).expect("bump");
        drop(c);
        assert!(matches!(Db::open(&p), Err(DbError::Refused(_))));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
