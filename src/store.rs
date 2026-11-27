//! Persistent state, backed by SQLite.
//!
//! * **Trusted addresses**: every counterparty of a transaction the upstream node accepted.
//!   Held in memory for screening and written through to disk.
//! * **Flagged addresses**: a cached copy of the last successfully fetched alert list, so the
//!   proxy can still start (with a warning) when the list's host is unreachable.
//!
//! Addresses are stored as 20-byte blobs, not hex strings, so there is exactly one
//! representation per address (no checksum / case / `0x` ambiguity).

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::Address;
use rusqlite::{Connection, params};

const SCHEMA: &str = "
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS trusted_addresses (
        address    BLOB    PRIMARY KEY CHECK (length(address) = 20),
        first_seen INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS flagged_addresses (
        address BLOB PRIMARY KEY CHECK (length(address) = 20)
    ) WITHOUT ROWID;
";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error("database task failed")]
    Task(#[from] tokio::task::JoinError),
}

/// The user's address book. Cheap to share behind an `Arc`.
pub struct AddressBook {
    conn: Arc<Mutex<Connection>>,
    trusted: RwLock<HashSet<Address>>,
}

impl AddressBook {
    /// Opens (or creates) the database at `path`. Use `":memory:"` for an ephemeral store.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        let trusted = load_addresses(&conn, "SELECT address FROM trusted_addresses")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            trusted: RwLock::new(trusted),
        })
    }

    /// Runs `f` against the current trusted set. Never hold this across an `.await`.
    pub fn with_trusted<R>(&self, f: impl FnOnce(&HashSet<Address>) -> R) -> R {
        f(&self.trusted.read().unwrap_or_else(PoisonError::into_inner))
    }

    #[must_use]
    pub fn trusted_count(&self) -> usize {
        self.with_trusted(HashSet::len)
    }

    /// Marks `addresses` as trusted, persisting any that are new.
    pub async fn trust(
        &self,
        addresses: impl IntoIterator<Item = Address>,
    ) -> Result<(), StoreError> {
        let new: Vec<Address> = {
            let mut trusted = self.trusted.write().unwrap_or_else(PoisonError::into_inner);
            addresses
                .into_iter()
                .filter(|a| trusted.insert(*a))
                .collect()
        };
        if new.is_empty() {
            return Ok(());
        }

        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut conn = lock(&conn);
            let tx = conn.transaction()?;
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT OR IGNORE INTO trusted_addresses (address, first_seen) VALUES (?1, ?2)",
                )?;
                let now = unix_now();
                for address in &new {
                    stmt.execute(params![address.as_slice(), now])?;
                }
            }
            tx.commit()?;
            tracing::info!(addresses = ?new, "added to trusted address book");
            Ok(())
        })
        .await?
    }

    /// Replaces the cached alert list. Called at startup, before serving traffic.
    pub fn replace_flagged(&self, flagged: &HashSet<Address>) -> Result<(), StoreError> {
        let mut conn = lock(&self.conn);
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM flagged_addresses", [])?;
        {
            let mut stmt = tx.prepare("INSERT INTO flagged_addresses (address) VALUES (?1)")?;
            for address in flagged {
                stmt.execute([address.as_slice()])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Loads the alert list cached by the last successful [`Self::replace_flagged`].
    pub fn cached_flagged(&self) -> Result<HashSet<Address>, StoreError> {
        load_addresses(&lock(&self.conn), "SELECT address FROM flagged_addresses")
    }
}

fn load_addresses(conn: &Connection, sql: &str) -> Result<HashSet<Address>, StoreError> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut out = HashSet::new();
    while let Some(row) = rows.next()? {
        // The schema's CHECK constraint guarantees 20 bytes; rusqlite re-validates the length.
        out.insert(Address::from(row.get::<_, [u8; 20]>(0)?));
    }
    Ok(out)
}

/// A panic while holding the lock cannot leave a SQLite connection in a bad state, so a
/// poisoned mutex is safe to keep using.
fn lock(conn: &Mutex<Connection>) -> MutexGuard<'_, Connection> {
    conn.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    const A: Address = address!("0x1111111111111111111111111111111111111111");
    const B: Address = address!("0x2222222222222222222222222222222222222222");

    #[tokio::test]
    async fn trusted_addresses_survive_restart() {
        let dir = std::env::temp_dir().join(format!("shield-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("book.db");
        let _ = std::fs::remove_file(&path);

        let book = AddressBook::open(&path).unwrap();
        book.trust([A, B, A]).await.unwrap();
        assert_eq!(book.trusted_count(), 2);
        drop(book);

        let reopened = AddressBook::open(&path).unwrap();
        assert!(reopened.with_trusted(|t| t.contains(&A) && t.contains(&B)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn flagged_cache_round_trips() {
        let book = AddressBook::open(":memory:").unwrap();
        book.replace_flagged(&HashSet::from([A, B])).unwrap();
        book.replace_flagged(&HashSet::from([B])).unwrap();
        assert_eq!(book.cached_flagged().unwrap(), HashSet::from([B]));
    }
}
