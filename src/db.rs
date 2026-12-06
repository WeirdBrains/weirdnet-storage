//! Opening, keying, rekeying, converting, migrating and copying SQLCipher databases.
use crate::error::{Result, StorageError};
use crate::files::{create_private, ensure_dir, set_mode, sync_parent};
use rusqlite::{Connection, OpenFlags, Transaction};
use std::path::Path;
use zeroize::Zeroizing;

/// A raw SQLCipher key (the caller's data-encryption key). Applied as-is, never derived.
pub type RawKey = [u8; 32];

const BUSY: std::time::Duration = std::time::Duration::from_secs(5);
const PLAINTEXT_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// `x'<hex>'`, built in place so no unzeroized copy of the key is left behind.
fn key_literal(k: &RawKey) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = Zeroizing::new(String::with_capacity(2 + 64 + 1));
    s.push_str("x'");
    for b in k {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s.push('\'');
    s
}

/// Whether this SQLite is SQLCipher (a key would otherwise be ignored).
pub fn has_cipher(conn: &Connection) -> bool {
    conn.query_row("PRAGMA cipher_version", [], |r| r.get::<_, String>(0)).is_ok()
}

fn require_cipher(conn: &Connection) -> Result<()> {
    if has_cipher(conn) { Ok(()) } else { Err(StorageError::NoCipher) }
}

/// Apply a raw key (`PRAGMA key = "x'…'"`); SQLCipher's own logging stays off stderr.
pub fn apply_key(conn: &Connection, key: Option<&RawKey>) -> Result<()> {
    let _ = conn.query_row("PRAGMA cipher_log_level = NONE", [], |_| Ok(()));
    if let Some(k) = key {
        require_cipher(conn)?;
        conn.pragma_update(None, "key", key_literal(k).as_str())?;
    }
    Ok(())
}

fn check_key(conn: &Connection, what: &str) -> Result<()> {
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map(|_| ())
        .map_err(|e| StorageError::WrongKey { what: what.to_string(), detail: e.to_string() })
}

fn is_plaintext_file(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut head = [0u8; 16];
    let mut f = std::fs::File::open(path)?;
    let n = f.read(&mut head)?;
    Ok(n == 16 && &head == PLAINTEXT_HEADER)
}

/// Re-encrypt an open, keyed database with a new raw key (`PRAGMA rekey`).
///
/// SQLCipher cannot rekey in WAL mode, so the journal is switched to rollback (DELETE) mode
/// first. The rekey runs as one SQLCipher transaction: if it fails the file keeps its old
/// key. SQLCipher can report success without rekeying, so for a file the result is checked
/// on a fresh connection: a plaintext file (rekey cannot encrypt one) is
/// [`StorageError::NotEncrypted`], and a file the new key does not open is
/// [`StorageError::RekeyFailed`].
pub fn rekey(conn: &Connection, new_key: &RawKey) -> Result<()> {
    require_cipher(conn)?;
    conn.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
    conn.pragma_update(None, "rekey", key_literal(new_key).as_str())?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))?;
    if let Some(p) = conn.path().filter(|p| !p.is_empty()) {
        let p = Path::new(p);
        if is_plaintext_file(p)? {
            return Err(StorageError::NotEncrypted);
        }
        let check = Connection::open_with_flags(p, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        apply_key(&check, Some(new_key))?;
        check_key(&check, "rekeyed").map_err(|_| StorageError::RekeyFailed)?;
    }
    Ok(())
}

/// Open (creating if needed, with a private parent folder and a file that is 0600 from the
/// start) and verify the key. `what` names the database in the wrong-key error. A file this
/// call created is removed again if opening fails.
pub fn open(path: &Path, key: Option<&RawKey>, what: &str) -> Result<Connection> {
    open_with(path, key, what, &DbOptions::default())
}

/// Connection settings for [`open_with`] and [`migrate_with`]. The default changes nothing,
/// so `open_with(.., &DbOptions::default())` is [`open`] and `migrate_with` with it is
/// [`migrate`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DbOptions {
    /// Turn on `PRAGMA secure_delete` for the connection, and check that it took: SQLite
    /// overwrites deleted content with zeros instead of leaving it in free pages. SQLCipher
    /// already turns it on for keyed databases; this makes it explicit and checked, and covers
    /// unkeyed ones. `false` leaves the setting as it is.
    pub secure_delete: bool,
}

impl DbOptions {
    /// The default: nothing changed.
    pub const fn new() -> Self {
        Self { secure_delete: false }
    }

    /// Set [`DbOptions::secure_delete`].
    pub const fn secure_delete(mut self, on: bool) -> Self {
        self.secure_delete = on;
        self
    }
}

fn apply_options(conn: &Connection, opts: &DbOptions) -> Result<()> {
    if opts.secure_delete {
        set_secure_delete(conn, true)?;
    }
    Ok(())
}

/// Set `PRAGMA secure_delete` on this connection (it is per connection, not stored in the
/// file) and read it back: a SQLite that does not apply it is an error, never ignored.
pub fn set_secure_delete(conn: &Connection, on: bool) -> Result<()> {
    conn.execute_batch(if on { "PRAGMA secure_delete = ON;" } else { "PRAGMA secure_delete = OFF;" })?;
    if secure_delete(conn)? != on {
        return Err(StorageError::invalid("secure_delete", "SQLite did not apply the setting"));
    }
    Ok(())
}

/// Whether `PRAGMA secure_delete` is on for this connection (`FAST` counts as off: it does not
/// overwrite content in pages that are not otherwise written).
pub fn secure_delete(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row("PRAGMA secure_delete", [], |r| r.get::<_, i64>(0))? == 1)
}

/// What [`checkpoint_truncate`] did: SQLite's `PRAGMA wal_checkpoint` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// Another connection blocked the checkpoint from finishing: the WAL was not fully copied
    /// back or not truncated. Retry when it is idle.
    pub busy: bool,
    /// Frames in the WAL (`-1` when the database is not in WAL mode). After a checkpoint that
    /// finishes, the WAL is reset and SQLite reports `0` here and in `checkpointed_frames`;
    /// when it is busy they say how far it got.
    pub log_frames: i64,
    /// Frames copied back into the database file (`-1` when not in WAL mode).
    pub checkpointed_frames: i64,
}

impl Checkpoint {
    /// Every frame was copied back and the WAL file is truncated to zero bytes.
    pub fn complete(&self) -> bool {
        !self.busy && self.log_frames == self.checkpointed_frames
    }
}

/// Copy the whole WAL back into the database file and truncate the `-wal` file to zero bytes
/// (`PRAGMA wal_checkpoint(TRUNCATE)`). [`migrate`] puts databases in WAL mode, so content
/// that was deleted or overwritten stays in the `-wal` file until a checkpoint; with
/// [`DbOptions::secure_delete`] on, run this after a delete to clear it from both files. A
/// busy result is reported in [`Checkpoint::busy`], not as an error.
pub fn checkpoint_truncate(conn: &Connection) -> Result<Checkpoint> {
    Ok(conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
        Ok(Checkpoint { busy: r.get::<_, i64>(0)? != 0, log_frames: r.get(1)?, checkpointed_frames: r.get(2)? })
    })?)
}

/// [`open`] with [`DbOptions`] applied to the connection once the key is verified.
pub fn open_with(path: &Path, key: Option<&RawKey>, what: &str, opts: &DbOptions) -> Result<Connection> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir(parent)?;
    }
    let created = !path.exists();
    if created {
        drop(create_private(path)?);
    }
    let r = (|| {
        let conn = Connection::open(path)?;
        apply_key(&conn, key)?;
        conn.busy_timeout(BUSY)?;
        check_key(&conn, what)?;
        apply_options(&conn, opts)?;
        Ok(conn)
    })();
    if r.is_err() && created {
        let _ = std::fs::remove_file(path);
    }
    r
}

/// Open an existing database read-only (no writes, no migrations) and verify the key.
pub fn open_readonly(path: &Path, key: Option<&RawKey>, what: &str) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    apply_key(&conn, key)?;
    conn.busy_timeout(BUSY)?;
    check_key(&conn, what)?;
    Ok(conn)
}

/// A private in-memory database (tests, scratch work).
pub fn open_in_memory() -> Result<Connection> {
    Ok(Connection::open_in_memory()?)
}

/// Open someone else's SQLite file read-only (URIs allowed), with their SQLCipher
/// passphrase if it has one. The passphrase goes to SQLCipher as given; nothing is derived
/// here and the key is not checked.
pub fn open_foreign_readonly(path: &Path, passphrase: Option<&str>) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI)?;
    if let Some(k) = passphrase {
        require_cipher(&conn)?;
        conn.pragma_update(None, "key", k)?;
    }
    Ok(conn)
}

/// Encrypt an existing plaintext SQLite file in place with `key`.
///
/// `sqlcipher_export` writes a sibling file (`path` with the extension `encrypting`, private
/// from creation), which is reopened with the key and checked to hold as many schema entries
/// as the original before it is renamed over it; stale WAL/SHM files are removed. Until the
/// rename the original is untouched, and on any failure the sibling is removed.
pub fn encrypt_plaintext_in_place(path: &Path, key: &RawKey) -> Result<()> {
    let tmp = path.with_extension("encrypting");
    if tmp.exists() {
        std::fs::remove_file(&tmp)?;
    }
    drop(create_private(&tmp)?);
    let r = (|| -> Result<()> {
        let objects = {
            let conn = Connection::open(path)?;
            let _ = conn.query_row("PRAGMA cipher_log_level = NONE", [], |_| Ok(()));
            require_cipher(&conn)?;
            let n: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0)).map_err(|_| StorageError::NotPlaintext)?;
            let lit = key_literal(key);
            let mut sql = Zeroizing::new(String::with_capacity(48 + lit.len()));
            sql.push_str("ATTACH DATABASE ?1 AS enc KEY \"");
            sql.push_str(&lit);
            sql.push('"');
            conn.execute(sql.as_str(), [tmp.to_string_lossy()])?;
            conn.query_row("SELECT sqlcipher_export('enc')", [], |_| Ok(()))?;
            conn.execute("DETACH DATABASE enc", [])?;
            n
        };
        let enc = Connection::open_with_flags(&tmp, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        apply_key(&enc, Some(key))?;
        let m: i64 = enc.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
        drop(enc);
        if m != objects || is_plaintext_file(&tmp)? {
            return Err(StorageError::invalid("conversion", "the encrypted copy does not match the original"));
        }
        Ok(())
    })();
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        for side in ["wal", "shm"] {
            let _ = std::fs::remove_file(path.with_extension(format!("{ext}-{side}")));
        }
    }
    std::fs::rename(&tmp, path)?;
    set_mode(path, 0o600)?;
    sync_parent(path);
    Ok(())
}

/// Apply `migrations[..upto]` not yet recorded in `schema_version`, all in one transaction
/// (any failure leaves the database as it was). `applied(tx, i)` runs right after migration
/// `i` (0-based) and before it is recorded: data upgrades and seed rows go there.
///
/// Every call also sets the pragma policy: foreign keys on, WAL, `synchronous = NORMAL`.
pub fn migrate<E: From<StorageError>>(
    conn: &mut Connection,
    migrations: &[&str],
    upto: usize,
    applied: impl FnMut(&Transaction, usize) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    migrate_with(conn, migrations, upto, &DbOptions::default(), applied)
}

/// [`migrate`] with [`DbOptions`] applied first, so the migrations already run with them (for
/// example a data upgrade that deletes rows with `secure_delete` on).
pub fn migrate_with<E: From<StorageError>>(
    conn: &mut Connection,
    migrations: &[&str],
    upto: usize,
    opts: &DbOptions,
    mut applied: impl FnMut(&Transaction, usize) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    apply_options(conn, opts).map_err(E::from)?;
    let sql = |r: rusqlite::Result<()>| r.map_err(|e| E::from(StorageError::from(e)));
    sql(conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;"))?;
    sql(conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);"))?;
    let v: i64 =
        conn.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version", [], |r| r.get(0)).map_err(|e| E::from(StorageError::from(e)))?;
    let tx = conn.transaction().map_err(|e| E::from(StorageError::from(e)))?;
    for (i, m) in migrations.iter().enumerate().take(upto) {
        let target = i as i64 + 1;
        if v < target {
            sql(tx.execute_batch(m))?;
            applied(&tx, i)?;
            tx.execute("INSERT INTO schema_version(version) VALUES (?1)", [target]).map_err(|e| E::from(StorageError::from(e)))?;
        }
    }
    tx.commit().map_err(|e| E::from(StorageError::from(e)))?;
    Ok(())
}

/// The highest applied migration (`schema_version`).
pub fn schema_version(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))?)
}

/// Copy an open database to `dest` with SQLite's online backup, keyed with `key` (an
/// encrypted source stays encrypted). `dest` is replaced, private from creation, and removed
/// again if the copy fails.
pub fn snapshot_to(conn: &Connection, dest: &Path, key: Option<&RawKey>) -> Result<()> {
    if dest.exists() {
        std::fs::remove_file(dest)?;
    }
    drop(create_private(dest)?);
    let r = (|| -> Result<()> {
        let mut dst = Connection::open(dest)?;
        apply_key(&dst, key)?;
        {
            let b = rusqlite::backup::Backup::new(conn, &mut dst)?;
            b.run_to_completion(1024, std::time::Duration::from_millis(0), None)?;
        }
        drop(dst);
        Ok(())
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    r?;
    set_mode(dest, 0o600)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &[&str] = &["CREATE TABLE a (x INTEGER);", "CREATE TABLE b (y INTEGER);"];

    fn none(_: &Transaction, _: usize) -> Result<()> {
        Ok(())
    }

    #[test]
    fn key_literal_is_raw_hex() {
        let mut k = [0u8; 32];
        k[0] = 0xab;
        k[31] = 0x01;
        let l = key_literal(&k);
        assert_eq!(l.as_str(), format!("x'{}'", hex::encode(k)));
    }

    #[test]
    fn encrypted_open_rekey_and_wrong_key() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("d").join("x.database");
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        {
            let mut c = open(&p, Some(&k1), "test").unwrap();
            assert!(has_cipher(&c));
            migrate(&mut c, M, M.len(), none).unwrap();
            c.execute("INSERT INTO a VALUES (7)", []).unwrap();
        }
        assert!(!std::fs::read(&p).unwrap().starts_with(b"SQLite format 3"));
        let e = open(&p, Some(&k2), "test").unwrap_err();
        assert!(matches!(e, StorageError::WrongKey { .. }));
        assert!(e.to_string().starts_with("wrong key or not a test database ("), "{e}");
        {
            let c = open(&p, Some(&k1), "test").unwrap();
            rekey(&c, &k2).unwrap();
        }
        assert!(open(&p, Some(&k1), "test").is_err());
        let c = open_readonly(&p, Some(&k2), "test").unwrap();
        assert_eq!(c.query_row("SELECT x FROM a", [], |r| r.get::<_, i64>(0)).unwrap(), 7);
        assert_eq!(schema_version(&c).unwrap(), 2);
        // a read-only connection cannot rekey: reported, and the key stays as it was
        assert!(matches!(rekey(&c, &k1), Err(StorageError::RekeyFailed)));
        drop(c);
        assert!(open(&p, Some(&k2), "test").is_ok());
    }

    #[test]
    fn rekey_refuses_to_pretend_a_plaintext_file_is_encrypted() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("plain.db");
        let c = open(&p, None, "test").unwrap();
        c.execute_batch("CREATE TABLE a (x INTEGER)").unwrap();
        // SQLCipher either refuses or silently does nothing; either way it is an error here
        assert!(rekey(&c, &[3u8; 32]).is_err());
        drop(c);
        let c = open(&p, None, "test").unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM a", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    }

    #[test]
    fn a_failed_first_open_leaves_no_file() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("x.database");
        std::fs::write(&p, b"definitely not a database, longer than a header").unwrap();
        assert!(open(&p, Some(&[1u8; 32]), "test").is_err());
        assert!(p.exists(), "an existing file is never removed");
        let q = t.path().join("missing").join("y.database");
        assert!(open_readonly(&q, None, "test").is_err());
        assert!(!q.exists());
    }

    #[cfg(unix)]
    #[test]
    fn new_files_and_folders_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("d").join("x.database");
        let c = open(&p, Some(&[1u8; 32]), "test").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        let snap = t.path().join("snap.database");
        snapshot_to(&c, &snap, Some(&[1u8; 32])).unwrap();
        assert_eq!(std::fs::metadata(&snap).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(open(&snap, Some(&[1u8; 32]), "test").is_ok());
        assert!(open(&snap, Some(&[2u8; 32]), "test").is_err());
    }

    #[test]
    fn migrations_run_once_in_order_with_hooks() {
        let mut c = Connection::open_in_memory().unwrap();
        let mut seen = vec![];
        migrate(&mut c, M, 1, |_, i| {
            seen.push(i);
            Ok::<(), StorageError>(())
        })
        .unwrap();
        migrate(&mut c, M, M.len(), |_, i| {
            seen.push(i);
            Ok::<(), StorageError>(())
        })
        .unwrap();
        assert_eq!(seen, [0, 1]);
        assert_eq!(schema_version(&c).unwrap(), 2);
    }

    #[test]
    fn a_failing_migration_or_hook_rolls_back_everything() {
        let mut c = Connection::open_in_memory().unwrap();
        migrate(&mut c, M, 1, none).unwrap();
        let bad: &[&str] = &[M[0], M[1], "CREATE TABLE c (z INTEGER); THIS IS NOT SQL;"];
        assert!(migrate(&mut c, bad, bad.len(), none).is_err());
        assert_eq!(schema_version(&c).unwrap(), 1);
        assert!(!crate::table_exists(&c, "b").unwrap() && !crate::table_exists(&c, "c").unwrap());
        let hook = migrate(&mut c, M, M.len(), |_, _| Err(StorageError::invalid("test", "hook failed")));
        assert!(hook.is_err());
        assert_eq!(schema_version(&c).unwrap(), 1);
        assert!(!crate::table_exists(&c, "b").unwrap());
    }

    #[test]
    fn plaintext_converts_in_place() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("x.database");
        Connection::open(&p).unwrap().execute_batch("CREATE TABLE a (x INTEGER); INSERT INTO a VALUES (3);").unwrap();
        encrypt_plaintext_in_place(&p, &[5u8; 32]).unwrap();
        assert!(!p.with_extension("encrypting").exists());
        assert!(open(&p, None, "test").is_err());
        let c = open(&p, Some(&[5u8; 32]), "test").unwrap();
        assert_eq!(c.query_row("SELECT x FROM a", [], |r| r.get::<_, i64>(0)).unwrap(), 3);
        drop(c);
        // not plaintext any more: refused, and the encrypted file is untouched
        let before = std::fs::read(&p).unwrap();
        assert!(matches!(encrypt_plaintext_in_place(&p, &[5u8; 32]), Err(StorageError::NotPlaintext)));
        assert_eq!(std::fs::read(&p).unwrap(), before);
        assert!(!p.with_extension("encrypting").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    fn file_bytes(p: &Path) -> Vec<u8> {
        std::fs::read(p).unwrap_or_default()
    }

    #[test]
    fn secure_delete_reads_back_on_for_encrypted_and_plaintext_databases() {
        let t = tempfile::tempdir().unwrap();
        let sd = DbOptions::new().secure_delete(true);
        for (name, key) in [("enc.database", Some([4u8; 32])), ("plain.database", None)] {
            let p = t.path().join(name);
            let mut c = open_with(&p, key.as_ref(), "test", &sd).unwrap();
            assert!(secure_delete(&c).unwrap(), "{name}");
            migrate_with(&mut c, M, M.len(), &sd, none).unwrap();
            assert!(secure_delete(&c).unwrap(), "{name}");
            set_secure_delete(&c, false).unwrap();
            assert!(!secure_delete(&c).unwrap(), "{name}");
            migrate_with(&mut c, M, M.len(), &sd, none).unwrap();
            assert!(secure_delete(&c).unwrap(), "{name}: migrate_with turns it on");
            drop(c);
            // per connection, not stored: a plain open gets the default again. SQLCipher turns
            // it on for every keyed database; an unkeyed one gets SQLite's default (off).
            let plain = open(&p, key.as_ref(), "test").unwrap();
            assert_eq!(secure_delete(&plain).unwrap(), key.is_some(), "{name}");
        }
        let mut c = open_in_memory().unwrap();
        migrate_with(&mut c, M, M.len(), &DbOptions::default(), none).unwrap();
        assert_eq!(DbOptions::default(), DbOptions::new());
    }

    /// Plaintext databases on purpose: the byte scan looks for the marker itself, which an
    /// encrypted file never holds in the clear.
    fn delete_and_checkpoint(secure: bool) -> (bool, bool, Checkpoint) {
        const MARKER: &[u8] = b"weirdnet-storage secure_delete marker 6f1d0c2a9b7e4f58";
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("x.database");
        let wal = t.path().join("x.database-wal");
        let mut c = open_with(&p, None, "test", &DbOptions::new().secure_delete(secure)).unwrap();
        if !secure {
            set_secure_delete(&c, false).unwrap();
        }
        migrate(&mut c, &["CREATE TABLE v (id INTEGER PRIMARY KEY, data BLOB NOT NULL);"], 1, none).unwrap();
        c.execute("INSERT INTO v (id, data) VALUES (1, zeroblob(100))", []).unwrap();
        c.execute("INSERT INTO v (id, data) VALUES (2, ?1)", [MARKER]).unwrap();
        c.execute("INSERT INTO v (id, data) VALUES (3, zeroblob(100))", []).unwrap();
        let first = checkpoint_truncate(&c).unwrap();
        assert!(first.complete(), "{first:?}");
        assert!(contains(&file_bytes(&p), MARKER), "the marker reached the database file");
        c.execute("DELETE FROM v WHERE id = 2", []).unwrap();
        let cp = checkpoint_truncate(&c).unwrap();
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0, "TRUNCATE empties the -wal file");
        let r = (contains(&file_bytes(&p), MARKER), contains(&file_bytes(&wal), MARKER), cp);
        drop(c);
        r
    }

    #[test]
    fn secure_delete_and_checkpoint_clear_deleted_content_from_the_files() {
        let (in_db, in_wal, cp) = delete_and_checkpoint(true);
        assert!(cp.complete(), "{cp:?}");
        assert!(!in_db, "deleted content is gone from the database file");
        assert!(!in_wal, "and from the -wal file");
        // the control: without secure_delete the deleted bytes stay in the file
        let (in_db, _, _) = delete_and_checkpoint(false);
        assert!(in_db, "without secure_delete the marker stays in a free block");
    }

    #[test]
    fn checkpoint_outside_wal_mode_reports_no_log() {
        let c = open_in_memory().unwrap();
        let cp = checkpoint_truncate(&c).unwrap();
        assert!(!cp.busy && cp.log_frames == -1 && cp.checkpointed_frames == -1, "{cp:?}");
    }

    #[test]
    fn a_reader_makes_the_checkpoint_busy_not_an_error() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("x.database");
        let mut w = open(&p, None, "test").unwrap();
        migrate(&mut w, M, M.len(), none).unwrap();
        w.busy_timeout(std::time::Duration::ZERO).unwrap();
        let mut r = open(&p, None, "test").unwrap();
        w.execute("INSERT INTO a VALUES (1)", []).unwrap();
        let rtx = r.transaction().unwrap();
        rtx.query_row("SELECT count(*) FROM a", [], |r| r.get::<_, i64>(0)).unwrap();
        w.execute("INSERT INTO a VALUES (2)", []).unwrap();
        let cp = checkpoint_truncate(&w).unwrap();
        assert!(cp.busy && !cp.complete(), "{cp:?}");
        rtx.commit().unwrap();
        assert!(checkpoint_truncate(&w).unwrap().complete());
        assert_eq!(std::fs::metadata(t.path().join("x.database-wal")).unwrap().len(), 0);
    }
}
