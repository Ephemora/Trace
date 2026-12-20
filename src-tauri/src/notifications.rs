//! Durable native-notification delivery.
//!
//! The operating system notification API and SQLite cannot be committed as one
//! atomic operation.  This module therefore uses a write transaction around each
//! item: a second native instance waits for the same database write lock, and the
//! high-water mark is committed only after the native show call returned success.
//! If showing or committing fails, the transaction is rolled back and the cursor
//! is not advanced in memory either.

use ephemora_core::db::Db;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::Value;
use std::sync::Mutex;

pub const HIGH_WATER_SETTING: &str = "native_notification_high_water_mark";
const MAX_ITEMS_PER_POLL: usize = 100;

#[derive(Debug)]
struct NotificationRow {
    id: i64,
    kind: String,
    title: String,
    body: String,
    read_at: Option<String>,
}

fn read_high_water(tx: &Transaction<'_>) -> Result<Option<i64>, String> {
    let raw = tx
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![HIGH_WATER_SETTING],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| format!("could not read notification high-water mark: {error}"))?;

    let Some(raw) = raw else { return Ok(None) };
    let value: Value = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid notification high-water mark: {error}"))?;
    let id = value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.parse::<i64>().ok()))
        .ok_or_else(|| "invalid notification high-water mark: expected an integer".to_string())?;
    if id < 0 {
        return Err("invalid notification high-water mark: expected a non-negative integer".into());
    }
    Ok(Some(id))
}

fn write_high_water(tx: &Transaction<'_>, id: i64) -> Result<(), String> {
    if id < 0 {
        return Err("cannot persist a negative notification high-water mark".into());
    }
    tx.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![HIGH_WATER_SETTING, id.to_string()],
    )
    .map_err(|error| format!("could not persist notification high-water mark: {error}"))?;
    Ok(())
}

/// Initialize the durable cursor without absorbing existing unread history.
/// A missing cursor starts at zero; the first dispatch will show unread rows and
/// explicitly skip rows that were already read.  A malformed or unreadable
/// cursor is an error, never a reason to silently replay or discard history.
pub fn initialize(db: &Db) -> Result<i64, String> {
    let mut connection = db.lock();
    let tx = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("could not initialize notification cursor: {error}"))?;
    let existing = read_high_water(&tx)?;
    let initial = existing.unwrap_or(0);
    if existing.is_none() {
        write_high_water(&tx, initial)?;
    }
    tx.commit()
        .map_err(|error| format!("could not commit notification cursor initialization: {error}"))?;
    Ok(initial)
}

/// Deliver at most 100 pending rows, oldest first.  Read rows are used only to
/// move the durable cursor; unread rows are passed to `show` exactly once per
/// successfully committed cursor update.  The callback must not call back into
/// the same `Db`, because the write transaction intentionally holds its lock.
pub fn dispatch<F>(db: &Db, last: &Mutex<i64>, mut show: F) -> Result<usize, String>
where
    F: FnMut(&str, &str) -> Result<(), String>,
{
    // Acquire the in-memory cursor before any database or OS side effect.  If
    // the mutex is poisoned, fail before showing a notification or committing
    // a durable cursor; updating it after commit could otherwise report an
    // error after the durable position had already advanced.
    let mut last_guard = last
        .lock()
        .map_err(|_| "notification cursor lock is poisoned".to_string())?;
    let mut shown = 0;

    for _ in 0..MAX_ITEMS_PER_POLL {
        let mut connection = db.lock();
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| format!("could not lock notification cursor: {error}"))?;

        // Always re-read the durable value inside the write transaction.  A
        // second process may have advanced it while this process was waiting.
        let existing = read_high_water(&tx)?;
        let cursor = existing.unwrap_or(0);
        if existing.is_none() {
            write_high_water(&tx, cursor)?;
        }

        let row = tx
            .query_row(
                "SELECT id, kind, title, body, read_at FROM notifications
                 WHERE id > ?1 ORDER BY id ASC LIMIT 1",
                params![cursor],
                |row| {
                    Ok(NotificationRow {
                        id: row.get(0)?,
                        kind: row.get(1)?,
                        title: row.get(2)?,
                        body: row.get(3)?,
                        read_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|error| format!("could not read pending native notification: {error}"))?;

        let Some(row) = row else {
            tx.commit()
                .map_err(|error| format!("could not commit notification cursor: {error}"))?;
            *last_guard = cursor;
            break;
        };

        if row.read_at.is_none() {
            let title = if row.kind == "asset_critical" {
                format!("O! {}", row.title)
            } else {
                row.title.clone()
            };
            show(&title, &row.body)
                .map_err(|error| format!("native notification {} failed: {error}", row.id))?;
        }

        // This write and the cursor update share the transaction.  In
        // particular, a native show error returns before this point and leaves
        // both the durable and in-memory cursors untouched for this item.
        write_high_water(&tx, row.id)?;
        tx.commit()
            .map_err(|error| format!("could not commit native notification cursor: {error}"))?;
        *last_guard = row.id;
        if row.read_at.is_none() {
            shown += 1;
        }
    }

    Ok(shown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn add_notification(db: &Db, id: i64, title: &str, read: bool) {
        let connection = db.lock();
        connection
            .execute(
                "INSERT INTO notifications (id, kind, title, body, created_at, read_at)
                 VALUES (?1, 'system', ?2, 'body', '2026-01-01T00:00:00Z', ?3)",
                params![id, title, if read { Some("2026-01-02T00:00:00Z") } else { None }],
            )
            .unwrap();
    }

    fn temp_db(name: &str) -> (PathBuf, Db) {
        let dir = std::env::temp_dir().join(format!(
            "ephemora-native-{name}-{}",
            ephemora_core::db::new_id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("trace.db");
        let db = Db::open(&path).unwrap();
        (dir, db)
    }

    #[test]
    fn initial_unread_history_is_not_absorbed_and_restart_does_not_replay() {
        let db = Db::open_in_memory().unwrap();
        add_notification(&db, 1, "old unread", false);
        add_notification(&db, 2, "already read", true);
        add_notification(&db, 3, "new unread", false);

        let initial = initialize(&db).unwrap();
        assert_eq!(initial, 0);
        let last = Mutex::new(initial);
        let mut shown = Vec::new();
        let count = dispatch(&db, &last, |title, _| {
            shown.push(title.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 2);
        assert_eq!(shown, ["old unread", "new unread"]);
        assert_eq!(*last.lock().unwrap(), 3);

        // A new native instance reads the durable position instead of treating
        // the existing unread rows as a fresh installation.
        let restarted = initialize(&db).unwrap();
        assert_eq!(restarted, 3);
        let restarted_last = Mutex::new(restarted);
        let mut replayed = Vec::new();
        dispatch(&db, &restarted_last, |title, _| {
            replayed.push(title.to_string());
            Ok(())
        })
        .unwrap();
        assert!(replayed.is_empty());
    }

    #[test]
    fn native_show_failure_keeps_cursor_and_retries_only_the_failed_item() {
        let db = Db::open_in_memory().unwrap();
        add_notification(&db, 1, "first", false);
        add_notification(&db, 2, "second", false);
        let initial = initialize(&db).unwrap();
        let last = Mutex::new(initial);
        let mut attempts = Vec::new();

        let error = dispatch(&db, &last, |title, _| {
            attempts.push(title.to_string());
            if title == "second" {
                Err("simulated OS failure".into())
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(error.contains("simulated OS failure"));
        assert_eq!(*last.lock().unwrap(), 1);
        assert_eq!(initialize(&db).unwrap(), 1);

        let mut retried = Vec::new();
        dispatch(&db, &last, |title, _| {
            retried.push(title.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(retried, ["second"]);
        assert_eq!(*last.lock().unwrap(), 2);
    }

    #[test]
    fn database_failure_does_not_turn_into_a_zero_cursor() {
        let db = Db::open_in_memory().unwrap();
        add_notification(&db, 1, "pending", false);
        let initial = initialize(&db).unwrap();
        let last = Mutex::new(initial);
        db.lock().execute("DROP TABLE notifications", []).unwrap();

        let error = dispatch(&db, &last, |_, _| Ok(())).unwrap_err();
        assert!(error.contains("could not read pending native notification"));
        assert_eq!(*last.lock().unwrap(), initial);
        assert_eq!(initialize(&db).unwrap(), initial);
    }

    #[test]
    fn malformed_persistent_cursor_is_an_error_not_a_reset() {
        let db = Db::open_in_memory().unwrap();
        db.set_setting(HIGH_WATER_SETTING, &Value::String("not-a-number".into()))
            .unwrap();
        assert!(initialize(&db).is_err());
    }

    #[test]
    fn poisoned_cursor_fails_before_show_or_durable_update() {
        let db = Db::open_in_memory().unwrap();
        add_notification(&db, 1, "pending", false);
        let initial = initialize(&db).unwrap();
        let last = Mutex::new(initial);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = last.lock().unwrap();
            panic!("poison cursor");
        }));
        assert!(panic.is_err());

        let mut shown = false;
        let error = dispatch(&db, &last, |_, _| {
            shown = true;
            Ok(())
        })
        .unwrap_err();
        assert!(error.contains("poisoned"));
        assert!(!shown);
        assert_eq!(initialize(&db).unwrap(), initial);
    }

    #[test]
    fn two_connections_sharing_a_db_do_not_duplicate_or_skip() {
        let (dir, first) = temp_db("two-instances");
        let second = Db::open(&dir.join("trace.db")).unwrap();
        add_notification(&first, 1, "shared", false);

        let first_initial = initialize(&first).unwrap();
        let second_initial = initialize(&second).unwrap();
        let first_last = Mutex::new(first_initial);
        let second_last = Mutex::new(second_initial);
        let mut first_shown = Vec::new();
        let mut second_shown = Vec::new();

        dispatch(&first, &first_last, |title, _| {
            first_shown.push(title.to_string());
            Ok(())
        })
        .unwrap();
        // The second instance starts after the first committed its cursor.
        dispatch(&second, &second_last, |title, _| {
            second_shown.push(title.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(first_shown, ["shared"]);
        assert!(second_shown.is_empty());

        add_notification(&second, 2, "next", false);
        dispatch(&second, &second_last, |title, _| {
            second_shown.push(title.to_string());
            Ok(())
        })
        .unwrap();
        dispatch(&first, &first_last, |title, _| {
            first_shown.push(title.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(second_shown, ["next"]);
        assert_eq!(first_shown, ["shared"]);

        drop(first);
        drop(second);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
