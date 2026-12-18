//! Read-only, local-perspective network and route observability.
use rusqlite::{Connection, params};
use serde::Serialize;
use std::{path::Path, sync::Mutex};

#[derive(Debug, Clone, Serialize)]
pub struct RouteSourceMetrics {
    /// Immediate authenticated peer from which this node learned the route.
    pub learned_from: String,
    pub retained: usize,
    pub active: usize,
    pub expired: usize,
    pub withdrawn: usize,
    pub distinct_origins: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteMetrics {
    pub retained: usize,
    pub active: usize,
    pub expired: usize,
    pub withdrawn: usize,
    pub sources: Vec<RouteSourceMetrics>,
}

pub struct NetworkObservabilityStore {
    db: Mutex<Connection>,
}

impl NetworkObservabilityStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Ok(Self {
            db: Mutex::new(Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?),
        })
    }

    /// Aggregate route state without decoding or returning signed route payloads.
    /// This is a local database view, not a claim about global network state.
    pub fn route_metrics(&self, now: i64) -> Result<RouteMetrics, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "observability database lock poisoned".to_string())?;
        let (retained, active, expired, withdrawn): (i64, i64, i64, i64) = db
            .query_row(
                "SELECT COUNT(*),
                        COALESCE(SUM(CASE WHEN withdrawn = 0 AND expires_at > ?1 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN withdrawn = 0 AND expires_at <= ?1 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(CASE WHEN withdrawn = 1 THEN 1 ELSE 0 END), 0)
                 FROM route_state",
                [now],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .map_err(|error| error.to_string())?;

        let mut statement = db
            .prepare(
                "SELECT learned_from, COUNT(*),
                        SUM(CASE WHEN withdrawn = 0 AND expires_at > ?1 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN withdrawn = 0 AND expires_at <= ?1 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN withdrawn = 1 THEN 1 ELSE 0 END),
                        COUNT(DISTINCT origin_id)
                 FROM route_state
                 GROUP BY learned_from
                 ORDER BY learned_from",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map(params![now], |row| {
                Ok(RouteSourceMetrics {
                    learned_from: row.get(0)?,
                    retained: row.get::<_, i64>(1)? as usize,
                    active: row.get::<_, i64>(2)? as usize,
                    expired: row.get::<_, i64>(3)? as usize,
                    withdrawn: row.get::<_, i64>(4)? as usize,
                    distinct_origins: row.get::<_, i64>(5)? as usize,
                })
            })
            .map_err(|error| error.to_string())?;
        let sources = rows
            .map(|row| row.map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(RouteMetrics {
            retained: retained as usize,
            active: active as usize,
            expired: expired as usize,
            withdrawn: withdrawn as usize,
            sources,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;
    use tempfile::tempdir;

    #[test]
    fn route_metrics_distinguish_active_expired_withdrawn_and_sources() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("observability.sqlite3");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE route_state (
                route_id TEXT, origin_id TEXT, expires_at INTEGER,
                withdrawn INTEGER, learned_from TEXT
            );",
        )
        .unwrap();
        db.execute(
            "INSERT INTO route_state VALUES (?1, ?2, ?3, 0, ?4)",
            params!["r1", "origin-a", 200, "peer-b"],
        )
        .unwrap();
        db.execute(
            "INSERT INTO route_state VALUES (?1, ?2, ?3, 0, ?4)",
            params!["r2", "origin-a", 90, "peer-b"],
        )
        .unwrap();
        db.execute(
            "INSERT INTO route_state VALUES (?1, ?2, ?3, 1, ?4)",
            params!["r3", "origin-c", 300, "peer-c"],
        )
        .unwrap();
        drop(db);

        let store = NetworkObservabilityStore::open(&path).unwrap();
        let metrics = store.route_metrics(100).unwrap();
        assert_eq!(metrics.retained, 3);
        assert_eq!(metrics.active, 1);
        assert_eq!(metrics.expired, 1);
        assert_eq!(metrics.withdrawn, 1);
        assert_eq!(metrics.sources.len(), 2);
        assert_eq!(metrics.sources[0].learned_from, "peer-b");
        assert_eq!(metrics.sources[0].active, 1);
        assert_eq!(metrics.sources[0].expired, 1);
        assert_eq!(metrics.sources[0].distinct_origins, 1);
    }
}
