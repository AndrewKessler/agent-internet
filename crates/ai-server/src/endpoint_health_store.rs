use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Mutex};

pub const OBSERVATION_WINDOW_SECS: i64 = 24 * 60 * 60;
pub const OBSERVATION_FRESHNESS_SECS: i64 = 5 * 60;
pub const OBSERVATION_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
pub const MIN_OBSERVATIONS_FOR_AVAILABILITY: u32 = 3;
pub const MIN_OBSERVATION_INTERVAL_SECS: i64 = 10;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointHealthSummary {
    pub route_id: String,
    pub origin_id: String,
    pub endpoint: String,
    pub sample_count: u32,
    pub success_count: u32,
    /// None until there are enough recent observations to calculate availability.
    pub availability_basis_points: Option<u32>,
    pub last_observed_at: Option<i64>,
    pub average_success_latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointHealthObservation {
    pub route_id: String,
    pub origin_id: String,
    pub endpoint: String,
    pub observed_at: i64,
    pub success: bool,
    pub latency_ms: Option<u32>,
}

pub struct EndpointHealthStore {
    db: Mutex<Connection>,
}

impl EndpointHealthStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS endpoint_health_observations (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 route_id TEXT NOT NULL,
                 origin_id TEXT NOT NULL,
                 endpoint TEXT NOT NULL,
                 observed_at INTEGER NOT NULL,
                 success INTEGER NOT NULL,
                 latency_ms INTEGER,
                 CHECK (success IN (0, 1)),
                 CHECK (latency_ms IS NULL OR latency_ms BETWEEN 0 AND 120000)
             );
             CREATE INDEX IF NOT EXISTS endpoint_health_lookup
                 ON endpoint_health_observations(route_id, origin_id, endpoint, observed_at);",
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn record(&self, observation: &EndpointHealthObservation) -> Result<(), String> {
        if observation.route_id.trim().is_empty()
            || observation.origin_id.trim().is_empty()
            || observation.endpoint.trim().is_empty()
            || observation.endpoint.len() > 2048
        {
            return Err("route identity and endpoint must be present and bounded".into());
        }
        match (observation.success, observation.latency_ms) {
            (true, Some(value)) if value <= 120_000 => {}
            (false, None) => {}
            (true, None) => return Err("successful observations require latency_ms".into()),
            (_, Some(_)) => return Err("latency_ms must be between 0 and 120000".into()),
        }

        let db = self
            .db
            .lock()
            .map_err(|_| "endpoint health database lock poisoned")?;
        let previous: Option<i64> = db
            .query_row(
                "SELECT MAX(observed_at) FROM endpoint_health_observations
             WHERE route_id = ?1 AND origin_id = ?2 AND endpoint = ?3",
                params![
                    observation.route_id,
                    observation.origin_id,
                    observation.endpoint
                ],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if previous.is_some_and(|last| {
            observation.observed_at.saturating_sub(last) < MIN_OBSERVATION_INTERVAL_SECS
        }) {
            return Err("endpoint observations must be at least 10 seconds apart".into());
        }
        db.execute(
            "INSERT INTO endpoint_health_observations
             (route_id, origin_id, endpoint, observed_at, success, latency_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                observation.route_id,
                observation.origin_id,
                observation.endpoint,
                observation.observed_at,
                observation.success as i64,
                observation.latency_ms.map(i64::from)
            ],
        )
        .map_err(|error| error.to_string())?;
        db.execute(
            "DELETE FROM endpoint_health_observations WHERE observed_at < ?1",
            [observation
                .observed_at
                .saturating_sub(OBSERVATION_RETENTION_SECS)],
        )
        .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn summary(
        &self,
        route_id: &str,
        origin_id: &str,
        endpoint: &str,
        now: i64,
    ) -> Result<EndpointHealthSummary, String> {
        let db = self
            .db
            .lock()
            .map_err(|_| "endpoint health database lock poisoned")?;
        let (sample_count, success_count, last_observed_at, latency_total, latency_count): (
            i64,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
        ) = db
            .query_row(
                "SELECT COUNT(*),
                    COALESCE(SUM(success), 0),
                    MAX(observed_at),
                    SUM(CASE WHEN success = 1 THEN latency_ms ELSE NULL END),
                    COUNT(CASE WHEN success = 1 AND latency_ms IS NOT NULL THEN 1 END)
             FROM endpoint_health_observations
             WHERE route_id = ?1 AND origin_id = ?2 AND endpoint = ?3
               AND observed_at >= ?4 AND observed_at <= ?5",
                params![
                    route_id,
                    origin_id,
                    endpoint,
                    now.saturating_sub(OBSERVATION_WINDOW_SECS),
                    now
                ],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .map_err(|error| error.to_string())?;

        let sample_count = u32::try_from(sample_count).unwrap_or(u32::MAX);
        let success_count = u32::try_from(success_count).unwrap_or(u32::MAX);
        let fresh = last_observed_at.is_some_and(|timestamp| {
            timestamp <= now && now.saturating_sub(timestamp) <= OBSERVATION_FRESHNESS_SECS
        });
        let availability_basis_points =
            if fresh && sample_count >= MIN_OBSERVATIONS_FOR_AVAILABILITY {
                Some(((u64::from(success_count) * 10_000) / u64::from(sample_count)) as u32)
            } else {
                None
            };
        let average_success_latency_ms = if latency_count > 0 {
            latency_total.map(|total| (total / latency_count) as u32)
        } else {
            None
        };

        Ok(EndpointHealthSummary {
            route_id: route_id.into(),
            origin_id: origin_id.into(),
            endpoint: endpoint.into(),
            sample_count,
            success_count,
            availability_basis_points,
            last_observed_at,
            average_success_latency_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn observation(at: i64, success: bool, latency_ms: Option<u32>) -> EndpointHealthObservation {
        EndpointHealthObservation {
            route_id: "route-1".into(),
            origin_id: "node-a".into(),
            endpoint: "https://service.example.test/mcp".into(),
            observed_at: at,
            success,
            latency_ms,
        }
    }

    #[test]
    fn availability_requires_minimum_samples_and_fresh_latest_observation() {
        let directory = tempdir().unwrap();
        let store = EndpointHealthStore::open(&directory.path().join("health.sqlite3")).unwrap();
        store.record(&observation(100, true, Some(50))).unwrap();
        store.record(&observation(110, false, None)).unwrap();
        let insufficient = store
            .summary("route-1", "node-a", "https://service.example.test/mcp", 125)
            .unwrap();
        assert_eq!(insufficient.sample_count, 2);
        assert_eq!(insufficient.availability_basis_points, None);

        store.record(&observation(120, true, Some(70))).unwrap();
        let measured = store
            .summary("route-1", "node-a", "https://service.example.test/mcp", 120)
            .unwrap();
        assert_eq!(measured.sample_count, 3);
        assert_eq!(measured.success_count, 2);
        assert_eq!(measured.availability_basis_points, Some(6_666));
        assert_eq!(measured.average_success_latency_ms, Some(60));

        let stale = store
            .summary(
                "route-1",
                "node-a",
                "https://service.example.test/mcp",
                125 + OBSERVATION_FRESHNESS_SECS + 1,
            )
            .unwrap();
        assert_eq!(stale.availability_basis_points, None);
    }

    #[test]
    fn endpoint_identity_is_part_of_the_health_key() {
        let directory = tempdir().unwrap();
        let store = EndpointHealthStore::open(&directory.path().join("identity.sqlite3")).unwrap();
        for at in [10, 20, 30] {
            store.record(&observation(at, true, Some(10))).unwrap();
        }
        let changed_endpoint = store
            .summary("route-1", "node-a", "https://other.example.test/mcp", 30)
            .unwrap();
        assert_eq!(changed_endpoint.sample_count, 0);
        assert_eq!(changed_endpoint.availability_basis_points, None);
    }

    #[test]
    fn rejects_invalid_latency_and_missing_success_latency() {
        let directory = tempdir().unwrap();
        let store =
            EndpointHealthStore::open(&directory.path().join("validation.sqlite3")).unwrap();
        assert!(store.record(&observation(1, true, None)).is_err());
        assert!(store.record(&observation(2, false, Some(10))).is_err());
        assert!(store.record(&observation(3, true, Some(120_001))).is_err());
    }

    #[test]
    fn rejects_observations_that_are_too_close_together() {
        let directory = tempdir().unwrap();
        let store = EndpointHealthStore::open(&directory.path().join("spacing.sqlite3")).unwrap();
        store.record(&observation(100, true, Some(10))).unwrap();
        assert!(store.record(&observation(109, true, Some(10))).is_err());
        store.record(&observation(110, true, Some(10))).unwrap();
    }

    #[test]
    fn observations_survive_reopening_the_database() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("persistent.sqlite3");
        {
            let store = EndpointHealthStore::open(&path).unwrap();
            for at in [10, 20, 30] {
                store.record(&observation(at, true, Some(20))).unwrap();
            }
        }
        let reopened = EndpointHealthStore::open(&path).unwrap();
        let summary = reopened
            .summary("route-1", "node-a", "https://service.example.test/mcp", 30)
            .unwrap();
        assert_eq!(summary.availability_basis_points, Some(10_000));
        assert_eq!(summary.sample_count, 3);
    }
}
