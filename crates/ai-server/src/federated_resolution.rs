use ai_core::federated_resolution::{FederatedResolveRequest, FederatedResolveResponse};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use uuid::Uuid;

pub const MAX_IN_FLIGHT_FEDERATED_REQUESTS: usize = 128;
pub const MAX_WAITERS_PER_FEDERATED_REQUEST: usize = 32;
pub const MAX_CACHED_FEDERATED_RESPONSES: usize = 256;
pub const COMPLETED_RESPONSE_CACHE_TTL_MS: i64 = 2_000;
/// Per-authenticated-peer burst capacity for inbound federated lookups.
pub const PEER_RESOLVE_BURST_CAPACITY: u32 = 20;
/// Token refill rate: one lookup token per second.
pub const PEER_RESOLVE_REFILL_INTERVAL_MS: i64 = 1_000;
/// Idle peer buckets are discarded after this interval.
pub const PEER_RESOLVE_BUCKET_IDLE_TTL_MS: i64 = 600_000;
/// The bucket map is bounded independently of the configured peer registry.
pub const MAX_PEER_RESOLVE_BUCKETS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorError {
    Expired,
    ConflictingRequestId,
    CapacityExceeded,
    WaiterCapacityExceeded,
    LockPoisoned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitError {
    Expired,
    LeaderAbandoned,
}

type SharedResponse = Arc<FederatedResolveResponse>;
type WaitResult = Result<SharedResponse, WaitError>;

pub enum BeginResult {
    Leader(ResolveLease),
    Waiter(ResolveWaiter),
    Cached(SharedResponse),
}

pub struct ResolveWaiter {
    receiver: watch::Receiver<Option<WaitResult>>,
    deadline_at_ms: i64,
}

impl ResolveWaiter {
    /// Wait for the original request owner without extending its deadline.
    pub async fn wait(mut self) -> Result<SharedResponse, WaitError> {
        loop {
            if let Some(result) = self.receiver.borrow_and_update().clone() {
                return result;
            }

            let remaining_ms = self.deadline_at_ms.saturating_sub(unix_now_ms());
            if remaining_ms <= 0 {
                return Err(WaitError::Expired);
            }

            match tokio::time::timeout(
                Duration::from_millis(remaining_ms as u64),
                self.receiver.changed(),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(WaitError::LeaderAbandoned),
                Err(_) => return Err(WaitError::Expired),
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct FederatedResolveCoordinator {
    inner: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    in_flight: HashMap<Uuid, InFlight>,
    completed: HashMap<Uuid, CachedResponse>,
    // Store the expiry alongside the ID so stale queue entries cannot evict
    // a newer cache entry if an ID is reused after its previous entry expires.
    completed_order: VecDeque<(Uuid, i64)>,
    peer_buckets: HashMap<String, PeerTokenBucket>,
}

#[derive(Debug, Clone, Copy)]
struct PeerTokenBucket {
    tokens: u32,
    updated_at_ms: i64,
}

struct InFlight {
    request: FederatedResolveRequest,
    sender: watch::Sender<Option<WaitResult>>,
}

struct CachedResponse {
    request: FederatedResolveRequest,
    response: SharedResponse,
    expires_at_ms: i64,
}

pub struct ResolveLease {
    coordinator: FederatedResolveCoordinator,
    request: FederatedResolveRequest,
    completed: bool,
}

impl FederatedResolveCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a request, join an identical in-flight request, or reuse a
    /// recently completed response. Request IDs identify the entire request.
    pub fn begin(
        &self,
        request: FederatedResolveRequest,
        now_ms: i64,
    ) -> Result<BeginResult, CoordinatorError> {
        if request.deadline_at_ms <= now_ms {
            return Err(CoordinatorError::Expired);
        }

        let mut state = self
            .inner
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;

        prune_expired(&mut state, now_ms);

        if let Some(cached) = state.completed.get(&request.request_id) {
            if cached.request != request {
                return Err(CoordinatorError::ConflictingRequestId);
            }
            return Ok(BeginResult::Cached(cached.response.clone()));
        }

        if let Some(existing) = state.in_flight.get(&request.request_id) {
            if existing.request != request {
                return Err(CoordinatorError::ConflictingRequestId);
            }
            if existing.sender.receiver_count() >= MAX_WAITERS_PER_FEDERATED_REQUEST {
                return Err(CoordinatorError::WaiterCapacityExceeded);
            }

            return Ok(BeginResult::Waiter(ResolveWaiter {
                receiver: existing.sender.subscribe(),
                deadline_at_ms: request.deadline_at_ms,
            }));
        }

        if state.in_flight.len() >= MAX_IN_FLIGHT_FEDERATED_REQUESTS {
            return Err(CoordinatorError::CapacityExceeded);
        }

        let (sender, _initial_receiver) = watch::channel(None);
        state.in_flight.insert(
            request.request_id,
            InFlight {
                request: request.clone(),
                sender,
            },
        );

        Ok(BeginResult::Leader(ResolveLease {
            coordinator: self.clone(),
            request,
            completed: false,
        }))
    }

    /// Apply a token-bucket limit to one authenticated inbound peer.
    ///
    /// The bucket map is bounded and idle entries expire, preventing peer IDs
    /// from creating unbounded rate-limit state. A false result means the
    /// caller should reject this request without starting federated work.
    pub fn allow_peer_request(&self, peer_id: &str, now_ms: i64) -> Result<bool, CoordinatorError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;

        state.peer_buckets.retain(|_, bucket| {
            now_ms.saturating_sub(bucket.updated_at_ms) <= PEER_RESOLVE_BUCKET_IDLE_TTL_MS
        });

        if !state.peer_buckets.contains_key(peer_id) {
            if state.peer_buckets.len() >= MAX_PEER_RESOLVE_BUCKETS {
                return Ok(false);
            }
            state.peer_buckets.insert(
                peer_id.to_string(),
                PeerTokenBucket {
                    tokens: PEER_RESOLVE_BURST_CAPACITY,
                    updated_at_ms: now_ms,
                },
            );
        }

        let bucket = state
            .peer_buckets
            .get_mut(peer_id)
            .expect("bucket inserted");
        let elapsed_ms = now_ms.saturating_sub(bucket.updated_at_ms).max(0);
        let refill = (elapsed_ms / PEER_RESOLVE_REFILL_INTERVAL_MS) as u32;
        bucket.tokens = bucket
            .tokens
            .saturating_add(refill)
            .min(PEER_RESOLVE_BURST_CAPACITY);
        if refill > 0 {
            bucket.updated_at_ms = bucket
                .updated_at_ms
                .saturating_add(i64::from(refill).saturating_mul(PEER_RESOLVE_REFILL_INTERVAL_MS));
        }

        if bucket.tokens == 0 {
            return Ok(false);
        }
        bucket.tokens -= 1;
        Ok(true)
    }

    pub fn in_flight_count(&self) -> Result<usize, CoordinatorError> {
        let state = self
            .inner
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        Ok(state.in_flight.len())
    }

    pub fn cached_count(&self) -> Result<usize, CoordinatorError> {
        let state = self
            .inner
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        Ok(state.completed.len())
    }

    /// Remove expired requests and cache entries. This is also called by begin.
    pub fn prune(&self, now_ms: i64) -> Result<(), CoordinatorError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;
        prune_expired(&mut state, now_ms);
        Ok(())
    }
}

impl ResolveLease {
    pub fn request(&self) -> &FederatedResolveRequest {
        &self.request
    }

    /// Complete the request, notify every waiter, and briefly cache the result.
    pub fn complete(
        mut self,
        response: FederatedResolveResponse,
        now_ms: i64,
    ) -> Result<(), CoordinatorError> {
        if response.request_id != self.request.request_id {
            return Err(CoordinatorError::ConflictingRequestId);
        }

        let response = Arc::new(response);
        let mut state = self
            .coordinator
            .inner
            .lock()
            .map_err(|_| CoordinatorError::LockPoisoned)?;

        prune_expired(&mut state, now_ms);

        let Some(in_flight) = state.in_flight.remove(&self.request.request_id) else {
            return Err(CoordinatorError::Expired);
        };

        if in_flight.request != self.request {
            return Err(CoordinatorError::ConflictingRequestId);
        }

        in_flight.sender.send_replace(Some(Ok(response.clone())));

        if self.request.deadline_at_ms > now_ms {
            let expires_at_ms = now_ms.saturating_add(COMPLETED_RESPONSE_CACHE_TTL_MS);
            state.completed.insert(
                self.request.request_id,
                CachedResponse {
                    request: self.request.clone(),
                    response,
                    expires_at_ms,
                },
            );
            state
                .completed_order
                .push_back((self.request.request_id, expires_at_ms));

            while state.completed.len() > MAX_CACHED_FEDERATED_RESPONSES {
                let Some((oldest_id, oldest_expiry)) = state.completed_order.pop_front() else {
                    break;
                };
                if state
                    .completed
                    .get(&oldest_id)
                    .is_some_and(|cached| cached.expires_at_ms == oldest_expiry)
                {
                    state.completed.remove(&oldest_id);
                }
            }
        }

        self.completed = true;
        Ok(())
    }
}

impl Drop for ResolveLease {
    fn drop(&mut self) {
        if self.completed {
            return;
        }

        if let Ok(mut state) = self.coordinator.inner.lock() {
            if let Some(in_flight) = state.in_flight.remove(&self.request.request_id) {
                if in_flight.request == self.request {
                    in_flight
                        .sender
                        .send_replace(Some(Err(WaitError::LeaderAbandoned)));
                }
            }
        }
    }
}

fn prune_expired(state: &mut State, now_ms: i64) {
    let expired_in_flight: Vec<Uuid> = state
        .in_flight
        .iter()
        .filter_map(|(id, entry)| (entry.request.deadline_at_ms <= now_ms).then_some(*id))
        .collect();

    for id in expired_in_flight {
        if let Some(entry) = state.in_flight.remove(&id) {
            entry.sender.send_replace(Some(Err(WaitError::Expired)));
        }
    }

    state
        .completed
        .retain(|_, cached| cached.expires_at_ms > now_ms);

    state.completed_order.retain(|(id, expires_at_ms)| {
        state
            .completed
            .get(id)
            .is_some_and(|cached| cached.expires_at_ms == *expires_at_ms)
    });
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_core::federated_resolution::FEDERATED_RESOLVE_PROTOCOL_VERSION;

    fn request(now_ms: i64) -> FederatedResolveRequest {
        FederatedResolveRequest::new("weather.lookup".into(), "node-a".into(), now_ms, 10).unwrap()
    }

    fn response(request: &FederatedResolveRequest) -> FederatedResolveResponse {
        FederatedResolveResponse {
            protocol_version: FEDERATED_RESOLVE_PROTOCOL_VERSION,
            request_id: request.request_id,
            responder_id: "node-a".into(),
            response_path: vec!["node-a".into()],
            routes: Vec::new(),
            partial: false,
            neighbour_errors: Vec::new(),
        }
    }

    #[tokio::test]
    async fn identical_requests_share_one_execution_and_response() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let request = request(now_ms);

        let leader = match coordinator.begin(request.clone(), now_ms).unwrap() {
            BeginResult::Leader(lease) => lease,
            _ => panic!("first request must become leader"),
        };
        let waiter = match coordinator.begin(request.clone(), now_ms + 1).unwrap() {
            BeginResult::Waiter(waiter) => waiter,
            _ => panic!("duplicate must become waiter"),
        };

        assert_eq!(coordinator.in_flight_count().unwrap(), 1);
        leader.complete(response(&request), unix_now_ms()).unwrap();

        let result = waiter.wait().await.unwrap();
        assert_eq!(result.request_id, request.request_id);
        assert_eq!(coordinator.in_flight_count().unwrap(), 0);
        assert_eq!(coordinator.cached_count().unwrap(), 1);
    }

    #[test]
    fn conflicting_request_id_reuse_is_rejected() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let original = request(now_ms);

        let _lease = match coordinator.begin(original.clone(), now_ms).unwrap() {
            BeginResult::Leader(lease) => lease,
            _ => panic!("expected leader"),
        };

        let mut conflicting = original;
        conflicting.service_name = "payments.transfer".into();

        assert_eq!(
            coordinator.begin(conflicting, now_ms + 1).err(),
            Some(CoordinatorError::ConflictingRequestId)
        );
    }

    #[tokio::test]
    async fn dropping_leader_releases_capacity_and_notifies_waiter() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let request = request(now_ms);

        let leader = match coordinator.begin(request.clone(), now_ms).unwrap() {
            BeginResult::Leader(lease) => lease,
            _ => panic!("expected leader"),
        };
        let waiter = match coordinator.begin(request, now_ms + 1).unwrap() {
            BeginResult::Waiter(waiter) => waiter,
            _ => panic!("expected waiter"),
        };

        drop(leader);

        assert_eq!(coordinator.in_flight_count().unwrap(), 0);
        assert!(matches!(
            waiter.wait().await,
            Err(WaitError::LeaderAbandoned)
        ));
    }

    #[test]
    fn completed_response_is_returned_from_cache() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let request = request(now_ms);

        let lease = match coordinator.begin(request.clone(), now_ms).unwrap() {
            BeginResult::Leader(lease) => lease,
            _ => panic!("expected leader"),
        };
        lease.complete(response(&request), unix_now_ms()).unwrap();

        match coordinator.begin(request.clone(), unix_now_ms()).unwrap() {
            BeginResult::Cached(cached) => {
                assert_eq!(cached.request_id, request.request_id);
            }
            _ => panic!("expected cached response"),
        }
    }

    #[test]
    fn expired_requests_are_rejected() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let request = request(now_ms);

        assert_eq!(
            coordinator
                .begin(request.clone(), request.deadline_at_ms)
                .err(),
            Some(CoordinatorError::Expired)
        );
    }

    #[tokio::test]
    async fn expired_in_flight_requests_are_pruned_and_waiters_notified() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let request = request(now_ms);

        let _leader = match coordinator.begin(request.clone(), now_ms).unwrap() {
            BeginResult::Leader(lease) => lease,
            _ => panic!("expected leader"),
        };
        let waiter = match coordinator.begin(request.clone(), now_ms + 1).unwrap() {
            BeginResult::Waiter(waiter) => waiter,
            _ => panic!("expected waiter"),
        };

        coordinator.prune(request.deadline_at_ms).unwrap();

        assert_eq!(coordinator.in_flight_count().unwrap(), 0);
        assert!(matches!(waiter.wait().await, Err(WaitError::Expired)));
    }

    #[test]
    fn in_flight_capacity_is_bounded() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let mut leases = Vec::new();

        for _ in 0..MAX_IN_FLIGHT_FEDERATED_REQUESTS {
            let request = request(now_ms);
            match coordinator.begin(request, now_ms).unwrap() {
                BeginResult::Leader(lease) => leases.push(lease),
                _ => panic!("expected leader"),
            }
        }

        assert_eq!(
            coordinator.begin(request(now_ms), now_ms).err(),
            Some(CoordinatorError::CapacityExceeded)
        );
        assert_eq!(
            coordinator.in_flight_count().unwrap(),
            MAX_IN_FLIGHT_FEDERATED_REQUESTS
        );
    }

    #[test]
    fn waiter_count_is_bounded() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let request = request(now_ms);

        let _leader = match coordinator.begin(request.clone(), now_ms).unwrap() {
            BeginResult::Leader(lease) => lease,
            _ => panic!("expected leader"),
        };

        let mut waiters = Vec::new();
        for _ in 0..MAX_WAITERS_PER_FEDERATED_REQUEST {
            match coordinator.begin(request.clone(), now_ms + 1).unwrap() {
                BeginResult::Waiter(waiter) => waiters.push(waiter),
                _ => panic!("expected waiter"),
            }
        }

        assert_eq!(
            coordinator.begin(request, now_ms + 2).err(),
            Some(CoordinatorError::WaiterCapacityExceeded)
        );
        assert_eq!(waiters.len(), MAX_WAITERS_PER_FEDERATED_REQUEST);
    }

    #[test]
    fn peer_rate_limit_allows_burst_then_refills_at_one_per_second() {
        let coordinator = FederatedResolveCoordinator::new();
        let start = 10_000;

        for _ in 0..PEER_RESOLVE_BURST_CAPACITY {
            assert!(coordinator.allow_peer_request("peer-a", start).unwrap());
        }
        assert!(!coordinator.allow_peer_request("peer-a", start).unwrap());
        assert!(
            coordinator
                .allow_peer_request("peer-a", start + PEER_RESOLVE_REFILL_INTERVAL_MS)
                .unwrap()
        );
        assert!(
            !coordinator
                .allow_peer_request("peer-a", start + PEER_RESOLVE_REFILL_INTERVAL_MS)
                .unwrap()
        );
    }

    #[test]
    fn peer_rate_limits_are_isolated_and_idle_buckets_expire() {
        let coordinator = FederatedResolveCoordinator::new();
        let start = 20_000;

        for _ in 0..PEER_RESOLVE_BURST_CAPACITY {
            assert!(coordinator.allow_peer_request("peer-a", start).unwrap());
        }
        assert!(!coordinator.allow_peer_request("peer-a", start).unwrap());
        assert!(coordinator.allow_peer_request("peer-b", start).unwrap());

        let later = start + PEER_RESOLVE_BUCKET_IDLE_TTL_MS + 1;
        assert!(coordinator.allow_peer_request("peer-c", later).unwrap());
        assert_eq!(coordinator.inner.lock().unwrap().peer_buckets.len(), 1);
    }

    #[test]
    fn peer_rate_limit_bucket_count_is_bounded() {
        let coordinator = FederatedResolveCoordinator::new();
        for index in 0..MAX_PEER_RESOLVE_BUCKETS {
            assert!(
                coordinator
                    .allow_peer_request(&format!("peer-{index}"), 30_000)
                    .unwrap()
            );
        }
        assert!(
            !coordinator
                .allow_peer_request("one-too-many", 30_000)
                .unwrap()
        );
    }

    #[test]
    fn completed_cache_expires_and_is_pruned() {
        let coordinator = FederatedResolveCoordinator::new();
        let now_ms = unix_now_ms();
        let request = request(now_ms);

        let lease = match coordinator.begin(request.clone(), now_ms).unwrap() {
            BeginResult::Leader(lease) => lease,
            _ => panic!("expected leader"),
        };
        lease.complete(response(&request), now_ms + 1).unwrap();

        coordinator
            .prune(now_ms + COMPLETED_RESPONSE_CACHE_TTL_MS + 2)
            .unwrap();

        assert_eq!(coordinator.cached_count().unwrap(), 0);
    }
}
