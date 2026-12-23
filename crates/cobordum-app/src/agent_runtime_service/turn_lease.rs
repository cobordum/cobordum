//! A lease belongs to the turn future. Renewal is polled alongside the turn,
//! so aborting a worker or dropping a timed-out request also stops renewal.
use super::*;
use cobordum_ports::storage::ResourceWritePort;

/// A queued claim is still private until its sanitized event commits.
/// An owned launch or factory prompt has already committed its own claim.
pub(super) struct TurnInput {
    pub(super) record: AgentInputRecord,
    pub(super) tx: Option<Box<dyn ResourceWritePort>>,
}

#[derive(Clone, Copy)]
pub(super) struct TurnOwner {
    pub(super) turn_id: PublicId,
    pub(super) lock_id: Uuid,
}

pub(super) struct Cancellation {
    lock_id: Uuid,
    pub(super) tx: watch::Sender<bool>,
}

const LEASE: Duration = Duration::from_secs(DEFAULT_LEASE_DURATION_SECONDS.unsigned_abs());

struct TurnLease {
    service: AgentRuntimeService,
    agent_id: PublicId,
    lock_id: Uuid,
    /// Taken before the request, so we never outlive the stored expiry.
    acquired: tokio::time::Instant,
    released: bool,
}

/// Renew at a third of the lifetime. A failed or stalled request says nothing
/// about ownership, so retry it until the last confirmed lease runs out. A
/// refusal is definitive. Returns the reason the lease can no longer be held.
async fn renew_until_lost<F>(
    lifetime: Duration,
    acquired: tokio::time::Instant,
    renew: impl Fn() -> F,
) -> DomainError
where
    F: Future<Output = DomainResult<bool>>,
{
    let mut expires = acquired + lifetime;
    let mut delay = lifetime / 3;
    loop {
        tokio::time::sleep(delay).await;
        let requested = tokio::time::Instant::now();
        let limit = expires.min(requested + lifetime / 9);
        let error = match tokio::time::timeout_at(limit, renew()).await {
            Ok(Ok(true)) => {
                expires = requested + lifetime;
                delay = lifetime / 3;
                continue;
            }
            Ok(Ok(false)) => {
                return DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "runtime lease was canceled or expired",
                );
            }
            Ok(Err(error)) => error,
            Err(_) => DomainError::new(
                ErrorCode::ServiceUnavailable,
                "runtime lease renewal timed out",
            ),
        };
        let left = expires.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return error;
        }
        tracing::warn!(%error, remaining_ms = left.as_millis(), "retrying runtime lease renewal");
        delay = left.min(lifetime / 18);
    }
}

impl TurnLease {
    /// Returns `None` while another worker owns the agent.
    async fn acquire(
        service: &AgentRuntimeService,
        agent_id: PublicId,
        worker_id: &str,
    ) -> DomainResult<Option<(Self, watch::Receiver<bool>)>> {
        let acquired = tokio::time::Instant::now();
        let Some(lock_id) = service
            .deps
            .events
            .try_acquire_runtime_lock(agent_id, worker_id, DEFAULT_LEASE_DURATION_SECONDS)
            .await?
        else {
            return Ok(None);
        };
        let lease = Self {
            service: service.clone(),
            agent_id,
            lock_id,
            acquired,
            released: false,
        };
        let (tx, rx) = watch::channel(false);
        service
            .cancel_signals
            .lock()
            .await
            .insert(agent_id, Cancellation { lock_id, tx });
        Ok(Some((lease, rx)))
    }

    async fn renew_until_lost(&self) -> DomainError {
        renew_until_lost(LEASE, self.acquired, || {
            self.service.deps.events.renew_runtime_lock(
                self.agent_id,
                self.lock_id,
                DEFAULT_LEASE_DURATION_SECONDS,
            )
        })
        .await
    }

    /// The turn has already committed its outcome. A failed release must not
    /// replace it. Dropping the unreleased lease retries the cleanup.
    async fn release(mut self) {
        match self
            .service
            .release_lease(self.agent_id, self.lock_id, false)
            .await
        {
            Ok(()) => self.released = true,
            Err(error) => {
                tracing::warn!(agent_id=%self.agent_id, %error, "could not release turn lease");
            }
        }
    }
}

impl Drop for TurnLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let service = self.service.clone();
        let agent_id = self.agent_id;
        let lock_id = self.lock_id;
        // A stopped Tokio runtime cannot run cleanup. The lease still expires
        // because there is no detached task capable of renewing it.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(error) = service.release_lease(agent_id, lock_id, true).await {
                    tracing::warn!(%agent_id, %error, "could not release interrupted turn lease");
                }
            });
        }
    }
}

fn busy() -> DomainError {
    DomainError::conflict("agent is currently locked by another worker")
}

/// Nobody saw how this turn ended. Its worker stopped or lost the lease.
fn interrupted_turn() -> DomainError {
    DomainError::new(
        ErrorCode::ServiceUnavailable,
        "the turn was interrupted before it finished",
    )
}

impl AgentRuntimeService {
    async fn release_lease(
        &self,
        agent_id: PublicId,
        lock_id: Uuid,
        interrupted: bool,
    ) -> DomainResult<()> {
        {
            let mut signals = self.cancel_signals.lock().await;
            if signals
                .get(&agent_id)
                .is_some_and(|entry| entry.lock_id == lock_id)
            {
                signals.remove(&agent_id);
            }
        }
        if interrupted
            && matches!(
                self.deps.events.owns_runtime_lock(agent_id, lock_id).await,
                Ok(true)
            )
            && let Ok(agent) = self.get_agent_internal(agent_id).await
            && agent.activity_state == AgentActivityState::Running
            && let Err(error) = self
                .close_failed_turn(&agent, lock_id, Some(&interrupted_turn()))
                .await
        {
            tracing::warn!(%agent_id, %error, "could not close interrupted turn");
        }
        self.deps
            .events
            .release_runtime_lock(agent_id, lock_id)
            .await
    }

    pub async fn handle_cancel_signal_for_lock(
        &self,
        agent_id: PublicId,
        runtime_lock_id: Option<Uuid>,
    ) {
        let signals = self.cancel_signals.lock().await;
        if let Some(entry) = signals.get(&agent_id)
            && runtime_lock_id.is_none_or(|id| id == entry.lock_id)
        {
            let _ = entry.tx.send(true);
        }
    }

    pub async fn handle_cancel_signal(&self, agent_id: PublicId) {
        self.handle_cancel_signal_for_lock(agent_id, None).await;
    }

    pub(super) async fn request_turn_cancel(
        &self,
        agent: &AgentRecord,
        discard_queue: bool,
    ) -> DomainResult<bool> {
        let agent_id = agent.id;
        let canceled = if discard_queue {
            self.deps
                .events
                .request_cancel_runtime_lock(agent_id)
                .await?
        } else {
            self.deps
                .events
                .request_cancel_runtime_lock_if_turn(agent_id, agent.turn_counter)
                .await?
        };
        let Some(lock_id) = canceled else {
            return Ok(false);
        };
        self.handle_cancel_signal_for_lock(agent_id, Some(lock_id))
            .await;
        let _ = self
            .deps
            .event_bus
            .publish_control(WorkerControlSignal::CancelAgent {
                agent_id,
                runtime_lock_id: Some(lock_id),
            })
            .await;
        Ok(true)
    }

    /// Close a turn whose worker died. An agent row can stay unchanged during a
    /// long healthy turn, so only holding the lease proves it has no owner.
    pub(crate) async fn close_abandoned_turn(&self, agent_id: PublicId) -> DomainResult<bool> {
        let Some((lease, _)) = TurnLease::acquire(self, agent_id, "maintenance").await? else {
            return Ok(false);
        };
        let agent = self.get_agent_internal(agent_id).await?;
        let abandoned = agent.state == AgentState::Active
            && agent.activity_state == AgentActivityState::Running;
        if abandoned {
            self.close_failed_turn(&agent, lease.lock_id, Some(&interrupted_turn()))
                .await?;
        }
        lease.release().await;
        // Input queued behind the dead turn needs no further message to run.
        if abandoned && let Some(input) = self.next_runnable_input(agent_id).await? {
            self.dispatch_async(input).await;
        }
        Ok(abandoned)
    }

    /// Synchronous execution and background workers share admission and drainage.
    /// Boxing breaks the recursion through asynchronous tool dispatch.
    pub fn run_agent_turn(
        &self,
        agent_id: PublicId,
        opening_input: AgentInputRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = DomainResult<TurnRunSummary>> + Send + '_>,
    > {
        Box::pin(async move {
            self.execute_turn(agent_id, opening_input, true, None)
                .await?
                .ok_or_else(busy)
        })
    }

    /// Finish an admitted turn during shutdown, leaving the next queue
    /// entry for another worker. A stop request never cancels the caller's
    /// model invocation or publishes a cancellation on the agent.
    pub async fn run_worker_turn(
        &self,
        agent_id: PublicId,
        input: AgentInputRecord,
        shutdown: &watch::Receiver<bool>,
    ) -> DomainResult<TurnRunSummary> {
        self.execute_turn(agent_id, input, true, Some(shutdown))
            .await?
            .ok_or_else(busy)
    }

    pub(crate) async fn run_inline_turn(
        &self,
        agent_id: PublicId,
        input: AgentInputRecord,
    ) -> DomainResult<TurnRunSummary> {
        self.try_inline_turn(agent_id, input)
            .await?
            .ok_or_else(busy)
    }

    /// Returns `None` if another worker owns the agent. Nothing was consumed
    /// and the stored input remains queued behind that worker's turn.
    pub(super) async fn try_inline_turn(
        &self,
        agent_id: PublicId,
        input: AgentInputRecord,
    ) -> DomainResult<Option<TurnRunSummary>> {
        // A synchronous API request may execute its own input, but queued
        // follow-up work remains the responsibility of the worker role.
        self.execute_turn(agent_id, input, !self.deps.config.queue_only_async, None)
            .await
    }

    async fn execute_turn(
        &self,
        agent_id: PublicId,
        opening_input: AgentInputRecord,
        drain: bool,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> DomainResult<Option<TurnRunSummary>> {
        let worker_id = format!("worker-{}", self.deps.ids.next_uuid());
        let mut next = opening_input;
        let mut first_result = None;
        // A cancellation names a lease generation. Never reuse that
        // generation for a subsequent input, even when draining the queue.
        // Re-read the head after release to cover overlapping insertions.
        let mut stale_claims = 0;
        loop {
            if shutdown.is_some_and(|stop| *stop.borrow()) {
                return first_result
                    .unwrap_or_else(|| Err(DomainError::conflict("worker is stopping")))
                    .map(Some);
            }
            let (lease, mut cancel) = match TurnLease::acquire(self, agent_id, &worker_id).await {
                Ok(Some(lease)) => lease,
                Ok(None) if first_result.is_none() => return Ok(None),
                Err(error) if first_result.is_none() => return Err(error),
                _ => break,
            };
            let current = next.id;
            let result = tokio::select! {
                biased;
                error = lease.renew_until_lost() => return Err(error),
                result = self.run_agent_turn_locked(agent_id, next, Instant::now(), lease.lock_id, &mut cancel) => result,
            };
            if let Err(err) = &result
                && first_result.is_some()
                && err.code != ErrorCode::StateTransitionConflict
            {
                tracing::error!(%agent_id, error = %err, "queued turn failed");
            }
            first_result.get_or_insert(result);
            lease.release().await;
            if !drain || shutdown.is_some_and(|stop| *stop.borrow()) {
                break;
            }
            let Ok(Some(input)) = self.next_runnable_input(agent_id).await else {
                break;
            };
            if current == input.id {
                stale_claims += 1;
                if stale_claims >= 8 {
                    tracing::warn!(%agent_id, input_id = %current, "queue head repeatedly unavailable");
                    break;
                }
            } else {
                stale_claims = 0;
            }
            next = input;
        }
        first_result
            .unwrap_or_else(|| Err(DomainError::internal("opening execution was skipped")))
            .map(Some)
    }

    async fn run_agent_turn_locked(
        &self,
        agent_id: PublicId,
        input: AgentInputRecord,
        start: Instant,
        lock_id: Uuid,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<TurnRunSummary> {
        // A fresh lease cannot overlap a live predecessor. Finish an
        // interrupted Running turn before admitting a new message, so its
        // abandoned proposals cannot strand the next pause. A continuation
        // belongs to a Waiting turn and must preserve its resolved controls.
        if input.input_kind != AgentInputKind::InteractionResponse {
            let previous = self.get_agent_internal(agent_id).await?;
            if previous.state == AgentState::Active
                && previous.activity_state == AgentActivityState::Running
            {
                self.close_failed_turn(&previous, lock_id, Some(&interrupted_turn()))
                    .await?;
            }
        }
        let (agent, opening_input) = self
            .claim_turn_input(agent_id, &input, None, cancel_rx)
            .await?;
        self.run_claimed_turn(agent, opening_input, start, lock_id, cancel_rx)
            .await
    }

    /// An orchestrator needs the result of its own prompt. Acquire the lease
    /// before admitting that prompt so no worker can race to take it. The
    /// admission future commits Running and the already-resolved input together.
    pub(super) async fn run_owned_turn<F>(
        &self,
        agent_id: PublicId,
        admission: impl FnOnce(Uuid) -> F + Send,
    ) -> DomainResult<(AgentInputRecord, TurnRunSummary)>
    where
        F: Future<Output = DomainResult<(AgentRecord, AgentInputRecord)>> + Send,
    {
        let owner = format!("inline-{}", self.deps.ids.next_uuid());
        let (lease, mut cancel) = TurnLease::acquire(self, agent_id, &owner)
            .await?
            .ok_or_else(busy)?;
        let result = tokio::select! {
            biased;
            error = lease.renew_until_lost() => return Err(error),
            result = async {
                let (agent, input) = admission(lease.lock_id).await?;
                let claimed = TurnInput { record: input.clone(), tx: None };
                let summary = self.run_claimed_turn(agent, claimed, Instant::now(), lease.lock_id, &mut cancel).await?;
                Ok((input, summary))
            } => result,
        };
        lease.release().await;
        // A message may have arrived during our turn. The ordinary worker
        // handles follow-ups, keeping their results separate from this one.
        if !self.deps.config.queue_only_async
            && let Ok(Some(input)) = self.next_runnable_input(agent_id).await
        {
            self.dispatch_async(input).await;
        }
        result
    }

    async fn run_claimed_turn(
        &self,
        mut agent: AgentRecord,
        opening_input: TurnInput,
        start: Instant,
        lock_id: Uuid,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> DomainResult<TurnRunSummary> {
        // Keep the full tool/model state machine off the stack of every
        // lease owner and enclosing factory scope.
        let result = Box::pin(self.run_agent_turn_body(
            &mut agent,
            opening_input,
            start,
            lock_id,
            cancel_rx,
        ))
        .await;
        let canceled = *cancel_rx.borrow();
        let failure = result.as_ref().err().filter(|_| !canceled);
        if (result.is_err() || canceled)
            && let Err(error) = self.close_failed_turn(&agent, lock_id, failure).await
        {
            tracing::warn!(agent_id=%agent.id, %error, "could not close failed turn");
        }
        result
    }

    pub(super) fn begin_turn(&self, agent: &mut AgentRecord) -> DomainResult<()> {
        agent.turn_counter = cobordum_domain::events::next_agent_sequence(agent.turn_counter)?;
        agent.activity_state = AgentActivityState::Running;
        agent.last_turn_failure = None;
        agent.updated_at = self.deps.clock.now();
        Ok(())
    }

    pub(super) async fn lock_running_turn(
        tx: &mut dyn ResourceWritePort,
        agent: &AgentRecord,
    ) -> DomainResult<(StoredResource, AgentRecord)> {
        let conflict = || {
            DomainError::new(
                ErrorCode::StateTransitionConflict,
                "turn is no longer active",
            )
        };
        let prior = tx
            .lock(KIND_AGENT, &agent.id.encode())
            .await?
            .ok_or_else(conflict)?;
        let current: AgentRecord = configuration::decode(&prior)?;
        if current.id != agent.id
            || current.org_id != agent.org_id
            || current.project_id != agent.project_id
            || current.state != AgentState::Active
            || current.activity_state != AgentActivityState::Running
            || current.turn_counter != agent.turn_counter
        {
            return Err(conflict());
        }

        Ok((prior, current))
    }

    pub(super) async fn require_active_lease(
        tx: &mut dyn ResourceWritePort,
        agent_id: PublicId,
        lock_id: Uuid,
    ) -> DomainResult<()> {
        if tx.lock_runtime_lease(agent_id, lock_id).await? != RuntimeLeaseStatus::Active {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "runtime lease was canceled or replaced",
            ));
        }
        Ok(())
    }

    /// Keep a queued claim private until admission checks the generation and
    /// stages any taint increase, trace and input event in this transaction.
    /// A pause, archive or delivery-mode edit invalidates the prepared claim.
    pub(super) async fn claim_turn_input(
        &self,
        agent_id: PublicId,
        input: &AgentInputRecord,
        steering_turn: Option<i64>,
        cancel: &watch::Receiver<bool>,
    ) -> DomainResult<(AgentRecord, TurnInput)> {
        let lock = self.get_input_lock(agent_id).await;
        let _guard = lock.lock().await;
        let mode = match input.delivery_mode {
            AgentInputDeliveryMode::Immediate => "immediate",
            AgentInputDeliveryMode::Steering => "steering",
            AgentInputDeliveryMode::Queued => "queued",
        };
        let (prior, mut agent) = self.agent_snapshot(agent_id).await?;
        if agent.state != AgentState::Active || *cancel.borrow() {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "turn was canceled or archived",
            ));
        }
        let next = if let Some(expected) = steering_turn {
            if agent.turn_counter != expected
                || agent.activity_state != AgentActivityState::Running
                || input.delivery_mode != AgentInputDeliveryMode::Steering
            {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "steering input requires the same running turn",
                ));
            }
            prior.clone()
        } else {
            let waiting = agent.activity_state == AgentActivityState::WaitingOnInteraction;
            if waiting != (input.input_kind == AgentInputKind::InteractionResponse)
                || (waiting && self.has_pending_controls(&agent).await?)
            {
                return Err(DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "input cannot run in the current pause state",
                ));
            }
            self.begin_turn(&mut agent)?;
            let mut next = Self::agent_resource(&agent)?;
            next.created_at = prior.created_at;
            next
        };
        let mut tx = self.deps.resources.begin_resource_write().await?;
        let row = tx
            .stage_input_claim(
                &input.id.encode(),
                &agent.id.encode(),
                self.deps.clock.now(),
                Some(mode),
                Some((prior, next)),
            )
            .await?
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::StateTransitionConflict,
                    "input is no longer available for execution",
                )
            })?;
        let claimed: AgentInputRecord = serde_json::from_value(row.payload)
            .map_err(|e| DomainError::internal(e.to_string()))?;
        if claimed.id != input.id
            || claimed.agent_id != agent.id
            || claimed.project_id != agent.project_id
            || claimed.org_id != agent.org_id
            || claimed.input_kind != input.input_kind
        {
            return Err(DomainError::new(
                ErrorCode::StateTransitionConflict,
                "input no longer belongs to this agent",
            ));
        }
        Ok((
            agent,
            TurnInput {
                record: claimed,
                tx: Some(tx),
            },
        ))
    }

    /// Workers may encounter a queued message before its prerequisite continuation.
    /// Select the eligible row from the agent's own queue, independent of scan order.
    pub async fn next_runnable_input(
        &self,
        agent_id: PublicId,
    ) -> DomainResult<Option<AgentInputRecord>> {
        let agent = self.get_agent_internal(agent_id).await?;
        if agent.state != AgentState::Active {
            return Ok(None);
        }
        let waiting = agent.activity_state == AgentActivityState::WaitingOnInteraction;
        if waiting && self.has_pending_controls(&agent).await? {
            return Ok(None);
        }
        self.next_received_input_fifo(&agent).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Script = fn(usize) -> DomainResult<bool>;

    /// Returns the elapsed time and number of requests until ownership ended.
    async fn renewals(lifetime: Duration, script: Script) -> (DomainError, Duration, usize) {
        let calls = AtomicUsize::new(0);
        let start = tokio::time::Instant::now();
        let renew = || {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            async move { script(call) }
        };
        let error = tokio::time::timeout(lifetime * 10, renew_until_lost(lifetime, start, renew))
            .await
            .unwrap();
        (error, start.elapsed(), calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn renewal_errors_are_retried_until_the_confirmed_lease_expires() {
        let lifetime = Duration::from_millis(900);
        // Two transient failures, a success, then a definitive refusal.
        let (error, elapsed, calls) = renewals(lifetime, |call| match call {
            0 | 1 => Err(DomainError::internal("database is locked")),
            2 => Ok(true),
            _ => Ok(false),
        })
        .await;
        assert_eq!(error.code, ErrorCode::StateTransitionConflict);
        assert_eq!(calls, 4);
        assert!(elapsed >= lifetime * 2 / 3);

        let (error, elapsed, calls) = renewals(lifetime, |_| {
            Err(DomainError::internal("database is locked"))
        })
        .await;
        assert_eq!(error.message, "database is locked");
        assert!(elapsed >= lifetime, "gave up after {elapsed:?}");
        assert!(calls > 2);
    }

    #[tokio::test]
    async fn refusal_and_a_stalled_store_end_ownership_in_time() {
        let lifetime = Duration::from_millis(900);
        let (_, elapsed, calls) = renewals(lifetime, |_| Ok(false)).await;
        assert_eq!(calls, 1);
        assert!(elapsed < lifetime);

        let start = tokio::time::Instant::now();
        let error = tokio::time::timeout(
            lifetime * 10,
            renew_until_lost(lifetime, start, std::future::pending),
        )
        .await
        .unwrap();
        assert_eq!(error.code, ErrorCode::ServiceUnavailable);
        assert!(start.elapsed() >= lifetime);
    }
}
