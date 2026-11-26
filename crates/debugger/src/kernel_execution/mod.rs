use common::{DebugError, Result};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const RECOVERY_TIMEOUT: Duration = Duration::from_secs(15);
const WATCHDOG_POLL_INTERVAL: Duration = Duration::from_millis(25);
const INTERRUPT_RETRY_INTERVAL: Duration = Duration::from_millis(1500);

pub(super) fn consume_cancellation(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.swap(false, Ordering::SeqCst) {
        return Err(DebugError::Target {
            message: "execution cancelled".into(),
        });
    }
    Ok(())
}

struct Published {
    running: bool,
    generation: u64,
    interrupt_pending: bool,
    completion: Arc<Mutex<Option<Result<()>>>>,
    recovery: Arc<Mutex<Option<Result<()>>>>,
    status: Value,
    events: Vec<extensions::DebugEvent>,
    dropped: u64,
    requests: Vec<Weak<AtomicBool>>,
    active_request: Option<Weak<AtomicBool>>,
}

#[derive(Clone)]
struct StopTicket {
    generation: u64,
    completion: Arc<Mutex<Option<Result<()>>>>,
    recovery: Arc<Mutex<Option<Result<()>>>>,
}

pub(super) struct ExecutionRequest {
    shared: Arc<KernelExecution>,
    token: Arc<AtomicBool>,
}

impl ExecutionRequest {
    pub(super) fn token(&self) -> Arc<AtomicBool> {
        self.token.clone()
    }

    pub(super) fn complete(&self) {
        self.shared
            .published
            .lock()
            .unwrap()
            .requests
            .retain(|request| !request.ptr_eq(&Arc::downgrade(&self.token)));
    }
}

impl Drop for ExecutionRequest {
    fn drop(&mut self) {
        self.token.store(false, Ordering::SeqCst);
        self.complete();
    }
}

pub(super) struct ExecutionWatchdog {
    stop: mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ExecutionWatchdog {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) struct KernelExecution {
    published: Mutex<Published>,
    changed: Notify,
}

impl KernelExecution {
    pub(super) fn new() -> Self {
        Self {
            published: Mutex::new(Published {
                running: false,
                generation: 0,
                interrupt_pending: false,
                completion: Arc::new(Mutex::new(Some(Err(DebugError::NotAttached)))),
                recovery: Arc::new(Mutex::new(Some(Err(DebugError::NotAttached)))),
                status: json!({"state":"no_target","execution_status":7,"target_type":"kernel","instruction_pointer":null}),
                events: Vec::new(),
                dropped: 0,
                requests: Vec::new(),
                active_request: None,
            }),
            changed: Notify::new(),
        }
    }

    pub(super) fn require_stopped(&self) -> Result<()> {
        if self.published.lock().unwrap().running {
            return Err(DebugError::InvalidParameter {
                message: "command requires a stopped target".into(),
            });
        }
        Ok(())
    }

    pub(super) fn prepare(self: &Arc<Self>) -> ExecutionRequest {
        let token = Arc::new(AtomicBool::new(true));
        let mut state = self.published.lock().unwrap();
        state.requests.retain(|request| request.strong_count() != 0);
        state.requests.push(Arc::downgrade(&token));
        ExecutionRequest {
            shared: self.clone(),
            token,
        }
    }

    pub(super) fn watchdog(
        self: &Arc<Self>,
        request: Arc<AtomicBool>,
        deadline: Instant,
        cancelled: Arc<AtomicBool>,
        interrupt: impl Fn() -> Result<()> + Send + Sync + 'static,
    ) -> ExecutionWatchdog {
        let shared = self.clone();
        let interrupt = Arc::new(interrupt);
        let (stop, receive) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut recovery_deadline = None;
            loop {
                if !matches!(
                    receive.recv_timeout(WATCHDOG_POLL_INTERVAL),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    return;
                }
                let cancelled_request = !request.load(Ordering::SeqCst);
                if cancelled_request || Instant::now() >= deadline {
                    let limit =
                        *recovery_deadline.get_or_insert_with(|| Instant::now() + RECOVERY_TIMEOUT);
                    if Instant::now() >= limit {
                        return;
                    }
                    let signal = interrupt.clone();
                    if cancelled_request {
                        let _ = shared.request_stop_inner(
                            Some(&cancelled),
                            None,
                            Some(&request),
                            move || signal(),
                        );
                    } else {
                        let _ = shared.request_stop(move || signal());
                    }
                }
            }
        });
        ExecutionWatchdog {
            stop,
            thread: Some(thread),
        }
    }

    pub(super) fn start(
        &self,
        execution: u32,
        deadline: Option<Instant>,
        request: Option<&Arc<AtomicBool>>,
    ) -> Result<()> {
        let mut state = self.published.lock().unwrap();
        if request.is_some_and(|request| !request.load(Ordering::SeqCst)) {
            return Err(DebugError::Target {
                message: "execution cancelled".into(),
            });
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(DebugError::Timeout);
        }
        if !state.running {
            state.generation = state.generation.wrapping_add(1);
            state.interrupt_pending = false;
            state.completion = Arc::new(Mutex::new(None));
            state.recovery = Arc::new(Mutex::new(None));
            state.active_request = request.map(Arc::downgrade);
        }
        state.running = true;
        state.status["state"] = json!("running");
        state.status["execution_status"] = json!(execution);
        state.status["instruction_pointer"] = Value::Null;
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }

    pub(super) fn update_status(&self, status: Value) {
        let mut state = self.published.lock().unwrap();
        if state.status["state"] == "no_target" && status["state"] == "stopped" {
            *state.completion.lock().unwrap() = Some(Ok(()));
            *state.recovery.lock().unwrap() = Some(Ok(()));
        }
        state.status = status;
    }

    #[cfg(test)]
    pub(super) fn stop(&self, status: Value, result: Result<()>) {
        let _ = self.finish_inner(status, result, None);
    }

    pub(super) fn finish(
        &self,
        status: Value,
        result: Result<()>,
        cancelled: &AtomicBool,
    ) -> Result<()> {
        self.finish_inner(status, result, Some(cancelled))
    }

    fn finish_inner(
        &self,
        status: Value,
        result: Result<()>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<()> {
        let mut state = self.published.lock().unwrap();
        let confirmed_stop = result.is_ok()
            || (status["state"] == "stopped" && !status["instruction_pointer"].is_null());
        let stopped = confirmed_stop || status["state"] == "no_target";
        let recovery = match &result {
            Err(DebugError::Timeout) if confirmed_stop => Ok(()),
            Err(DebugError::Target { message })
                if confirmed_stop && message == "execution cancelled" =>
            {
                Ok(())
            }
            _ => result.clone(),
        };
        let result = if stopped {
            match cancelled.map(consume_cancellation) {
                Some(Err(error)) => Err(error),
                _ => result,
            }
        } else {
            result
        };
        if stopped {
            state.running = false;
            state.interrupt_pending = false;
        }
        state.status = status;
        *state.completion.lock().unwrap() = Some(result.clone());
        *state.recovery.lock().unwrap() = Some(recovery);
        drop(state);
        self.changed.notify_waiters();
        result
    }

    pub(super) fn status(&self) -> Value {
        self.published.lock().unwrap().status.clone()
    }

    pub(super) fn append_events(&self, events: Vec<extensions::DebugEvent>) {
        let mut state = self.published.lock().unwrap();
        for event in events {
            if state.events.len() < 4096 {
                state.events.push(event);
            } else {
                let count = match event {
                    extensions::DebugEvent::EventsDropped { count } => count,
                    _ => 1,
                };
                state.dropped = state.dropped.saturating_add(count);
            }
        }
    }

    pub(super) fn poll_events(&self) -> Vec<extensions::DebugEvent> {
        let mut state = self.published.lock().unwrap();
        let mut events = std::mem::take(&mut state.events);
        let count = std::mem::take(&mut state.dropped);
        if count != 0 {
            events.push(extensions::DebugEvent::EventsDropped { count });
        }
        events
    }

    pub(super) fn request_stop(
        self: &Arc<Self>,
        interrupt: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.request_stop_inner(None, None, None, interrupt)
    }

    pub(super) fn request_cancel(
        self: &Arc<Self>,
        cancelled: &AtomicBool,
        interrupt: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.request_stop_inner(Some(cancelled), None, None, interrupt)
    }

    fn request_stop_inner(
        self: &Arc<Self>,
        cancelled: Option<&AtomicBool>,
        generation: Option<u64>,
        active_request: Option<&Arc<AtomicBool>>,
        interrupt: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let mut state = self.published.lock().unwrap();
        if generation.is_some_and(|generation| generation != state.generation) {
            return Ok(());
        }
        if active_request.is_some_and(|request| {
            !state
                .active_request
                .as_ref()
                .is_some_and(|active| active.ptr_eq(&Arc::downgrade(request)))
        }) {
            return Ok(());
        }
        if cancelled.is_some() && active_request.is_none() {
            for request in state.requests.iter().filter_map(Weak::upgrade) {
                request.store(false, Ordering::SeqCst);
            }
        }
        if !state.running {
            return Ok(());
        }
        if let Some(cancelled) = cancelled {
            cancelled.store(true, Ordering::SeqCst);
        }
        if state.interrupt_pending {
            return Ok(());
        }
        interrupt()?;
        state.interrupt_pending = true;
        let generation = state.generation;
        let shared = self.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + RECOVERY_TIMEOUT;
            loop {
                std::thread::sleep(INTERRUPT_RETRY_INTERVAL);
                let mut state = shared.published.lock().unwrap();
                if !state.running || state.generation != generation || !state.interrupt_pending {
                    return;
                }
                if Instant::now() >= deadline {
                    state.interrupt_pending = false;
                    return;
                }
                if interrupt().is_err() {
                    state.interrupt_pending = false;
                    return;
                }
            }
        });
        Ok(())
    }

    fn ticket(&self) -> StopTicket {
        let state = self.published.lock().unwrap();
        StopTicket {
            generation: state.generation,
            completion: state.completion.clone(),
            recovery: state.recovery.clone(),
        }
    }

    async fn observe_ticket(&self, timeout: Duration, ticket: &StopTicket) -> Result<()> {
        self.observe_completion(timeout, &ticket.completion).await
    }

    async fn observe_completion(
        &self,
        timeout: Duration,
        completion: &Mutex<Option<Result<()>>>,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                if let Some(result) = &*completion.lock().unwrap() {
                    return result.clone();
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                if let Some(result) = &*completion.lock().unwrap() {
                    return result.clone();
                }
                return Err(DebugError::Timeout);
            }
        }
    }

    pub(super) async fn wait(
        self: &Arc<Self>,
        timeout_ms: u32,
        interrupt: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        if timeout_ms == 0 || timeout_ms > 60_000 {
            return Err(DebugError::InvalidParameter {
                message: "timeout_ms must be between 1 and 60000".into(),
            });
        }
        let ticket = self.ticket();
        match self
            .observe_ticket(Duration::from_millis(timeout_ms as u64), &ticket)
            .await
        {
            Err(DebugError::Timeout) => {
                self.recover_ticket(&ticket, interrupt).await?;
                Err(DebugError::Timeout)
            }
            result => result,
        }
    }

    pub(super) async fn recover(
        self: &Arc<Self>,
        interrupt: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.recover_ticket(&self.ticket(), interrupt).await
    }

    pub(super) async fn recover_request(
        self: &Arc<Self>,
        request: &Arc<AtomicBool>,
        interrupt: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let ticket = {
            let state = self.published.lock().unwrap();
            if !state
                .active_request
                .as_ref()
                .is_some_and(|active| active.ptr_eq(&Arc::downgrade(request)))
            {
                return Ok(());
            }
            StopTicket {
                generation: state.generation,
                completion: state.completion.clone(),
                recovery: state.recovery.clone(),
            }
        };
        self.recover_ticket(&ticket, interrupt).await
    }

    async fn recover_ticket(
        self: &Arc<Self>,
        ticket: &StopTicket,
        interrupt: impl Fn() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.request_stop_inner(None, Some(ticket.generation), None, interrupt)?;
        match self
            .observe_completion(RECOVERY_TIMEOUT, &ticket.recovery)
            .await
        {
            Err(DebugError::Timeout) => Err(DebugError::Target {
                message: if ticket.recovery.lock().unwrap().is_some() {
                    "interrupt recovery failed: engine timed out before confirming a stop".into()
                } else {
                    format!(
                        "interrupt recovery failed: target did not stop within {} milliseconds",
                        RECOVERY_TIMEOUT.as_millis()
                    )
                },
            }),
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn running() -> Arc<KernelExecution> {
        let state = Arc::new(KernelExecution::new());
        state.update_status(json!({"state":"stopped","instruction_pointer":"0x1234"}));
        state.start(1, None, None).unwrap();
        state
    }

    #[tokio::test]
    async fn late_waiter_observes_stop_and_next_run_does_not_reuse_it() {
        let state = running();
        assert!(state.status()["instruction_pointer"].is_null());
        state.stop(json!({"state":"stopped"}), Ok(()));
        state.wait(1, || panic!("already stopped")).await.unwrap();
        state.start(1, None, None).unwrap();
        assert!(matches!(
            state
                .observe_ticket(Duration::from_millis(5), &state.ticket())
                .await,
            Err(DebugError::Timeout)
        ));
        assert!(state.require_stopped().is_err());
    }

    #[tokio::test]
    async fn deadline_recovers_real_stop_and_returns_timeout() {
        let state = running();
        let stopped = state.clone();
        let (send, receive) = std::sync::mpsc::channel();
        let target = std::thread::spawn(move || {
            receive.recv().unwrap();
            stopped.stop(json!({"state":"stopped"}), Ok(()));
        });
        assert!(matches!(
            state
                .wait(5, move || {
                    let _ = send.send(());
                    Ok(())
                })
                .await,
            Err(DebugError::Timeout)
        ));
        target.join().unwrap();
        assert!(state.require_stopped().is_ok());
    }

    #[tokio::test]
    async fn retries_cover_interrupt_lost_before_wait_and_stop_before_next_run() {
        let state = running();
        let attempts = Arc::new(AtomicUsize::new(0));
        let signals = attempts.clone();
        let (send, receive) = std::sync::mpsc::channel();
        let stopped = state.clone();
        let target = std::thread::spawn(move || {
            receive.recv().unwrap();
            stopped.stop(json!({"state":"stopped"}), Ok(()));
        });
        state
            .recover(move || {
                if signals.fetch_add(1, Ordering::SeqCst) == 1 {
                    let _ = send.send(());
                }
                Ok(())
            })
            .await
            .unwrap();
        target.join().unwrap();
        state.start(1, None, None).unwrap();
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancellation_result_survives_until_next_execution() {
        let state = running();
        let cancelled = AtomicBool::new(false);
        state.request_cancel(&cancelled, || Ok(())).unwrap();
        assert!(cancelled.load(Ordering::SeqCst));
        let result = state.finish(json!({"state":"stopped"}), Ok(()), &cancelled);
        assert!(matches!(result, Err(DebugError::Target { .. })));
        assert!(!cancelled.load(Ordering::SeqCst));
        assert!(
            matches!(state.wait(10, || panic!("stopped")).await, Err(DebugError::Target { message }) if message == "execution cancelled")
        );
        state.start(1, None, None).unwrap();
        consume_cancellation(&cancelled).unwrap();
        state.stop(json!({"state":"stopped"}), Ok(()));
        state.wait(10, || panic!("stopped")).await.unwrap();
    }

    #[test]
    fn accepted_request_is_cancelled_before_execution_can_start() {
        let state = Arc::new(KernelExecution::new());
        let request = state.prepare();
        let token = request.token();
        let cancelled = AtomicBool::new(false);
        state
            .request_cancel(&cancelled, || panic!("target has not started"))
            .unwrap();
        assert!(
            matches!(state.start(1, None, Some(&token)), Err(DebugError::Target { message }) if message == "execution cancelled")
        );
        assert!(!cancelled.load(Ordering::SeqCst));
        drop(request);
        let next = state.prepare();
        state.start(1, None, Some(&next.token())).unwrap();
    }

    #[tokio::test]
    async fn engine_watchdog_recovers_a_dropped_execution_caller() {
        let state = Arc::new(KernelExecution::new());
        let request = state.prepare();
        let token = request.token();
        state.start(1, None, Some(&token)).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (send, receive) = mpsc::channel();
        let stopped = state.clone();
        let engine_cancelled = cancelled.clone();
        let engine = std::thread::spawn(move || {
            receive.recv_timeout(Duration::from_secs(1)).unwrap();
            let _ = stopped.finish(json!({"state":"stopped"}), Ok(()), &engine_cancelled);
        });
        let watchdog = state.watchdog(
            token,
            Instant::now() + Duration::from_secs(1),
            cancelled.clone(),
            move || {
                let _ = send.send(());
                Ok(())
            },
        );
        drop(request);
        assert!(
            matches!(state.observe_ticket(Duration::from_secs(1), &state.ticket()).await, Err(DebugError::Target { message }) if message == "execution cancelled")
        );
        engine.join().unwrap();
        drop(watchdog);
        assert!(!cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn engine_watchdog_owns_deadline_without_an_async_waiter() {
        let state = Arc::new(KernelExecution::new());
        let request = state.prepare();
        let token = request.token();
        state.start(1, None, Some(&token)).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (send, receive) = mpsc::channel();
        let stopped = state.clone();
        let engine = std::thread::spawn(move || {
            receive.recv_timeout(Duration::from_secs(1)).unwrap();
            stopped.stop(json!({"state":"stopped"}), Ok(()));
        });
        let watchdog = state.watchdog(
            token,
            Instant::now() + Duration::from_millis(5),
            cancelled.clone(),
            move || {
                let _ = send.send(());
                Ok(())
            },
        );
        engine.join().unwrap();
        drop(watchdog);
        assert!(state.require_stopped().is_ok());
        assert!(!cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn expired_waiter_recovery_cannot_interrupt_later_execution() {
        let state = running();
        let ticket = state.ticket();
        state.stop(json!({"state":"stopped"}), Ok(()));
        state.start(1, None, None).unwrap();
        state
            .recover_ticket(&ticket, || {
                panic!("old waiter cannot interrupt new execution")
            })
            .await
            .unwrap();
        assert!(state.require_stopped().is_err());
    }

    #[tokio::test]
    async fn expired_native_request_cannot_interrupt_later_execution() {
        let state = Arc::new(KernelExecution::new());
        let old = state.prepare();
        let token = old.token();
        state.start(1, None, Some(&token)).unwrap();
        state.stop(json!({"state":"stopped"}), Ok(()));
        state.start(1, None, None).unwrap();
        state
            .recover_request(&token, || {
                panic!("old native request cannot interrupt new execution")
            })
            .await
            .unwrap();
        assert!(state.require_stopped().is_err());
    }

    #[test]
    fn event_buffer_reports_loss_and_drains_once() {
        let state = KernelExecution::new();
        state.append_events(
            (0..4100)
                .map(|_| extensions::DebugEvent::EventsDropped { count: 2 })
                .collect(),
        );
        let events = state.poll_events();
        assert_eq!(events.len(), 4097);
        assert!(matches!(
            events.last(),
            Some(extensions::DebugEvent::EventsDropped { count: 8 })
        ));
        assert!(state.poll_events().is_empty());
    }

    #[test]
    fn cancelled_stopped_target_does_not_poison_next_execution() {
        let state = Arc::new(KernelExecution::new());
        let cancelled = AtomicBool::new(false);
        state
            .request_cancel(&cancelled, || {
                panic!("stopped target must not receive an interrupt")
            })
            .unwrap();
        assert!(!cancelled.load(Ordering::SeqCst));
        assert!(matches!(
            state.start(1, Some(Instant::now() - Duration::from_millis(1)), None),
            Err(DebugError::Timeout)
        ));
        assert!(state.require_stopped().is_ok());
    }

    #[tokio::test]
    async fn existing_waiter_retains_its_stop_when_target_resumes_immediately() {
        let state = running();
        let stopped = state.clone();
        let ticket = state.ticket();
        let observer = state.observe_ticket(Duration::from_millis(50), &ticket);
        tokio::pin!(observer);
        tokio::select! {
            biased;
            _ = &mut observer => panic!("target is running"),
            _ = tokio::task::yield_now() => {}
        }
        stopped.stop(
            json!({"state":"stopped","instruction_pointer":"0x1234"}),
            Err(DebugError::Target {
                message: "execution cancelled".into(),
            }),
        );
        stopped.start(1, None, None).unwrap();
        stopped.stop(json!({"state":"stopped"}), Ok(()));
        assert!(
            matches!(observer.await, Err(DebugError::Target { message }) if message == "execution cancelled")
        );
        state.wait(1, || panic!("already stopped")).await.unwrap();
    }
}
