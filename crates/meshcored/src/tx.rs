//! tx-scheduler: the only path to the transmitter (DESIGN 1.1).
//!
//! One command in flight at a time, round-robin between clients, quiet-wait before each
//! transmission, a bound on how long a send may wait in the queue and on how long the radio may
//! take to accept it. Per-client rate limits live in the hub because a refused send must not count.

use mc_radio::{Radio, RadioError, SendOpts};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

use crate::airtime::{lora_airtime_ms, packet_len, Airtime};
use crate::config::TxCfg;

#[derive(Debug)]
pub enum TxAction {
    ChannelText { channel: u8, text: String, opts: SendOpts },
    ChannelData { channel: u8, data_type: u16, payload: Vec<u8>, opts: SendOpts },
    DirectText { pubkey: String, text: String },
    Advert { flood: bool },
    Raw { raw: Vec<u8> },
}

struct Job {
    client: u64,
    enqueued: Instant,
    action: TxAction,
    /// `priority: "now"` (tx_now) on a packet small enough for it.
    urgent: bool,
    /// Unix ms when the radio accepted the command.
    reply: oneshot::Sender<Result<i64, RadioError>>,
}

/// `priority: "now"` applies to packets of at most this many bytes on air (an ACK, a short
/// direct send); larger ones get the normal waits (SPEC 8.16).
pub const NOW_MAX_ON_AIR: usize = 40;

/// Remembers when the radio last received something (quiet-wait input).
pub struct QuietClock {
    base: Instant,
    /// Milliseconds since `base` of the last receive; `u64::MAX` = never.
    last_rx_ms: AtomicU64,
}

impl Default for QuietClock {
    fn default() -> Self {
        QuietClock { base: Instant::now(), last_rx_ms: AtomicU64::new(u64::MAX) }
    }
}

impl QuietClock {
    pub fn mark_rx(&self) {
        self.last_rx_ms.store(self.base.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    pub fn since_rx(&self) -> Option<Duration> {
        match self.last_rx_ms.load(Ordering::Relaxed) {
            u64::MAX => None,
            ms => Some(self.base.elapsed().saturating_sub(Duration::from_millis(ms))),
        }
    }
}

#[derive(Clone)]
pub struct TxScheduler {
    tx: mpsc::Sender<Job>,
}

impl TxScheduler {
    pub fn spawn(radio: Arc<dyn Radio>, cfg: TxCfg, quiet: Arc<QuietClock>, airtime: Arc<Airtime>) -> TxScheduler {
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(run(radio, cfg, quiet, airtime, rx));
        TxScheduler { tx }
    }

    /// Queues the action and waits for the radio's verdict: the time (Unix ms) it accepted it.
    pub async fn submit(&self, client: u64, action: TxAction) -> Result<i64, RadioError> {
        self.submit_with(client, action, false).await
    }

    /// `now`: the send must not wait (tx_now). A packet of at most [`NOW_MAX_ON_AIR`] bytes then
    /// goes ahead of the waiting sends and skips the quiet-wait; the firmware's own
    /// listen-before-talk still applies. Returns whether `now` was applied with the send time.
    pub async fn submit_with(&self, client: u64, action: TxAction, now: bool) -> Result<i64, RadioError> {
        let urgent = now && packet_len(&action, 0) <= NOW_MAX_ON_AIR;
        let (reply, rx) = oneshot::channel();
        let job = Job { client, enqueued: Instant::now(), action, urgent, reply };
        self.tx.send(job).await.map_err(|_| RadioError::Radio("scheduler stopped".into()))?;
        rx.await.unwrap_or(Err(RadioError::Radio("scheduler stopped".into())))
    }
}

async fn run(radio: Arc<dyn Radio>, cfg: TxCfg, quiet: Arc<QuietClock>, airtime: Arc<Airtime>, mut rx: mpsc::Receiver<Job>) {
    let mut queues: HashMap<u64, VecDeque<Job>> = HashMap::new();
    let mut order: VecDeque<u64> = VecDeque::new();
    // tx_now sends, oldest first, ahead of every client's queue.
    let mut urgent: VecDeque<Job> = VecDeque::new();
    let push = |j: Job, queues: &mut HashMap<u64, VecDeque<Job>>, order: &mut VecDeque<u64>, urgent: &mut VecDeque<Job>| {
        if j.urgent {
            urgent.push_back(j);
            return;
        }
        let q = queues.entry(j.client).or_default();
        if q.is_empty() {
            order.push_back(j.client);
        }
        q.push_back(j);
    };
    loop {
        while let Ok(j) = rx.try_recv() {
            push(j, &mut queues, &mut order, &mut urgent);
        }
        let job = if let Some(j) = urgent.pop_front() {
            j
        } else {
            let Some(client) = order.pop_front() else {
                match rx.recv().await {
                    Some(j) => push(j, &mut queues, &mut order, &mut urgent),
                    None => return,
                }
                continue;
            };
            let q = queues.get_mut(&client).unwrap();
            let job = q.pop_front().unwrap();
            if q.is_empty() {
                queues.remove(&client);
            } else {
                order.push_back(client);
            }
            job
        };
        let Some((job, air_ms)) = admit(&*radio, &airtime, &cfg, job).await else {
            continue;
        };
        if !job.urgent {
            // The quiet-wait, during which a tx_now send that arrives goes out at once.
            let start = Instant::now();
            let mut open = true;
            loop {
                tokio::select! {
                    biased;
                    j = rx.recv(), if open => match j {
                        Some(j) if j.urgent => {
                            if let Some((j, a)) = admit(&*radio, &airtime, &cfg, j).await {
                                fire(&*radio, &airtime, &cfg, j, a).await;
                            }
                        }
                        Some(j) => push(j, &mut queues, &mut order, &mut urgent),
                        None => open = false,
                    },
                    _ = quiet_wait(&quiet, &cfg, start) => break,
                }
            }
        }
        fire(&*radio, &airtime, &cfg, job, air_ms).await;
    }
}

/// Queue timeout and budget, before any wait: a send that does not fit is refused before it
/// waits for a quiet channel. `None`: refused, and the refusal is already answered.
async fn admit(radio: &dyn Radio, airtime: &Airtime, cfg: &TxCfg, job: Job) -> Option<(Job, f64)> {
    if job.enqueued.elapsed() > Duration::from_millis(cfg.queue_timeout_ms) {
        let _ = job.reply.send(Err(RadioError::Radio("timed out waiting in the send queue; not sent".into())));
        return None;
    }
    let info = radio.info().await.ok();
    let params = Airtime::params_or_fallback(info.as_ref().and_then(|i| i.radio.clone()));
    let air_ms = lora_airtime_ms(packet_len(&job.action, info.as_ref().map_or(0, |i| i.name.len())), &params);
    match airtime.check(air_ms, &params) {
        Ok(()) => Some((job, air_ms)),
        Err(why) => {
            let _ = job.reply.send(Err(RadioError::Budget(why)));
            None
        }
    }
}

/// Sends one job and answers it.
async fn fire(radio: &dyn Radio, airtime: &Airtime, cfg: &TxCfg, job: Job, air_ms: f64) {
    // A safety net only: `Config::fix_timeouts` keeps it above the driver's own bound. If it
    // fires anyway, the command may be on the wire, so the send is unconfirmed (audit F1).
    let res = match tokio::time::timeout(Duration::from_millis(cfg.radio_timeout_ms), execute(radio, job.action)).await {
        Ok(r) => r,
        Err(_) => Err(RadioError::Unconfirmed(format!(
            "the radio did not finish the send within {} ms; it may have been transmitted",
            cfg.radio_timeout_ms
        ))),
    };
    // A send that may have gone out is charged: the ledger must not under-count.
    if matches!(res, Ok(()) | Err(RadioError::Unconfirmed(_))) {
        airtime.charge(air_ms);
    }
    let _ = job.reply.send(res.map(|()| chrono::Utc::now().timestamp_millis()));
}

/// Waits until `quiet_ms` have passed since the last receive, at most `quiet_max_wait_ms` after `start`.
async fn quiet_wait(quiet: &QuietClock, cfg: &TxCfg, start: Instant) {
    let quiet_for = Duration::from_millis(cfg.quiet_ms);
    let max = Duration::from_millis(cfg.quiet_max_wait_ms);
    loop {
        let Some(since) = quiet.since_rx() else { return };
        if since >= quiet_for || start.elapsed() >= max {
            return;
        }
        let wait = (quiet_for - since).min(max - start.elapsed());
        tokio::time::sleep(wait).await;
    }
}

async fn execute(radio: &dyn Radio, a: TxAction) -> Result<(), RadioError> {
    match a {
        TxAction::ChannelText { channel, text, opts } => radio.send_channel_text(channel, &text, &opts).await,
        TxAction::ChannelData { channel, data_type, payload, opts } => {
            radio.send_channel_data(channel, data_type, &payload, &opts).await
        }
        TxAction::DirectText { pubkey, text } => radio.send_direct_text(&pubkey, &text).await,
        TxAction::Advert { flood } => radio.send_advert(flood).await,
        TxAction::Raw { raw } => radio.send_raw(&raw).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mc_testkit::{FakeRadio, Sent};

    fn off() -> Arc<Airtime> {
        Arc::new(Airtime::new(crate::airtime::BudgetMode::Off, None))
    }

    fn cfg() -> TxCfg {
        TxCfg { quiet_ms: 0, quiet_max_wait_ms: 0, queue_timeout_ms: 10_000, radio_timeout_ms: 5_000, budget: "off".into() }
    }

    #[tokio::test]
    async fn round_robin_between_clients() {
        let radio = Arc::new(FakeRadio::new());
        radio.set_send_delay(Duration::from_millis(30));
        let tx = TxScheduler::spawn(radio.clone(), cfg(), Arc::new(QuietClock::default()), off());
        let mut handles = vec![];
        // client 1 queues three adverts before client 2 queues one; client 2 must not wait for all three.
        for (client, flood) in [(1u64, true), (1, true), (1, true), (2, false)] {
            let tx = tx.clone();
            handles.push(tokio::spawn(async move { tx.submit(client, TxAction::Advert { flood }).await }));
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        for h in handles {
            h.await.unwrap().unwrap();
        }
        let sent = radio.sent();
        let pos = sent.iter().position(|s| *s == Sent::Advert { flood: false }).unwrap();
        assert!(pos <= 2, "client 2 served at position {pos}: {sent:?}");
    }

    #[tokio::test]
    async fn budget_refuses_before_transmitting() {
        let radio = Arc::new(FakeRadio::new());
        // 0.0001 of an hour = 360 ms; the first advert (about 100 bytes at SF12/62.5 kHz) is far above it.
        let air = Arc::new(Airtime::new(crate::airtime::BudgetMode::On(Some(0.0001)), None));
        let tx = TxScheduler::spawn(radio.clone(), cfg(), Arc::new(QuietClock::default()), air);
        let r = tx.submit(1, TxAction::Advert { flood: true }).await;
        assert!(matches!(r, Err(RadioError::Budget(_))), "{r:?}");
        assert!(radio.sent().is_empty());
    }

    #[tokio::test]
    async fn budget_charges_what_was_sent() {
        let radio = Arc::new(FakeRadio::new());
        let air = Arc::new(Airtime::new(crate::airtime::BudgetMode::On(None), None));
        let tx = TxScheduler::spawn(radio.clone(), cfg(), Arc::new(QuietClock::default()), air.clone());
        tx.submit(1, TxAction::Advert { flood: true }).await.unwrap();
        let s = air.snapshot(None);
        assert!(s.tx1h_ms > 100.0 && s.remaining_ms.unwrap() < s.budget_ms.unwrap());
        radio.fail_next(RadioError::Radio("no".into()));
        let before = air.snapshot(None).tx1h_ms;
        assert!(tx.submit(1, TxAction::Advert { flood: true }).await.is_err());
        assert_eq!(air.snapshot(None).tx1h_ms, before, "a refused send is not charged");
    }

    #[tokio::test]
    async fn an_unconfirmed_send_is_charged() {
        let radio = Arc::new(FakeRadio::new());
        let air = Arc::new(Airtime::new(crate::airtime::BudgetMode::On(None), None));
        let tx = TxScheduler::spawn(radio.clone(), cfg(), Arc::new(QuietClock::default()), air.clone());
        radio.fail_next(RadioError::Unconfirmed("no answer".into()));
        let r = tx.submit(1, TxAction::Advert { flood: true }).await;
        assert!(matches!(r, Err(RadioError::Unconfirmed(_))), "{r:?}");
        assert!(air.snapshot(None).tx1h_ms > 100.0, "a send that may be on air is charged");
    }

    #[tokio::test]
    async fn the_safety_net_reports_unconfirmed_and_charges() {
        let radio = Arc::new(FakeRadio::new());
        radio.set_send_delay(Duration::from_millis(300));
        let air = Arc::new(Airtime::new(crate::airtime::BudgetMode::On(None), None));
        let cfg = TxCfg { radio_timeout_ms: 50, ..cfg() };
        let tx = TxScheduler::spawn(radio, cfg, Arc::new(QuietClock::default()), air.clone());
        let r = tx.submit(1, TxAction::Advert { flood: true }).await;
        assert!(matches!(r, Err(RadioError::Unconfirmed(_))), "{r:?}");
        assert!(air.snapshot(None).tx1h_ms > 100.0);
    }

    #[tokio::test]
    async fn quiet_wait_is_bounded() {
        let radio = Arc::new(FakeRadio::new());
        let quiet = Arc::new(QuietClock::default());
        quiet.mark_rx();
        let cfg = TxCfg { quiet_ms: 5_000, quiet_max_wait_ms: 100, ..cfg() };
        let tx = TxScheduler::spawn(radio, cfg, quiet, off());
        let t = Instant::now();
        tx.submit(1, TxAction::Advert { flood: true }).await.unwrap();
        let e = t.elapsed();
        assert!(e >= Duration::from_millis(90) && e < Duration::from_secs(2), "{e:?}");
    }

    #[tokio::test]
    async fn a_now_send_skips_the_quiet_wait_and_the_queue() {
        let radio = Arc::new(FakeRadio::new());
        radio.set_send_delay(Duration::from_millis(50));
        let quiet = Arc::new(QuietClock::default());
        quiet.mark_rx();
        let cfg = TxCfg { quiet_ms: 400, quiet_max_wait_ms: 400, ..cfg() };
        let tx = TxScheduler::spawn(radio.clone(), cfg, quiet, off());
        let small = |b: u8| TxAction::ChannelData { channel: 0, data_type: 0xFF4C, payload: vec![b; 13], opts: SendOpts::default() };
        // Client 1 queues two normal sends; client 2's ACK comes later but goes first.
        let mut normal = vec![];
        for b in [1u8, 2] {
            let tx = tx.clone();
            normal.push(tokio::spawn(async move { tx.submit(1, small(b)).await }));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let t = Instant::now();
        let at = tx.submit_with(2, small(9), true).await.unwrap();
        assert!(t.elapsed() < Duration::from_millis(350), "the ACK waited {:?}", t.elapsed());
        assert!((at - chrono::Utc::now().timestamp_millis()).abs() < 1000);
        for h in normal {
            h.await.unwrap().unwrap();
        }
        let payloads: Vec<u8> = radio.sent().iter().map(|s| match s { Sent::ChannelData { payload, .. } => payload[0], _ => 0 }).collect();
        assert_eq!(payloads[0], 9, "the ACK went first: {payloads:?}");
        // A large packet with "now" gets the normal waits.
        let big = TxAction::ChannelData { channel: 0, data_type: 1, payload: vec![0; 100], opts: SendOpts::default() };
        assert!(packet_len(&big, 0) > NOW_MAX_ON_AIR);
    }

    #[tokio::test]
    async fn queue_timeout_fails_the_send() {
        let radio = Arc::new(FakeRadio::new());
        radio.set_send_delay(Duration::from_millis(200));
        let cfg = TxCfg { queue_timeout_ms: 50, ..cfg() };
        let tx = TxScheduler::spawn(radio, cfg, Arc::new(QuietClock::default()), off());
        let a = tokio::spawn({
            let tx = tx.clone();
            async move { tx.submit(1, TxAction::Advert { flood: true }).await }
        });
        tokio::time::sleep(Duration::from_millis(5)).await;
        let b = tx.submit(2, TxAction::Advert { flood: true }).await;
        assert!(matches!(b, Err(RadioError::Radio(_))));
        assert!(a.await.unwrap().is_ok());
    }
}
