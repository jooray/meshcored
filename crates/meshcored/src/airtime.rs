//! Airtime estimate and the transmit budget (DESIGN 5.6, decision R7).
//!
//! Time on air comes from the packet length and the LoRa parameters (Semtech's formula). The
//! budget is a rolling one-hour window of our own transmissions, limited to 80 % of the legal duty
//! cycle of the sub-band the preset sits in. The window survives restarts (`airtime` table).

use mc_radio::{PathSpec, RadioParams};
use std::collections::VecDeque;
use std::sync::Mutex;

use crate::store::Store;
use crate::tx::TxAction;

/// What the firmware uses when the node has not told us its preset yet: slow, so the estimate is high.
const FALLBACK: RadioParams = RadioParams { freq_hz: 869_618_000, bw_hz: 62_500, sf: 12, cr: 5, tx_power_dbm: 14 };
/// MeshCore sets 16 preamble symbols on SX126x.
const PREAMBLE_SYMBOLS: f64 = 16.0;
const HOUR_MS: i64 = 3_600_000;
/// Share of the legal limit the daemon allows itself.
const MARGIN: f64 = 0.8;

/// Time on air of one LoRa packet with an explicit header and CRC, in milliseconds.
pub fn lora_airtime_ms(len: usize, p: &RadioParams) -> f64 {
    let sf = p.sf.clamp(5, 12) as f64;
    let bw = p.bw_hz.max(7_800) as f64;
    let cr = p.cr.clamp(5, 8) as f64 - 4.0;
    let tsym = (2f64).powf(sf) / bw * 1000.0;
    let de = if tsym > 16.0 { 1.0 } else { 0.0 };
    let num = 8.0 * len as f64 - 4.0 * sf + 28.0 + 16.0;
    let n_payload = 8.0 + ((num / (4.0 * (sf - 2.0 * de))).ceil() * (cr + 4.0)).max(0.0);
    (PREAMBLE_SYMBOLS + 4.25 + n_payload) * tsym
}

/// Legal duty cycle (fraction) of the EU 868 MHz sub-band the frequency is in (ERC 70-03).
pub fn legal_duty_cycle(freq_hz: u32) -> f64 {
    let khz = freq_hz / 1000;
    match khz {
        868_000..=868_599 => 0.01,   // h1.4
        868_700..=869_199 => 0.001,  // h1.5
        869_400..=869_649 => 0.10,   // h1.6
        869_700..=869_999 => 0.01,   // h1.7
        _ => 0.01,
    }
}

/// Approximate on-air size of what an action transmits (flood, no path bytes added by repeaters).
pub fn packet_len(action: &TxAction, node_name_len: usize) -> usize {
    use mc_packet::group_packet_len;
    let path_bytes = |p: &Option<PathSpec>| p.as_ref().map_or(0, |p| p.bytes.len());
    match action {
        // timestamp + flags + "name: " + text
        TxAction::ChannelText { text, opts, .. } => group_packet_len(5 + node_name_len + 2 + text.len(), path_bytes(&opts.path)),
        // data type + length byte + payload
        TxAction::ChannelData { payload, opts, .. } => group_packet_len(3 + payload.len(), path_bytes(&opts.path)),
        // header, path_len, dest hash, source hash, MAC, cipher(timestamp + flags + text)
        TxAction::DirectText { text, .. } => 2 + 2 + 2 + (5 + text.len()).div_ceil(16).max(1) * 16,
        // header, path_len, pubkey, timestamp, signature, flags + name
        TxAction::Advert { .. } => 2 + 32 + 4 + 64 + 1 + node_name_len.min(32) + 1,
        TxAction::Raw { raw } => raw.len(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BudgetMode {
    Off,
    /// Fraction of each hour; `None` = derive it from the frequency.
    On(Option<f64>),
}

struct Inner {
    /// (time ms, airtime ms), oldest first, at most one hour.
    events: VecDeque<(i64, f64)>,
}

pub struct Airtime {
    mode: BudgetMode,
    inner: Mutex<Inner>,
    store: Option<std::sync::Arc<Store>>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Snapshot {
    pub tx60s_ms: f64,
    pub tx1h_ms: f64,
    pub budget_ms: Option<f64>,
    pub remaining_ms: Option<f64>,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

impl Airtime {
    pub fn new(mode: BudgetMode, store: Option<std::sync::Arc<Store>>) -> Airtime {
        let mut events = VecDeque::new();
        if let Some(s) = &store {
            match s.airtime_load(now_ms() - HOUR_MS) {
                Ok(v) => events.extend(v),
                Err(e) => tracing::warn!("airtime ledger not loaded: {e}"),
            }
        }
        Airtime { mode, inner: Mutex::new(Inner { events }), store }
    }

    pub fn enabled(&self) -> bool {
        self.mode != BudgetMode::Off
    }

    pub fn mode(&self) -> BudgetMode {
        self.mode
    }

    fn budget_ms(&self, p: &RadioParams) -> Option<f64> {
        match self.mode {
            BudgetMode::Off => None,
            BudgetMode::On(Some(f)) => Some(f * HOUR_MS as f64),
            BudgetMode::On(None) => Some(legal_duty_cycle(p.freq_hz) * MARGIN * HOUR_MS as f64),
        }
    }

    fn sums(inner: &mut Inner, now: i64) -> (f64, f64) {
        while inner.events.front().is_some_and(|(t, _)| *t <= now - HOUR_MS) {
            inner.events.pop_front();
        }
        let h: f64 = inner.events.iter().fold(0.0, |s, (_, a)| s + a);
        let m: f64 = inner.events.iter().filter(|(t, _)| *t > now - 60_000).fold(0.0, |s, (_, a)| s + a);
        (m, h)
    }

    pub fn snapshot(&self, p: Option<&RadioParams>) -> Snapshot {
        let (m, h) = Self::sums(&mut self.inner.lock().unwrap(), now_ms());
        let budget = self.budget_ms(p.unwrap_or(&FALLBACK));
        Snapshot { tx60s_ms: m, tx1h_ms: h, budget_ms: budget, remaining_ms: budget.map(|b| (b - h).max(0.0)) }
    }

    /// Whether `air_ms` more fits in the hour. The error text says why and when to retry.
    pub fn check(&self, air_ms: f64, p: &RadioParams) -> Result<(), String> {
        let Some(budget) = self.budget_ms(p) else { return Ok(()) };
        let (_, h) = Self::sums(&mut self.inner.lock().unwrap(), now_ms());
        if h + air_ms > budget {
            Err(format!(
                "airtime budget used up: {:.1} s of {:.1} s in the last hour, this send needs {:.2} s",
                h / 1000.0,
                budget / 1000.0,
                air_ms / 1000.0
            ))
        } else {
            Ok(())
        }
    }

    pub fn charge(&self, air_ms: f64) {
        let now = now_ms();
        self.inner.lock().unwrap().events.push_back((now, air_ms));
        if let Some(s) = &self.store {
            if let Err(e) = s.airtime_add(now, air_ms, now - HOUR_MS) {
                tracing::warn!("airtime ledger not saved: {e}");
            }
        }
    }

    pub fn params_or_fallback(p: Option<RadioParams>) -> RadioParams {
        p.unwrap_or(FALLBACK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eu() -> RadioParams {
        RadioParams { freq_hz: 869_618_000, bw_hz: 62_500, sf: 7, cr: 5, tx_power_dbm: 14 }
    }

    #[test]
    fn airtime_matches_known_values() {
        // SF7 BW125 CR4/5, 20 byte payload, 8 preamble symbols: 56.58 ms (Semtech calculator). With
        // 16 preamble symbols add 8 symbols of 1.024 ms.
        let p = RadioParams { freq_hz: 868_100_000, bw_hz: 125_000, sf: 7, cr: 5, tx_power_dbm: 14 };
        let t = lora_airtime_ms(20, &p);
        assert!((t - (56.576 + 8.0 * 1.024)).abs() < 0.5, "{t}");
        // SF12 BW125, 20 bytes: 1318.9 ms with 8 preamble symbols (+8 symbols of 32.768 ms)
        let p = RadioParams { sf: 12, ..p };
        let t = lora_airtime_ms(20, &p);
        assert!((t - (1318.9 + 8.0 * 32.768)).abs() < 1.0, "{t}");
    }

    #[test]
    fn duty_cycle_by_band() {
        assert_eq!(legal_duty_cycle(869_618_000), 0.10);
        assert_eq!(legal_duty_cycle(868_100_000), 0.01);
        assert_eq!(legal_duty_cycle(868_900_000), 0.001);
        assert_eq!(legal_duty_cycle(915_000_000), 0.01);
    }

    #[test]
    fn budget_blocks_after_the_limit_and_can_be_off() {
        let a = Airtime::new(BudgetMode::On(Some(0.001)), None); // 3.6 s per hour
        assert!(a.check(1000.0, &eu()).is_ok());
        a.charge(3000.0);
        assert!(a.check(1000.0, &eu()).is_err());
        assert!(a.check(500.0, &eu()).is_ok());
        let s = a.snapshot(Some(&eu()));
        assert_eq!(s.tx60s_ms, 3000.0);
        assert!((s.remaining_ms.unwrap() - 600.0).abs() < 1e-6);
        let off = Airtime::new(BudgetMode::Off, None);
        off.charge(1e9);
        assert!(off.check(1e9, &eu()).is_ok());
    }

    #[test]
    fn default_budget_is_eighty_percent_of_the_band() {
        let a = Airtime::new(BudgetMode::On(None), None);
        assert!((a.snapshot(Some(&eu())).budget_ms.unwrap() - 288_000.0).abs() < 1e-6);
        let b = RadioParams { freq_hz: 868_100_000, ..eu() };
        assert!((a.snapshot(Some(&b)).budget_ms.unwrap() - 28_800.0).abs() < 1e-6);
    }
}
