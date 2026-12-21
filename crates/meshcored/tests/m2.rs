//! M2: text replay, DM dedup, `receivedAt` cursor, node pinning, `radio.stats`, the airtime budget
//! and the HTTP status endpoint. Real WebSocket client against the daemon over `FakeRadio`.

use mc_radio::{RadioEvent, RxMeta};
use mc_testkit::{FakeRadio, TestClient};
use meshcored::config::Config;
use meshcored::store::Store;
use meshcored::Daemon;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T: Duration = Duration::from_secs(5);

struct Env {
    d: Daemon,
    radio: Arc<FakeRadio>,
}

fn base_cfg() -> Config {
    let mut c = Config::default();
    c.listen.port = 0;
    c.tx.quiet_ms = 0;
    c.tx.quiet_max_wait_ms = 0;
    c.limits.min_send_gap_ms = Some(0);
    c.pairing.per_minute = 1000;
    c.pairing.max_pending = 100;
    c.join.auto_join = vec![];
    c
}

async fn env_store(cfg: Config, store: Store) -> Env {
    let radio = Arc::new(FakeRadio::new().with_channels(&["Public", "#bot"]));
    let d = Daemon::start(cfg, radio.clone(), store, None).await.unwrap();
    Env { d, radio }
}

async fn env(cfg: Config) -> Env {
    env_store(cfg, Store::open_memory().unwrap()).await
}

async fn paired(e: &Env, name: &str) -> TestClient {
    let mut c = TestClient::connect(&e.d.url(), name).await.unwrap();
    let hub = e.d.hub.clone();
    let fp = c.fingerprint();
    let approver = tokio::spawn(async move {
        for _ in 0..300 {
            if hub.resolve_pairing(&fp, true, vec![]).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no pairing request");
    });
    let hello = c.handshake(true, T).await.unwrap();
    approver.await.unwrap();
    assert_eq!(hello["type"], "hello", "{hello}");
    c
}

async fn ok(c: &mut TestClient, method: &str, params: Value) -> Value {
    let r = c.call(method, params).await.unwrap();
    assert_eq!(r["ok"], true, "{method}: {r}");
    r["result"].clone()
}

async fn event(c: &mut TestClient) -> Value {
    loop {
        let v = c.next_frame(T).await.unwrap();
        if v["type"] == "event" {
            return v["event"].clone();
        }
    }
}

async fn no_event(c: &mut TestClient) {
    while let Ok(v) = c.next_frame(Duration::from_millis(250)).await {
        assert_ne!(v["type"], "event", "unexpected event: {v}");
    }
}

fn channel_text(text: &str) -> RadioEvent {
    RadioEvent::ChannelText {
        channel: "#bot".into(),
        channel_index: 1,
        sender_name: "alice".into(),
        sender_key_hex: None,
        text: text.into(),
        sent_at_ms: 1_800_000_000_000,
        message_id: format!("m-{text}"),
        meta: RxMeta { snr_db: Some(5.5), ..Default::default() },
    }
}

fn direct_text(from: &str, text: &str, sent_at_ms: i64) -> RadioEvent {
    RadioEvent::DirectText {
        pubkey: from.into(),
        name: Some("bob".into()),
        sender_ambiguous: false,
        text: text.into(),
        sent_at_ms,
        message_id: format!("d-{text}"),
        meta: RxMeta::default(),
    }
}

#[tokio::test]
async fn texts_are_replayed_with_since_and_filters_apply() {
    let e = env(base_cfg()).await;
    let mut c = paired(&e, "bot").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.text","direct.text"]})).await;
    e.radio.inject(channel_text("one"));
    let first = event(&mut c).await;
    e.radio.inject(direct_text(&"cd".repeat(32), "dm one", 1_800_000_001_000));
    let second = event(&mut c).await;
    e.radio.inject(channel_text("two"));
    let third = event(&mut c).await;
    assert_eq!((first["text"].as_str(), second["text"].as_str(), third["text"].as_str()), (Some("one"), Some("dm one"), Some("two")));

    // A second connection (the bot after a reconnect) asks for everything since the second event.
    let mut c2 = paired(&e, "bot2").await;
    let since = second["receivedAt"].as_str().unwrap().to_string();
    ok(&mut c2, "events.subscribe", json!({"events":["channel.text","direct.text"],"since":since})).await;
    let r1 = event(&mut c2).await;
    let r2 = event(&mut c2).await;
    assert_eq!((r1["text"].as_str(), r2["text"].as_str()), (Some("dm one"), Some("two")), "inclusive, oldest first");
    assert_eq!(r1["receivedAt"], second["receivedAt"], "the original receivedAt is kept");
    assert_eq!(r2["snrDb"], 5.5);

    // Filters: only the channel, only text.
    let mut c3 = paired(&e, "bot3").await;
    ok(&mut c3, "events.subscribe", json!({"events":["channel.text"],"channel":"#bot","since":0})).await;
    assert_eq!(event(&mut c3).await["text"], "one");
    assert_eq!(event(&mut c3).await["text"], "two");
    no_event(&mut c3).await;
    // Without `since` nothing is replayed.
    let mut c4 = paired(&e, "bot4").await;
    ok(&mut c4, "events.subscribe", json!({"events":["channel.text","direct.text"]})).await;
    no_event(&mut c4).await;
    e.d.stop().await;
}

#[tokio::test]
async fn a_repeated_direct_message_is_delivered_once() {
    let e = env(base_cfg()).await;
    let mut c = paired(&e, "bot").await;
    ok(&mut c, "events.subscribe", json!({"events":["direct.text"]})).await;
    let pk = "ab".repeat(32);
    e.radio.inject(direct_text(&pk, "hello", 1_800_000_000_000));
    assert_eq!(event(&mut c).await["text"], "hello");
    // The firmware repeats the DM when the ACK is late: same sender, time and text.
    e.radio.inject(direct_text(&pk, "hello", 1_800_000_000_000));
    no_event(&mut c).await;
    // Another time, another text, another sender are all distinct messages.
    e.radio.inject(direct_text(&pk, "hello", 1_800_000_005_000));
    assert_eq!(event(&mut c).await["text"], "hello");
    e.radio.inject(direct_text(&pk, "hello again", 1_800_000_005_000));
    assert_eq!(event(&mut c).await["text"], "hello again");
    e.radio.inject(direct_text(&"cd".repeat(32), "hello", 1_800_000_005_000));
    assert_eq!(event(&mut c).await["pubkey"], "cd".repeat(32));
    let stats = ok(&mut c, "radio.stats", json!({})).await;
    assert_eq!(stats["counters"]["duplicateDirect"], 1);
    e.d.stop().await;
}

#[tokio::test]
async fn received_at_never_goes_back_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let e = env_store(base_cfg(), Store::open(&db).unwrap()).await;
    let mut c = paired(&e, "bot").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.text"]})).await;
    e.radio.inject(channel_text("a"));
    let a = event(&mut c).await["receivedAt"].as_str().unwrap().to_string();
    e.d.stop().await;
    drop(c);

    // The clock went back by an hour: pretend the last cursor was written in the future.
    let future = chrono_ms() + 3_600_000;
    Store::open(&db).unwrap().kv_set("last_received_at", &future.to_string()).unwrap();
    // And the archive is gone (e.g. the only client was revoked).
    let store = Store::open(&db).unwrap();
    store.clear_archive().unwrap();
    let e = env_store(base_cfg(), store).await;
    let mut c = paired(&e, "bot").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.text"]})).await;
    e.radio.inject(channel_text("b"));
    let b = event(&mut c).await["receivedAt"].as_str().unwrap().to_string();
    assert!(b > a, "{b} must be after {a}");
    assert!(b > localapi::iso(future), "{b} must be after the saved cursor");
    e.d.stop().await;
}

fn chrono_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

#[tokio::test]
async fn a_different_node_is_not_used_until_accepted() {
    let store = Store::open_memory().unwrap();
    // First connection: the node is pinned.
    let e = env_store(base_cfg(), store).await;
    let status = e.d.hub.status_json();
    assert_eq!(status["state"], "ready");
    assert_eq!(e.d.hub.store.kv_get("pin.mode").unwrap().as_deref(), Some("fake"));
    assert_eq!(e.d.hub.store.kv_get("pin.pubkey").unwrap().unwrap(), "ab".repeat(32));
    // The board is swapped for another one (same port, other key).
    e.d.hub.store.kv_set("pin.pubkey", &"cd".repeat(32)).unwrap();
    e.radio.set_connected(false);
    e.radio.set_connected(true);
    e.d.hub.refresh_device().await;
    let status = e.d.hub.status_json();
    assert_eq!(status["state"], "pin_mismatch", "{status}");
    assert!(status["lastError"].as_str().unwrap().contains("meshcored radio accept"));
    let mut c = paired(&e, "bot").await;
    let info = ok(&mut c, "device.info", json!({})).await;
    assert_eq!(info["connected"], false);
    let r = c.call("channel.sendText", json!({"channel":"#bot","text":"x"})).await.unwrap();
    assert_eq!(r["error"]["code"], "not_connected");
    assert!(e.radio.sent().is_empty());
    // The operator accepts the node: the client is told with a `device` push.
    e.d.hub.accept_radio().await.unwrap();
    loop {
        let v = c.next_frame(T).await.unwrap();
        if v["type"] == "device" && v["device"]["connected"] == true {
            break;
        }
    }
    assert_eq!(e.d.hub.status_json()["state"], "ready");
    e.d.stop().await;
}

#[tokio::test]
async fn radio_stats_reports_airtime_and_the_budget_refuses_sends() {
    let mut cfg = base_cfg();
    cfg.tx.budget = "0.001%".into(); // 36 ms an hour: no text fits
    let e = env(cfg).await;
    let mut c = paired(&e, "bot").await;
    let hello_caps = e.d.hub.radio_caps().names();
    assert!(hello_caps.contains(&"airtime") && hello_caps.contains(&"duty_cap"));
    let r = c.call("channel.sendText", json!({"channel":"#bot","text":"hello mesh"})).await.unwrap();
    assert_eq!(r["error"]["code"], "budget", "{r}");
    assert!(e.radio.sent().is_empty(), "nothing was transmitted");
    let s = ok(&mut c, "radio.stats", json!({})).await;
    assert_eq!(s["mode"], "fake");
    assert_eq!(s["airtime"]["tx1hMs"].as_f64(), Some(0.0));
    assert_eq!(s["airtime"]["budgetMs"].as_f64(), Some(36.0));

    let e2 = env(base_cfg()).await; // auto budget
    let mut c2 = paired(&e2, "bot").await;
    ok(&mut c2, "channel.sendText", json!({"channel":"#bot","text":"hello mesh"})).await;
    let s = ok(&mut c2, "radio.stats", json!({})).await;
    assert!(s["airtime"]["tx1hMs"].as_f64().unwrap() > 100.0, "{s}");
    assert!(s["airtime"]["tx60sMs"].as_f64().unwrap() > 100.0);
    assert!(s["airtime"]["budgetRemainingMs"].as_f64().unwrap() < s["airtime"]["budgetMs"].as_f64().unwrap());
    assert!(s["lastSnrDb"].is_null());
    e.d.stop().await;
    e2.d.stop().await;
}

#[tokio::test]
async fn the_airtime_ledger_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let e = env_store(base_cfg(), Store::open(&db).unwrap()).await;
    let mut c = paired(&e, "bot").await;
    ok(&mut c, "channel.sendText", json!({"channel":"#bot","text":"hello mesh"})).await;
    let used = ok(&mut c, "radio.stats", json!({})).await["airtime"]["tx1hMs"].as_f64().unwrap();
    e.d.stop().await;
    let e = env_store(base_cfg(), Store::open(&db).unwrap()).await;
    let mut c = paired(&e, "bot").await;
    let again = ok(&mut c, "radio.stats", json!({})).await["airtime"]["tx1hMs"].as_f64().unwrap();
    assert_eq!(used, again);
    e.d.stop().await;
}

async fn http(addr: std::net::SocketAddr, raw: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let code = out.split(' ').nth(1).unwrap().parse().unwrap();
    (code, out.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
}

#[tokio::test]
async fn http_status_checks_host_and_origin_and_hides_identity() {
    let mut cfg = base_cfg();
    cfg.status_http.enabled = true;
    cfg.status_http.port = 0;
    let e = env(cfg).await;
    let addr = e.d.status_addr.unwrap();
    assert!(addr.ip().is_loopback());
    let p = addr.port();
    let (code, body) = http(addr, &format!("GET /status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")).await;
    assert_eq!(code, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "ready");
    assert!(!body.contains(&"ab".repeat(32)) && !body.contains("fake-node") && !body.contains("#bot"), "no identity in {body}");
    assert_eq!(http(addr, &format!("GET /healthz HTTP/1.1\r\nHost: localhost:{p}\r\n\r\n")).await.0, 200);
    // DNS rebinding: the browser sends the attacker's name as Host.
    assert_eq!(http(addr, &format!("GET /status HTTP/1.1\r\nHost: evil.example:{p}\r\n\r\n")).await.0, 403);
    assert_eq!(http(addr, "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.0, 403);
    assert_eq!(http(addr, "GET /status HTTP/1.1\r\n\r\n").await.0, 403);
    assert_eq!(http(addr, &format!("GET /status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://evil.example\r\n\r\n")).await.0, 403);
    assert_eq!(http(addr, &format!("POST /status HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")).await.0, 405);
    assert_eq!(http(addr, &format!("GET /other HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")).await.0, 404);
    // Unhealthy: 503.
    e.radio.set_connected(false);
    e.d.hub.refresh_device().await;
    assert_eq!(http(addr, &format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n")).await.0, 503);
    e.d.stop().await;
}

#[tokio::test]
async fn probe_reads_identity_and_sends_and_changes_nothing() {
    use mc_testkit::{FakeSerial, NodeSpec};
    use mc_wire::companion as c;
    let f = FakeSerial::new(NodeSpec::default())
        .with_channel(0, "Public", [1; 16])
        .with_channel(1, "#bot", mc_packet::hashtag_secret("#bot"))
        .with_contact([1; 32], "alice", 1_800_000_000, 5);
    f.queue_silently(c::build::channel_msg_v3(-8, 1, 0x02, 1_800_000_000, "alice: waiting for the daemon"));
    let cfg = meshcored::companion::CompanionCfg {
        startup_wait: Duration::from_millis(10),
        probe_timeout: Duration::from_millis(200),
        request_timeout: Duration::from_millis(200),
        ..Default::default()
    };
    let v = meshcored::probe::probe_with(Arc::new(f.clone()), T, cfg).await.unwrap();
    assert_eq!(v["mode"], "companion");
    assert_eq!(v["name"], "sim-node");
    assert_eq!(v["firmwareVerCode"], 14);
    assert_eq!(v["channels"].as_array().unwrap().len(), 2);
    assert_eq!(v["contacts"], 1);
    for sending in [
        c::CMD_SEND_TXT_MSG, c::CMD_SEND_CHANNEL_TXT_MSG, c::CMD_SEND_SELF_ADVERT, c::CMD_SEND_CHANNEL_DATA,
        c::CMD_SEND_RAW_PACKET, c::CMD_SET_CHANNEL, c::CMD_SET_DEVICE_TIME, c::CMD_SET_FLOOD_SCOPE_KEY, c::CMD_REBOOT,
        c::CMD_SYNC_NEXT_MESSAGE,
    ] {
        assert!(f.commands_of(sending).is_empty(), "probe sent command {sending}");
    }
    assert_eq!(f.queue_len(), 1, "the node's offline queue was not read");
}

/// `FakeRadio` plus a record of `set_rx_hold` calls. On the first hold it can hand over one more
/// event, like a driver that was in the middle of reading the node's queue.
struct HoldRadio {
    inner: Arc<FakeRadio>,
    holds: std::sync::Mutex<Vec<bool>>,
    in_flight: std::sync::Mutex<Option<RadioEvent>>,
}

#[async_trait::async_trait]
impl mc_radio::Radio for HoldRadio {
    fn mode(&self) -> &'static str {
        self.inner.mode()
    }
    fn capabilities(&self) -> mc_radio::Capabilities {
        self.inner.capabilities()
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<RadioEvent> {
        self.inner.subscribe()
    }
    async fn info(&self) -> Result<mc_radio::DeviceInfo, mc_radio::RadioError> {
        self.inner.info().await
    }
    async fn channels(&self) -> Result<Vec<mc_radio::ChannelInfo>, mc_radio::RadioError> {
        self.inner.channels().await
    }
    async fn contacts(&self, limit: usize) -> Result<Vec<mc_radio::Contact>, mc_radio::RadioError> {
        self.inner.contacts(limit).await
    }
    async fn add_hashtag_channel(&self, name: &str) -> Result<mc_radio::JoinedChannel, mc_radio::RadioError> {
        self.inner.add_hashtag_channel(name).await
    }
    async fn send_channel_text(&self, ch: u8, text: &str, o: &mc_radio::SendOpts) -> Result<(), mc_radio::RadioError> {
        self.inner.send_channel_text(ch, text, o).await
    }
    async fn send_channel_data(&self, ch: u8, t: u16, p: &[u8], o: &mc_radio::SendOpts) -> Result<(), mc_radio::RadioError> {
        self.inner.send_channel_data(ch, t, p, o).await
    }
    async fn send_direct_text(&self, pk: &str, text: &str) -> Result<(), mc_radio::RadioError> {
        self.inner.send_direct_text(pk, text).await
    }
    async fn send_advert(&self, flood: bool) -> Result<(), mc_radio::RadioError> {
        self.inner.send_advert(flood).await
    }
    fn set_rx_hold(&self, hold: bool) {
        self.holds.lock().unwrap().push(hold);
        if hold {
            if let Some(ev) = self.in_flight.lock().unwrap().take() {
                self.inner.inject(ev);
            }
        }
    }
}

fn hold_radio() -> Arc<HoldRadio> {
    Arc::new(HoldRadio {
        inner: Arc::new(FakeRadio::new().with_channels(&["Public", "#bot"])),
        holds: Default::default(),
        in_flight: Default::default(),
    })
}

#[tokio::test]
async fn a_node_that_is_not_pinned_is_not_read_until_accepted() {
    let store = Store::open_memory().unwrap();
    // Pinned to another node before the daemon starts.
    store.kv_set("pin.mode", "fake").unwrap();
    store.kv_set("pin.pubkey", &"cd".repeat(32)).unwrap();
    let radio = hold_radio();
    let d = Daemon::start(base_cfg(), radio.clone(), store, None).await.unwrap();
    let e = Env { d, radio: radio.inner.clone() };
    assert_eq!(e.d.hub.status_json()["state"], "pin_mismatch");
    assert_eq!(*radio.holds.lock().unwrap(), vec![true], "the driver is told to leave the queue alone");

    let mut c = paired(&e, "bot").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.text","direct.text"]})).await;
    // Whatever the driver still hands over is neither delivered nor archived.
    e.radio.inject(channel_text("from the foreign node"));
    e.radio.inject(direct_text(&"ef".repeat(32), "dm from the foreign node", 1_800_000_000_000));
    no_event(&mut c).await;
    assert_eq!(e.d.hub.store.text_len().unwrap(), 0);
    let st = e.d.hub.status_json();
    assert_eq!(st["counters"]["rxUnpinned"], 2, "{st}");
    assert_eq!(st["counters"]["rxEvents"], 0);
    // TODO(WP1 merge): the driver half of F5. With the companion driver and FakeSerial: a text
    // queued on the foreign node stays queued (`queue_len() == 1`) while held and arrives after
    // `radio accept`. Needs the companion driver to honour `set_rx_hold`.

    e.d.hub.accept_radio().await.unwrap();
    assert_eq!(*radio.holds.lock().unwrap(), vec![true, false], "accepting resumes the queue read");
    e.radio.inject(channel_text("after accept"));
    assert_eq!(event(&mut c).await["text"], "after accept");
    e.d.stop().await;
}

#[tokio::test]
async fn stop_holds_the_queue_and_delivers_what_was_already_read() {
    let radio = hold_radio();
    let d = Daemon::start(base_cfg(), radio.clone(), Store::open_memory().unwrap(), None).await.unwrap();
    let e = Env { d, radio: radio.inner.clone() };
    let mut c = paired(&e, "bot").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.text"]})).await;
    assert!(radio.holds.lock().unwrap().is_empty(), "a pinned node is read normally");
    // The driver finishes reading one message just as the daemon stops.
    *radio.in_flight.lock().unwrap() = Some(channel_text("read during shutdown"));
    let hub = e.d.hub.clone();
    e.d.stop().await;
    assert_eq!(*radio.holds.lock().unwrap(), vec![true]);
    assert_eq!(hub.store.text_len().unwrap(), 1, "archived, so a replay after the restart has it");
    // It also reached the client before the 1001 close.
    let mut got = None;
    loop {
        match c.recv(T).await {
            Ok(v) if v["type"] == "event" => got = Some(v["event"]["text"].clone()),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert_eq!(got, Some(json!("read during shutdown")));
}

#[tokio::test]
async fn status_shows_version_build_schema_archives_and_clients_but_http_hides_names() {
    let mut cfg = base_cfg();
    cfg.status_http.enabled = true;
    cfg.status_http.port = 0;
    let e = env(cfg).await;
    let mut c = paired(&e, "the-bot").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.text"]})).await;
    e.radio.inject(channel_text("one"));
    event(&mut c).await;
    let s = e.d.hub.status_json();
    assert_eq!(s["version"], env!("CARGO_PKG_VERSION"));
    assert!(s["build"].as_str().is_some_and(|b| !b.is_empty()));
    assert_eq!(s["schema"], meshcored::store::SCHEMA_VERSION);
    assert_eq!(s["archiveTexts"], 1);
    assert_eq!(s["counters"]["slowClosed"], 0);
    assert_eq!(s["counters"]["duplicateDirect"], 0);
    assert_eq!(s["clients"][0]["name"], "the-bot");
    assert_eq!(s["clients"][0]["fingerprint"], c.fingerprint());

    let addr = e.d.status_addr.unwrap();
    let (code, body) = http(addr, &format!("GET /status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port())).await;
    assert_eq!(code, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["version"], s["version"]);
    assert_eq!(v["build"], s["build"]);
    assert_eq!(v["schema"], s["schema"]);
    assert_eq!(v["counters"]["slowClosed"], 0);
    assert!(v.get("clients").is_none());
    assert!(!body.contains("the-bot") && !body.contains(&c.fingerprint()), "no client identity in {body}");
    e.d.stop().await;
}

#[test]
fn a_config_writable_by_others_is_reported() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("config.toml");
    std::fs::write(&p, "").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(meshcored::daemon::warn_if_loose_config(&p).is_none());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(meshcored::daemon::warn_if_loose_config(&p).unwrap().contains("chmod 600"));
}
