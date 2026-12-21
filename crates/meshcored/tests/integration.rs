//! End-to-end tests: a real WebSocket client against the daemon over `FakeRadio`.

use futures_util::SinkExt;
use mc_radio::{Capabilities, RadioError, RxMeta};
use mc_testkit::{ClientError, FakeRadio, Sent, TestClient};
use meshcored::config::{Config, JoinPolicy};
use meshcored::store::Store;
use meshcored::Daemon;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

const T: Duration = Duration::from_secs(5);

struct Env {
    d: Daemon,
    radio: Arc<FakeRadio>,
    url: String,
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

async fn env_with(cfg: Config, radio: FakeRadio) -> Env {
    env_store(cfg, radio, Store::open_memory().unwrap()).await
}

async fn env_store(cfg: Config, radio: FakeRadio, store: Store) -> Env {
    let radio = Arc::new(radio);
    let d = Daemon::start(cfg, radio.clone(), store, None).await.unwrap();
    let url = d.url();
    Env { d, radio, url }
}

async fn env() -> Env {
    env_with(base_cfg(), FakeRadio::new().with_channels(&["Public", "#roadstr"])).await
}

/// Approves the pairing request with this fingerprint as soon as it shows up, like
/// `meshcored pair approve <fingerprint>`.
fn approve_soon(e: &Env, fp: String) -> tokio::task::JoinHandle<()> {
    let hub = e.d.hub.clone();
    tokio::spawn(async move {
        for _ in 0..300 {
            if hub.resolve_pairing(&fp, true, vec![]).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no pairing request showed up");
    })
}

/// Connects, pairs and returns the frame that follows `pair` (the hello).
async fn pair(e: &Env, c: &mut TestClient, der: bool) -> Value {
    let approver = approve_soon(e, c.fingerprint());
    let hello = c.handshake(der, T).await.unwrap();
    approver.await.unwrap();
    hello
}

async fn paired(e: &Env, name: &str) -> TestClient {
    let mut c = TestClient::connect(&e.url, name).await.unwrap();
    let hello = pair(e, &mut c, true).await;
    assert_eq!(hello["type"], "hello", "{hello}");
    c
}

async fn ok(c: &mut TestClient, method: &str, params: Value) -> Value {
    let r = c.call(method, params).await.unwrap();
    assert_eq!(r["ok"], true, "{method}: {r}");
    r["result"].clone()
}

async fn err_code(c: &mut TestClient, method: &str, params: Value) -> String {
    let r = c.call(method, params).await.unwrap();
    assert_eq!(r["ok"], false, "{method} should fail: {r}");
    r["error"]["code"].as_str().unwrap().to_string()
}

async fn next_event(c: &mut TestClient) -> Value {
    loop {
        let v = c.next_frame(T).await.unwrap();
        if v["type"] == "event" {
            return v;
        }
    }
}

/// Sends hello and `pair` and leaves the request waiting for the operator.
async fn start_pairing(c: &mut TestClient) {
    c.send_hello().await.unwrap();
    let ch = c.recv(T).await.unwrap();
    assert!(localapi::challenge_message_ok(ch["nonce"].as_str().unwrap(), ch["message"].as_str().unwrap()));
    let sig = c.sign(ch["message"].as_str().unwrap(), true);
    c.send_json(json!({"type":"pair","signature":sig})).await.unwrap();
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn is_fingerprint(f: &str) -> bool {
    let g: Vec<_> = f.split(' ').collect();
    g.len() == 4 && g.iter().all(|x| x.len() == 4 && x.chars().all(|c| matches!(c, '0'..='9' | 'A'..='F')))
}

fn http_status<T>(r: Result<T, tokio_tungstenite::tungstenite::Error>) -> u16 {
    match r {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("expected an HTTP refusal, got {e:?}"),
        Ok(_) => panic!("expected an HTTP refusal, the upgrade succeeded"),
    }
}

// ------------------------------------------------------------------------- transport

#[tokio::test]
async fn origin_is_403_and_other_paths_404() {
    let e = env().await;
    assert_eq!(http_status(TestClient::connect_raw(&e.url, Some("http://evil.example")).await), 403);
    assert_eq!(http_status(TestClient::connect_raw(&e.url.replace("/api/v1", "/other"), None).await), 404);
    // Path is checked before Origin, as in the reference server.
    assert_eq!(http_status(TestClient::connect_raw(&e.url.replace("/api/v1", "/other"), Some("http://x")).await), 404);
    e.d.stop().await;
}

#[tokio::test]
async fn a_plain_http_request_gets_a_4xx() {
    // SPEC 3.2: a request that is not a WebSocket upgrade is answered 426 (any 4xx conforms).
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = env().await;
    let mut s = tokio::net::TcpStream::connect(e.d.addr).await.unwrap();
    s.write_all(b"GET /api/v1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(T, s.read(&mut buf)).await.unwrap().unwrap();
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(head.starts_with("HTTP/1.1 426"), "{head:?}");
    e.d.stop().await;
}

#[tokio::test]
async fn binds_loopback_only() {
    let e = env().await;
    assert!(e.d.addr.ip().is_loopback());
    e.d.stop().await;
}

#[tokio::test]
async fn binary_frame_closes_1003_and_oversize_message_1009() {
    let e = env().await;
    let mut c = paired(&e, "bin").await;
    c.ws.send(Message::Binary(vec![1, 2, 3])).await.unwrap();
    assert_eq!(c.expect_close(T).await, Some(1003));

    let mut c = paired(&e, "big").await;
    let big = format!("{{\"id\":1,\"method\":\"device.info\",\"pad\":\"{}\"}}", "x".repeat(17 * 1024));
    c.ws.send(Message::Text(big)).await.unwrap();
    assert_eq!(c.expect_close(T).await, Some(1009));

    // Exactly 16 KiB is accepted.
    let mut c = paired(&e, "edge").await;
    let head = "{\"id\":7,\"method\":\"device.info\",\"pad\":\"";
    let tail = "\"}";
    let msg = format!("{head}{}{tail}", "x".repeat(16 * 1024 - head.len() - tail.len()));
    assert_eq!(msg.len(), 16 * 1024);
    c.ws.send(Message::Text(msg)).await.unwrap();
    let r = c.recv(T).await.unwrap();
    assert_eq!((r["id"].clone(), r["ok"].clone()), (json!(7), json!(true)));
    e.d.stop().await;
}

// ------------------------------------------------------------------------- pairing

#[tokio::test]
async fn pairing_with_der_then_raw_signature_and_a_paired_key_needs_no_approval() {
    let e = env().await;
    let mut c = TestClient::connect(&e.url, "Roadbeacon").await.unwrap();
    let key = c.key();
    let fp = c.fingerprint();
    let hello = pair(&e, &mut c, true).await;
    assert_eq!(hello["protocol"], 1);
    assert_eq!(hello["client"]["name"], "Roadbeacon");
    assert_eq!(hello["client"]["fingerprint"], fp);
    assert!(is_fingerprint(&fp), "{fp}");
    assert_eq!(hello["device"]["connected"], true);
    assert_eq!(hello["device"]["firmwareVerCode"], 11);
    assert_eq!(hello["eventTypes"], json!(["channel.text", "channel.data", "direct.text", "advert"]));
    let l = &hello["limits"];
    assert_eq!(
        (l["maxPayloadBytes"].clone(), l["maxMessageBytes"].clone(), l["maxQueuedBytes"].clone()),
        (json!(163), json!(16384), json!(262144))
    );
    assert_eq!((l["sendsPerMinute"].clone(), l["maxSubscriptions"].clone(), l["maxFilterEntries"].clone()), (json!(30), json!(16), json!(32)));
    assert!(l.get("minSendGapMs").is_some());
    assert_eq!(hello["server"]["name"], "meshcored");
    assert_eq!(hello["server"]["mode"], "fake");
    let caps: Vec<&str> = hello["capabilities"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect();
    for want in ["contacts", "advert_send", "regions", "channels_join", "replay", "replay_text", "radio_stats", "tx_now", "tx_path_data", "rx_path", "rx_meta", "airtime"] {
        assert!(caps.contains(&want), "{want} missing from {caps:?}");
    }
    assert!(!caps.contains(&"tx_path_text") && !caps.contains(&"raw_rx"), "only what the radio offers: {caps:?}");
    drop(c);

    // Same key, raw r||s signature, nobody approves.
    let mut c2 = TestClient::connect(&e.url, "Roadbeacon").await.unwrap().with_key(key);
    assert_eq!(c2.handshake(false, T).await.unwrap()["type"], "hello");
    assert_eq!(e.d.hub.broker.pending_count(), 0);
    e.d.stop().await;
}

#[tokio::test]
async fn challenge_looks_the_same_for_paired_and_new_keys() {
    let e = env().await;
    let a = paired(&e, "a").await;
    let key = a.key();
    drop(a);
    let mut known = TestClient::connect(&e.url, "a").await.unwrap().with_key(key);
    known.send_hello().await.unwrap();
    let ch1 = known.recv(T).await.unwrap();
    let mut fresh = TestClient::connect(&e.url, "b").await.unwrap();
    fresh.send_hello().await.unwrap();
    let ch2 = fresh.recv(T).await.unwrap();
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys(&ch1), keys(&ch2));
    assert_eq!(ch2["type"], "pairing.challenge");
    assert_eq!(ch2["protocol"], 1);
    let nonce = ch2["nonce"].as_str().unwrap();
    assert!((16..=128).contains(&nonce.len()) && nonce.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    assert_eq!(ch2["message"], format!("meshcore-local-api-pair-v1:{nonce}"));
    assert!(is_fingerprint(ch2["fingerprint"].as_str().unwrap()));
    e.d.stop().await;
}

#[tokio::test]
async fn signature_over_the_old_pairing_string_is_refused() {
    let e = env().await;
    let mut c = TestClient::connect(&e.url, "old").await.unwrap();
    c.send_hello().await.unwrap();
    let ch = c.recv(T).await.unwrap();
    let sig = c.sign(&format!("meshcore-open-pair-v1:{}", ch["nonce"].as_str().unwrap()), true);
    c.send_json(json!({"type":"pair","signature":sig})).await.unwrap();
    let r = c.recv(T).await.unwrap();
    assert_eq!(r["error"]["code"], "unauthorized");
    assert_eq!(c.expect_close(T).await, Some(4003));
    assert_eq!(e.d.hub.broker.pending_count(), 0, "no operator prompt for a bad signature");
    e.d.stop().await;
}

#[tokio::test]
async fn bad_signature_is_unauthorized_and_closes_4003() {
    let e = env().await;
    let mut c = TestClient::connect(&e.url, "x").await.unwrap();
    c.send_hello().await.unwrap();
    let ch = c.recv(T).await.unwrap();
    let sig = c.sign(&format!("{}tampered", ch["message"].as_str().unwrap()), true);
    c.send_json(json!({"type":"pair","signature":sig})).await.unwrap();
    let r = c.recv(T).await.unwrap();
    assert_eq!(r["type"], "error");
    assert_eq!(r["error"]["code"], "unauthorized");
    assert!(r.get("id").is_none());
    assert_eq!(c.expect_close(T).await, Some(4003));
    e.d.stop().await;
}

#[tokio::test]
async fn invalid_public_key_is_bad_request_and_closes_4003() {
    let e = env().await;
    let mut c = TestClient::connect(&e.url, "x").await.unwrap();
    c.send_json(json!({"type":"hello","client":{"name":"x","version":"1","publicKey":b64(&[7u8; 64])}})).await.unwrap();
    assert_eq!(c.recv(T).await.unwrap()["error"]["code"], "bad_request");
    assert_eq!(c.expect_close(T).await, Some(4003));
    e.d.stop().await;
}

#[tokio::test]
async fn out_of_order_frames_close_4001() {
    let e = env().await;
    let mut c = TestClient::connect(&e.url, "x").await.unwrap();
    c.send_json(json!({"id":1,"method":"device.info"})).await.unwrap();
    assert_eq!(c.recv(T).await.unwrap()["error"]["code"], "unauthorized");
    assert_eq!(c.expect_close(T).await, Some(4001));

    let mut c = TestClient::connect(&e.url, "x").await.unwrap();
    c.send_json(json!({"type":"pair","signature":"AAAA"})).await.unwrap();
    assert_eq!(c.expect_close(T).await, Some(4001));

    let mut c = TestClient::connect(&e.url, "x").await.unwrap();
    c.send_hello().await.unwrap();
    c.recv(T).await.unwrap();
    c.send_hello().await.unwrap();
    assert_eq!(c.expect_close(T).await, Some(4001));

    // Any frame while the operator is deciding is out of order; the request is withdrawn.
    let mut c = TestClient::connect(&e.url, "x").await.unwrap();
    start_pairing(&mut c).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(e.d.hub.broker.pending_count(), 1);
    c.send_json(json!({"id":1,"method":"device.info"})).await.unwrap();
    assert_eq!(c.expect_close(T).await, Some(4001));
    assert_eq!(e.d.hub.broker.pending_count(), 0);
    e.d.stop().await;
}

#[tokio::test]
async fn pair_must_arrive_within_the_hello_timeout() {
    let mut cfg = base_cfg();
    cfg.limits.hello_timeout_ms = Some(300);
    let e = env_with(cfg, FakeRadio::new()).await;
    let mut c = TestClient::connect(&e.url, "slow").await.unwrap();
    c.send_hello().await.unwrap();
    c.recv(T).await.unwrap();
    assert_eq!(c.expect_close(T).await, Some(4001));
    e.d.stop().await;
}

#[tokio::test]
async fn denied_and_unanswered_pairing_close_4003() {
    let mut cfg = base_cfg();
    cfg.pairing.timeout_secs = 1;
    let e = env_with(cfg, FakeRadio::new()).await;
    let mut c = TestClient::connect(&e.url, "d").await.unwrap();
    start_pairing(&mut c).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    e.d.hub.resolve_pairing(&c.fingerprint(), false, vec![]).unwrap();
    assert_eq!(c.recv(T).await.unwrap()["error"]["code"], "unauthorized");
    assert_eq!(c.expect_close(T).await, Some(4003));
    assert!(e.d.hub.store.list_clients().unwrap().is_empty());

    // Nobody answers: the request ends after the timeout.
    let mut c = TestClient::connect(&e.url, "t").await.unwrap();
    start_pairing(&mut c).await;
    assert_eq!(c.recv(Duration::from_secs(4)).await.unwrap()["error"]["code"], "unauthorized");
    assert_eq!(c.expect_close(T).await, Some(4003));
    e.d.stop().await;
}

#[tokio::test]
async fn pairing_pending_and_pairing_rate_limits() {
    let mut cfg = base_cfg();
    cfg.pairing.max_pending = 3;
    cfg.pairing.per_minute = 4;
    cfg.pairing.timeout_secs = 30;
    cfg.limits.max_pending_clients = Some(10);
    let e = env_with(cfg, FakeRadio::new()).await;

    async fn ask(e: &Env, key: Option<p256::ecdsa::SigningKey>) -> (TestClient, Option<Value>) {
        let mut c = TestClient::connect(&e.url, "k").await.unwrap();
        if let Some(k) = key {
            c = c.with_key(k);
        }
        start_pairing(&mut c).await;
        match c.recv(Duration::from_millis(300)).await {
            Err(ClientError::Timeout) => (c, None),
            Ok(v) => (c, Some(v)),
            Err(e) => panic!("{e:?}"),
        }
    }
    let (c1, r) = ask(&e, None).await;
    assert!(r.is_none());
    // The same key while its request is open.
    let (c1b, r) = ask(&e, Some(c1.key())).await;
    assert_eq!(r.unwrap()["error"]["code"], "pairing_pending");
    drop(c1b);
    let (_c2, r) = ask(&e, None).await;
    assert!(r.is_none());
    let (_c3, r) = ask(&e, None).await;
    assert!(r.is_none());
    // A fourth waiting request is over the limit of three.
    let (_c4, r) = ask(&e, None).await;
    assert_eq!(r.unwrap()["error"]["code"], "rate_limited");
    assert_eq!(e.d.hub.broker.pending_count(), 3);
    e.d.stop().await;
}

#[tokio::test]
async fn config_allowlist_pairs_without_approval() {
    let probe = {
        let e = env().await;
        let c = TestClient::connect(&e.url, "bridge").await.unwrap();
        e.d.stop().await;
        c
    };
    let mut cfg = base_cfg();
    cfg.pairing.allow.push(meshcored::config::AllowedClient {
        name: "bridge".into(),
        public_key: probe.public_key_b64(),
        permissions: vec![],
    });
    let e = env_with(cfg, FakeRadio::new()).await;
    let mut c = TestClient::connect(&e.url, "bridge").await.unwrap().with_key(probe.key());
    assert_eq!(c.handshake(true, T).await.unwrap()["type"], "hello");
    assert_eq!(e.d.hub.clients_json()[0]["source"], "config");
    assert!(e.d.hub.revoke(&c.fingerprint()).unwrap_err().contains("config"));
    e.d.stop().await;
}

#[tokio::test]
async fn connection_limits_paired_and_unpaired() {
    let mut cfg = base_cfg();
    cfg.limits.max_clients = Some(2);
    cfg.limits.max_pending_clients = Some(2);
    let e = env_with(cfg, FakeRadio::new()).await;
    let _a = paired(&e, "a").await;
    let _b = paired(&e, "b").await;
    let mut c = TestClient::connect(&e.url, "c").await.unwrap();
    let r = pair(&e, &mut c, true).await;
    assert_eq!(r["type"], "error");
    assert_eq!(r["error"]["code"], "too_many_clients");
    assert_eq!(c.expect_close(T).await, Some(4013));

    // Two connections stuck in the handshake use up the unpaired slots; a third gets HTTP 503.
    let mut p1 = TestClient::connect(&e.url, "p1").await.unwrap();
    p1.send_hello().await.unwrap();
    let mut p2 = TestClient::connect(&e.url, "p2").await.unwrap();
    p2.send_hello().await.unwrap();
    p1.recv(T).await.unwrap();
    p2.recv(T).await.unwrap();
    assert_eq!(http_status(TestClient::connect_raw(&e.url, None).await), 503);
    e.d.stop().await;
}

#[tokio::test]
async fn revoke_closes_connections_4003_forgets_data_and_asks_again() {
    let mut cfg = base_cfg();
    cfg.pairing.key_interval_secs = 0; // the 30 s per-key interval would otherwise refuse the new request
    let e = env_with(cfg, FakeRadio::new().with_channels(&["Public", "#roadstr"])).await;
    let mut c = paired(&e, "gone").await;
    let key = c.key();
    ok(&mut c, "events.subscribe", json!({"channel":"#roadstr","dataTypes":[336]})).await;
    e.radio.inject_channel_data("#roadstr", 336, b"x", RxMeta::default());
    next_event(&mut c).await;
    assert_eq!(e.d.hub.store.archive_len().unwrap(), 1);
    assert_eq!(e.d.hub.revoke(&c.fingerprint()).unwrap(), 1);
    assert_eq!(c.expect_close(T).await, Some(4003));
    assert_eq!(e.d.hub.store.archive_len().unwrap(), 0, "frames only it wanted are gone");
    // Its next connection needs approval again.
    let mut again = TestClient::connect(&e.url, "gone").await.unwrap().with_key(key);
    start_pairing(&mut again).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(e.d.hub.broker.pending_count(), 1);
    e.d.stop().await;
}

// ------------------------------------------------------------------------- read methods

#[tokio::test]
async fn device_info_channels_contacts_regions_and_malformed_input() {
    let e = env().await;
    e.radio.add_contact(mc_radio::Contact { pubkey: "cd".repeat(32), name: Some("Alice".into()), kind: 1, last_seen: None });
    let mut c = paired(&e, "c").await;
    let r = ok(&mut c, "device.info", json!({})).await;
    assert_eq!((r["connected"].clone(), r["name"].clone(), r["firmwareVerCode"].clone()), (json!(true), json!("fake-node"), json!(11)));
    assert_eq!((r["batteryMv"].clone(), r["radio"]["freqHz"].clone()), (json!(4012), json!(869525000)));
    assert_eq!((r["channels"][1]["name"].clone(), r["channels"][1]["index"].clone()), (json!("#roadstr"), json!(1)));
    assert_eq!(r["channels"][0]["isPublic"], true);
    let r = ok(&mut c, "channels.list", json!({})).await;
    assert_eq!(r["channels"].as_array().unwrap().len(), 2);
    assert!(r["channels"][0].get("storageId").is_some());
    assert_eq!(ok(&mut c, "contacts.list", json!({"limit": 10})).await["contacts"][0]["name"], "Alice");
    assert_eq!(err_code(&mut c, "contacts.list", json!({"limit": "x"})).await, "bad_request");
    let r = ok(&mut c, "regions.list", json!({})).await;
    assert!(r["regions"].as_array().unwrap().iter().any(|x| x["name"] == "sk-ba"));
    let r = ok(&mut c, "regions.resolve", json!({"lat":48.15,"lon":17.11})).await;
    assert_eq!(r["region"]["name"], "sk-ba");
    assert!(r["region"]["distanceKm"].as_f64().unwrap() < 5.0);
    assert_eq!(ok(&mut c, "regions.resolve", json!({"lat":0.0,"lon":0.0})).await["region"], Value::Null);
    assert_eq!(err_code(&mut c, "regions.resolve", json!({"lat":91.0,"lon":0.0})).await, "coordinate_range");
    assert_eq!(err_code(&mut c, "regions.resolve", json!({"lat":1.0})).await, "bad_request");
    assert_eq!(err_code(&mut c, "nope.nothing", json!({})).await, "unknown_method");

    // Bad JSON: error without id, the connection stays open.
    c.ws.send(Message::Text("{oops".into())).await.unwrap();
    let r = c.recv(T).await.unwrap();
    assert_eq!((r["type"].clone(), r["error"]["code"].clone()), (json!("error"), json!("bad_request")));
    ok(&mut c, "device.info", json!({})).await;
    // Missing method keeps the id.
    c.send_json(json!({"id": 99})).await.unwrap();
    let r = c.recv(T).await.unwrap();
    assert_eq!((r["id"].clone(), r["error"]["code"].clone()), (json!(99), json!("bad_request")));
    // Any JSON value works as an id.
    c.send_json(json!({"id": "abc", "method": "channels.list"})).await.unwrap();
    assert_eq!(c.recv(T).await.unwrap()["id"], "abc");
    e.d.stop().await;
}

// ------------------------------------------------------------------------- subscriptions and events

#[tokio::test]
async fn subscribe_delivers_filtered_channel_data_with_extension_fields() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    let r = ok(&mut c, "events.subscribe", json!({"events":["channel.data"],"channel":"#roadstr","dataTypes":[336]})).await;
    assert_eq!(r["subscriptionId"], "s1");
    e.radio.inject_channel_data("#roadstr", 335, b"other type", RxMeta::default());
    e.radio.inject_channel_data("Public", 336, b"other channel", RxMeta::default());
    e.radio.inject_channel_data(
        "#roadstr",
        336,
        b"hello",
        RxMeta {
            snr_db: Some(-7.25),
            rssi_dbm: Some(-101),
            hops: Some(2),
            path: Some(vec![0xAB, 0xCD]),
            path_hash_size: Some(1),
            route_type: Some(mc_radio::RouteType::Flood),
            ..Default::default()
        },
    );
    let frame = next_event(&mut c).await;
    assert_eq!(frame["subscriptionId"], "s1");
    let ev = &frame["event"];
    assert_eq!((ev["type"].clone(), ev["channel"].clone(), ev["channelIndex"].clone()), (json!("channel.data"), json!("#roadstr"), json!(1)));
    assert_eq!((ev["dataType"].clone(), ev["payload"].clone()), (json!(336), json!(b64(b"hello"))));
    assert_eq!((ev["snrDb"].clone(), ev["rssiDbm"].clone(), ev["hops"].clone()), (json!(-7.25), json!(-101), json!(2)));
    assert_eq!((ev["path"].clone(), ev["pathHashSize"].clone(), ev["routeType"].clone()), (json!("abcd"), json!(1), json!("flood")));
    assert_eq!(ev["outgoing"], false);
    assert!(ev["receivedAt"].as_str().unwrap().ends_with('Z'));
    assert!(ev.get("snr").is_none() && ev.get("rssi").is_none(), "the names are snrDb and rssiDbm");
    assert!(matches!(c.recv(Duration::from_millis(200)).await, Err(ClientError::Timeout)), "the other two frames were filtered");
    e.d.stop().await;
}

#[tokio::test]
async fn text_advert_and_direct_events_and_the_default_event_set() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    ok(&mut c, "events.subscribe", json!({})).await;
    e.radio.inject(mc_radio::RadioEvent::ChannelText {
        channel: "Public".into(),
        channel_index: 0,
        sender_name: "Bob".into(),
        sender_key_hex: None,
        text: "hi".into(),
        sent_at_ms: 1_700_000_000_000,
        message_id: "m1".into(),
        meta: RxMeta { snr_db: Some(5.5), rssi_dbm: Some(-90), ..Default::default() },
    });
    let ev = next_event(&mut c).await["event"].clone();
    assert_eq!((ev["type"].clone(), ev["senderName"].clone(), ev["senderKeyHex"].clone()), (json!("channel.text"), json!("Bob"), Value::Null));
    assert_eq!((ev["snrDb"].clone(), ev["rssiDbm"].clone()), (json!(5.5), json!(-90)));
    assert_eq!(ev["sentAt"], "2023-11-14T22:13:20.000Z");
    e.radio.inject(mc_radio::RadioEvent::Advert { pubkey: "ab".repeat(32), name: None, node_type: 2, last_seen_ms: None });
    let ev = next_event(&mut c).await["event"].clone();
    assert_eq!((ev["type"].clone(), ev["name"].clone(), ev["lastSeen"].clone()), (json!("advert"), Value::Null, Value::Null));
    e.radio.inject(mc_radio::RadioEvent::DirectText {
        pubkey: "ab".repeat(32),
        name: Some("A".into()),
        sender_ambiguous: false,
        text: "dm".into(),
        sent_at_ms: 1,
        message_id: "m2".into(),
        meta: RxMeta::default(),
    });
    assert_eq!(next_event(&mut c).await["event"]["type"], "direct.text");
    e.d.stop().await;
}

#[tokio::test]
async fn subscribe_validation_and_filters() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"channel":"#nope"})).await, "unknown_channel");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"events":["bogus"]})).await, "bad_request");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"events":["packet.raw"]})).await, "unsupported");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"events":"channel.data"})).await, "bad_request");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"dataTypes":[0]})).await, "invalid_data_type");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"dataTypes":[70000]})).await, "invalid_data_type");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"dataTypes":["a"]})).await, "bad_request");
    let many: Vec<u32> = (1..=33).collect();
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"dataTypes":many})).await, "bad_request");
    let ok32: Vec<u32> = (1..=32).collect();
    ok(&mut c, "events.subscribe", json!({"dataTypes":ok32})).await;
    let many: Vec<String> = (0..33).map(|i| format!("{i:064x}")).collect();
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"pubkeys":many})).await, "bad_request");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"since":"yesterday"})).await, "bad_request");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"channel":true})).await, "bad_request");
    // Slot number as a string and as an integer; an unknown integer slot is not an error.
    ok(&mut c, "events.subscribe", json!({"channel":"1"})).await;
    ok(&mut c, "events.subscribe", json!({"channel":1})).await;
    ok(&mut c, "events.subscribe", json!({"channel":9})).await;
    assert_eq!(err_code(&mut c, "events.unsubscribe", json!({"subscriptionId":"zzz"})).await, "bad_request");
    ok(&mut c, "events.unsubscribe", json!({"subscriptionId":"s1"})).await;
    assert_eq!(err_code(&mut c, "events.unsubscribe", json!({"subscriptionId":"s1"})).await, "bad_request");
    e.d.stop().await;

    // `channel` drops direct messages and adverts.
    let e = env().await;
    let mut c = paired(&e, "c").await;
    ok(&mut c, "events.subscribe", json!({"channel":"Public"})).await;
    e.radio.inject(mc_radio::RadioEvent::Advert { pubkey: "ab".repeat(32), name: None, node_type: 2, last_seen_ms: None });
    assert!(matches!(c.recv(Duration::from_millis(200)).await, Err(ClientError::Timeout)));
    e.d.stop().await;
}

#[tokio::test]
async fn sixteen_subscriptions_then_rate_limited() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    for _ in 0..16 {
        ok(&mut c, "events.subscribe", json!({})).await;
    }
    assert_eq!(err_code(&mut c, "events.subscribe", json!({})).await, "rate_limited");
    ok(&mut c, "events.unsubscribe", json!({"subscriptionId":"s3"})).await;
    ok(&mut c, "events.subscribe", json!({})).await;
    e.d.stop().await;
}

#[tokio::test]
async fn pubkeys_filter_keeps_only_direct_messages_and_adverts_from_those_keys() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    let want = "ab".repeat(32);
    ok(&mut c, "events.subscribe", json!({"pubkeys":[want.to_uppercase()]})).await;
    e.radio.inject(mc_radio::RadioEvent::Advert { pubkey: "cd".repeat(32), name: None, node_type: 1, last_seen_ms: None });
    e.radio.inject_channel_data("Public", 5, b"x", RxMeta::default());
    e.radio.inject(mc_radio::RadioEvent::Advert { pubkey: want.clone(), name: Some("n".into()), node_type: 1, last_seen_ms: None });
    assert_eq!(next_event(&mut c).await["event"]["pubkey"], want);
    assert!(matches!(c.recv(Duration::from_millis(200)).await, Err(ClientError::Timeout)));
    e.d.stop().await;
}

// ------------------------------------------------------------------------- sends

#[tokio::test]
async fn send_data_reaches_the_radio_and_is_announced_as_outgoing_but_not_archived() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.data"],"channel":"#roadstr"})).await;
    let r = ok(&mut c, "channel.sendData", json!({"channel":"#roadstr","dataType":336,"payload":b64(&[1,2,3])})).await;
    assert_eq!(r["queued"], true);
    assert!(r["sendId"].as_str().is_some_and(|s| s.starts_with('s')), "sendId is part of the extension: {r}");
    assert_eq!(
        e.radio.sent(),
        vec![Sent::ChannelData { channel: 1, data_type: 336, payload: vec![1, 2, 3], opts: Default::default() }]
    );
    let ev = next_event(&mut c).await["event"].clone();
    assert_eq!((ev["outgoing"].clone(), ev["payload"].clone()), (json!(true), json!(b64(&[1, 2, 3]))));
    assert_eq!((ev["hops"].clone(), ev["snrDb"].clone()), (Value::Null, Value::Null));
    assert_eq!(e.d.hub.store.archive_len().unwrap(), 0);
    // By slot number as a string; unpadded base64 is accepted.
    ok(&mut c, "channel.sendData", json!({"channel":"1","dataType":1,"payload":"AQI"})).await;
    e.d.stop().await;
}

#[tokio::test]
async fn send_validation_and_error_codes() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    let p = b64(&[1]);
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"dataType":1,"payload":p})).await, "bad_request");
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#nope","dataType":1,"payload":p})).await, "unknown_channel");
    for dt in [json!(0), json!(65536), json!(-1)] {
        assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#roadstr","dataType":dt,"payload":p})).await, "invalid_data_type");
    }
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#roadstr","dataType":"x","payload":p})).await, "bad_request");
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#roadstr","dataType":1,"payload":""})).await, "bad_request");
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#roadstr","dataType":1,"payload":"@@@"})).await, "bad_request");
    let r = c.call("channel.sendData", json!({"channel":"#roadstr","dataType":1,"payload":b64(&[0u8;164])})).await.unwrap();
    assert_eq!(r["error"]["code"], "payload_too_large");
    let m = r["error"]["message"].as_str().unwrap();
    assert!(m.contains("164") && m.contains("163"), "{m}");
    ok(&mut c, "channel.sendData", json!({"channel":"#roadstr","dataType":65535,"payload":b64(&[0u8;163])})).await;
    assert_eq!(err_code(&mut c, "channel.sendText", json!({"channel":"#roadstr","text":""})).await, "bad_request");
    assert_eq!(err_code(&mut c, "channel.sendText", json!({"channel":"#roadstr","text":"x".repeat(2001)})).await, "bad_request");
    ok(&mut c, "channel.sendText", json!({"channel":"#roadstr","text":"x".repeat(2000)})).await;
    assert_eq!(err_code(&mut c, "direct.sendText", json!({"pubkey":"ab".repeat(32),"text":"hi"})).await, "unknown_contact");
    assert_eq!(err_code(&mut c, "direct.sendText", json!({"text":"hi"})).await, "bad_request");

    // Regions: unknown_region for a well-formed name, bad_request for anything else.
    let text = |region: Value| json!({"channel":"#roadstr","text":"a","region":region});
    assert_eq!(err_code(&mut c, "channel.sendText", text(json!("xx-yy"))).await, "unknown_region");
    for bad in [json!("!sk"), json!("Has Space"), json!(5), json!("")] {
        assert_eq!(err_code(&mut c, "channel.sendText", text(bad)).await, "bad_request");
    }
    ok(&mut c, "channel.sendText", text(json!("sk-ba"))).await;
    assert!(matches!(e.radio.sent().last().unwrap(), Sent::ChannelText { opts, .. } if opts.region.as_deref() == Some("sk-ba")));

    e.radio.fail_next(RadioError::Radio("busy".into()));
    assert_eq!(err_code(&mut c, "channel.sendText", json!({"channel":"#roadstr","text":"a"})).await, "radio_error");
    ok(&mut c, "advert.send", json!({})).await;
    ok(&mut c, "advert.send", json!({"flood": false})).await;
    let sent = e.radio.sent();
    assert!(sent.contains(&Sent::Advert { flood: true }) && sent.contains(&Sent::Advert { flood: false }));
    e.d.stop().await;
}

#[tokio::test]
async fn direct_text_resolves_a_contact_by_full_key_or_prefix() {
    let e = env().await;
    let pk = "cd".repeat(32);
    e.radio.add_contact(mc_radio::Contact { pubkey: pk.clone(), name: Some("Alice".into()), kind: 1, last_seen: None });
    let mut c = paired(&e, "c").await;
    ok(&mut c, "events.subscribe", json!({"events":["direct.text"]})).await;
    ok(&mut c, "direct.sendText", json!({"pubkey":pk.to_uppercase(),"text":"hi"})).await;
    ok(&mut c, "direct.sendText", json!({"pubkey":&pk[..16],"text":"hi2"})).await;
    let sent = e.radio.sent();
    assert_eq!(sent.len(), 2);
    assert!(matches!(&sent[1], Sent::DirectText { pubkey, text } if *pubkey == pk && text == "hi2"));
    let ev = next_event(&mut c).await["event"].clone();
    assert_eq!((ev["outgoing"].clone(), ev["text"].clone()), (json!(true), json!("hi")));
    e.d.stop().await;
}

#[tokio::test]
async fn outgoing_text_is_announced_when_it_is_queued() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.text"]})).await;
    ok(&mut c, "channel.sendText", json!({"channel":"Public","text":"from api"})).await;
    let ev = next_event(&mut c).await["event"].clone();
    assert_eq!((ev["type"].clone(), ev["outgoing"].clone(), ev["text"].clone()), (json!("channel.text"), json!(true), json!("from api")));
    assert_eq!(ev["senderName"], "fake-node");
    e.d.stop().await;
}

#[tokio::test]
async fn path_extension_is_validated_and_gated_by_capabilities() {
    let e = env().await; // fake: tx_path_data yes, tx_path_text no
    let mut c = paired(&e, "c").await;
    let p = b64(&[1]);
    let data = |extra: Value| {
        let mut v = json!({"channel":"#roadstr","dataType":1,"payload":p});
        v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        v
    };
    ok(&mut c, "channel.sendData", data(json!({"path":"abcd","pathHashSize":2}))).await;
    ok(&mut c, "channel.sendData", data(json!({"path":""}))).await;
    ok(&mut c, "channel.sendData", data(json!({}))).await;
    let sent = e.radio.sent();
    let path = |i: usize| match &sent[i] {
        Sent::ChannelData { opts, .. } => opts.path.clone(),
        _ => panic!(),
    };
    assert_eq!(path(0), Some(mc_radio::PathSpec { bytes: vec![0xab, 0xcd], hash_size: 2 }));
    assert_eq!(path(1), Some(mc_radio::PathSpec { bytes: vec![], hash_size: 1 }), "empty path = zero-hop");
    assert_eq!(path(2), None, "no path = flood");
    for bad in [json!({"path":"abc"}), json!({"path":"abcdef","pathHashSize":2}), json!({"path":"ab","pathHashSize":4}), json!({"path":5})] {
        assert_eq!(err_code(&mut c, "channel.sendData", data(bad)).await, "bad_request");
    }
    assert_eq!(err_code(&mut c, "channel.sendText", json!({"channel":"#roadstr","text":"x","path":"ab"})).await, "unsupported");
    e.d.stop().await;
}

#[tokio::test]
async fn capabilities_decide_what_is_unsupported() {
    let caps = Capabilities {
        raw_rx: false,
        raw_tx: false,
        rx_path: false,
        rx_meta: false,
        tx_path_data: false,
        tx_path_text: false,
        direct_text: false,
        tx_result: false,
        airtime: false,
        duty_cap: false,
        noise_floor: false,
        rx_scope: false,
        rx_queued: false,
        reboot: false,
        max_payload: 100,
    };
    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#a"]).with_capabilities(caps)).await;
    let mut c = TestClient::connect(&e.url, "c").await.unwrap();
    let hello = pair(&e, &mut c, true).await;
    assert_eq!(hello["capabilities"], json!(["advert_send", "regions", "channels_join", "replay", "replay_text", "radio_stats", "tx_now", "airtime", "duty_cap"]));
    assert_eq!(hello["eventTypes"], json!(["channel.text", "channel.data"]));
    assert_eq!(err_code(&mut c, "contacts.list", json!({})).await, "unsupported");
    assert_eq!(err_code(&mut c, "direct.sendText", json!({"pubkey":"ab".repeat(32),"text":"x"})).await, "unsupported");
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#a","dataType":1,"payload":b64(&[0u8;101])})).await, "payload_too_large");
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#a","dataType":1,"payload":b64(&[1]),"path":"ab"})).await, "unsupported");
    e.d.stop().await;
}

#[tokio::test]
async fn old_firmware_cannot_send_channel_data() {
    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#a"]).with_firmware(9)).await;
    let mut c = paired(&e, "c").await;
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#a","dataType":1,"payload":b64(&[1])})).await, "unsupported_firmware");
    ok(&mut c, "channel.sendText", json!({"channel":"#a","text":"text still works"})).await;
    e.d.stop().await;
}

#[tokio::test]
async fn send_rate_limits_and_refused_sends_do_not_count() {
    let mut cfg = base_cfg();
    cfg.limits.min_send_gap_ms = Some(2000);
    let e = env_with(cfg, FakeRadio::new().with_channels(&["#a"])).await;
    let mut c = paired(&e, "c").await;
    // Over minSendGapExemptBytes (32), so the gap applies.
    let send = json!({"channel":"#a","dataType":1,"payload":b64(&[1; 33])});
    let ack = json!({"channel":"#a","dataType":0xFF4C,"payload":b64(&[2; 32])});
    // A send the radio refuses does not start the 2 s gap.
    e.radio.fail_next(RadioError::Radio("no".into()));
    assert_eq!(err_code(&mut c, "channel.sendData", send.clone()).await, "radio_error");
    ok(&mut c, "channel.sendData", send.clone()).await;
    assert_eq!(err_code(&mut c, "channel.sendData", send.clone()).await, "rate_limited");
    // A small payload (an ACK) may follow closer than the gap.
    ok(&mut c, "channel.sendData", ack.clone()).await;
    assert_eq!(err_code(&mut c, "channel.sendText", json!({"channel":"#a","text":"x"})).await, "rate_limited");
    tokio::time::sleep(Duration::from_millis(2100)).await;
    ok(&mut c, "channel.sendData", send.clone()).await;
    // Another client has its own quota.
    let mut d = paired(&e, "d").await;
    ok(&mut d, "channel.sendData", send.clone()).await;
    e.d.stop().await;

    // 30 per minute.
    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#a"])).await;
    let mut c = paired(&e, "c").await;
    for _ in 0..30 {
        ok(&mut c, "channel.sendData", send.clone()).await;
    }
    // The exemption is only from the gap, not from the per-minute quota.
    assert_eq!(err_code(&mut c, "channel.sendData", ack.clone()).await, "rate_limited");
    assert_eq!(err_code(&mut c, "channel.sendData", send.clone()).await, "rate_limited");
    e.d.stop().await;
}

#[tokio::test]
async fn at_most_eight_sends_wait_in_the_scheduler() {
    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#a"])).await;
    e.radio.set_send_delay(Duration::from_millis(400));
    let mut c = paired(&e, "c").await;
    let p = b64(&[1]);
    for i in 0..10 {
        c.send_json(json!({"id":100+i,"method":"channel.sendData","params":{"channel":"#a","dataType":1,"payload":p}})).await.unwrap();
    }
    let (mut accepted, mut limited) = (0, 0);
    for _ in 0..10 {
        let r = c.recv(Duration::from_secs(10)).await.unwrap();
        if r["ok"] == true {
            accepted += 1;
        } else {
            assert_eq!(r["error"]["code"], "rate_limited");
            limited += 1;
        }
    }
    assert_eq!((accepted, limited), (8, 2));
    e.d.stop().await;
}

// ------------------------------------------------------------------------- device state and join

#[tokio::test]
async fn radio_disconnect_pushes_device_once_and_subscriptions_survive() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    ok(&mut c, "events.subscribe", json!({"channel":"#roadstr"})).await;
    e.radio.set_connected(false);
    let push = c.next_frame(T).await.unwrap();
    assert_eq!((push["type"].clone(), push["device"]["connected"].clone(), push["channels"].clone()), (json!("device"), json!(false), json!([])));
    let send = json!({"channel":"#roadstr","dataType":1,"payload":b64(&[1])});
    assert_eq!(err_code(&mut c, "channel.sendData", send).await, "not_connected");
    assert_eq!(err_code(&mut c, "advert.send", json!({})).await, "not_connected");
    assert_eq!(err_code(&mut c, "events.subscribe", json!({"channel":"#roadstr"})).await, "unknown_channel");
    assert_eq!(err_code(&mut c, "channels.join", json!({"name":"#new"})).await, "not_connected");
    // Identical state is not pushed again.
    e.radio.set_connected(false);
    e.radio.set_connected(true);
    let push = c.next_frame(T).await.unwrap();
    assert_eq!((push["type"].clone(), push["device"]["connected"].clone()), (json!("device"), json!(true)));
    assert_eq!(push["channels"].as_array().unwrap().len(), 2);
    assert!(matches!(c.recv(Duration::from_millis(300)).await, Err(ClientError::Timeout)), "no repeat");
    e.radio.inject_channel_data("#roadstr", 1, b"x", RxMeta::default());
    assert_eq!(next_event(&mut c).await["event"]["type"], "channel.data");
    e.d.stop().await;
}

#[tokio::test]
async fn join_existing_auto_join_policy_and_errors() {
    let mut cfg = base_cfg();
    cfg.join.auto_join = vec!["#nostr".into()];
    cfg.join.policy = JoinPolicy::Deny;
    let radio = FakeRadio::new().with_channels(&["Public", "#roadstr", "#private"]).with_foreign_key("#private").with_max_slots(4);
    let e = env_with(cfg, radio).await;
    let mut c = paired(&e, "c").await;
    for bad in [json!({"name":"roadstr"}), json!({"name":"#Road"}), json!({"name":"#"}), json!({})] {
        assert_eq!(err_code(&mut c, "channels.join", bad).await, "invalid_params");
    }
    assert_eq!(ok(&mut c, "channels.join", json!({"name":"#roadstr"})).await, json!({"index":1,"name":"#roadstr","created":false}));
    assert_eq!(err_code(&mut c, "channels.join", json!({"name":"#other"})).await, "denied");
    // SPEC 8.4 step 3: the same name with another key is not the hashtag channel.
    assert_eq!(err_code(&mut c, "channels.join", json!({"name":"#private"})).await, "channel_conflict");
    assert_eq!(ok(&mut c, "channels.join", json!({"name":"#nostr"})).await, json!({"index":3,"name":"#nostr","created":true}));
    // `device` push with the new channel list, and the channel resolves right away.
    let push = c.next_frame(T).await.unwrap();
    assert_eq!((push["type"].clone(), push["channels"].as_array().unwrap().len()), (json!("device"), 4));
    ok(&mut c, "events.subscribe", json!({"channel":"#nostr"})).await;
    e.d.stop().await;

    let mut cfg = base_cfg();
    cfg.join.policy = JoinPolicy::Allow;
    let e = env_with(cfg, FakeRadio::new().with_channels(&["Public"]).with_max_slots(1)).await;
    let mut c = paired(&e, "c").await;
    assert_eq!(err_code(&mut c, "channels.join", json!({"name":"#x"})).await, "no_free_slot");
    e.d.stop().await;
}

#[tokio::test]
async fn join_waits_for_the_operator_and_a_disconnect_withdraws_it() {
    let e = env().await; // policy ask, no auto_join
    let mut c = paired(&e, "c").await;
    let fp = c.fingerprint();
    c.send_json(json!({"id": 50, "method":"channels.join","params":{"name":"#libretag"}})).await.unwrap();
    for _ in 0..100 {
        if !e.d.hub.broker.list().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let l = e.d.hub.broker.list();
    assert_eq!((l[0]["kind"].clone(), l[0]["channel"].clone()), (json!("join"), json!("#libretag")));
    assert!(e.d.hub.resolve_pairing(&fp, true, vec![]).is_err(), "a pairing approval must not answer a join");
    e.d.hub.resolve_join(&fp, Some("#libretag"), true).unwrap();
    let r = loop {
        let r = c.recv(T).await.unwrap();
        if r["id"] == 50 {
            break r; // a `device` push with the new channel list arrives as well
        }
    };
    assert_eq!((r["id"].clone(), r["result"]["created"].clone()), (json!(50), json!(true)));

    // Disconnecting while the request waits withdraws it.
    let mut c2 = paired(&e, "c2").await;
    c2.send_json(json!({"id": 1, "method":"channels.join","params":{"name":"#roadstr2"}})).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(e.d.hub.broker.pending_count(), 1);
    drop(c2);
    for _ in 0..100 {
        if e.d.hub.broker.pending_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(e.d.hub.broker.pending_count(), 0);

    // The operator says no.
    let mut c3 = paired(&e, "c3").await;
    c3.send_json(json!({"id": 1, "method":"channels.join","params":{"name":"#nope1"}})).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    e.d.hub.resolve_join(&c3.fingerprint(), None, false).unwrap();
    assert_eq!(c3.recv(T).await.unwrap()["error"]["code"], "denied");
    e.d.stop().await;
}

// ------------------------------------------------------------------------- archive and replay

fn epoch_ms(iso: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(iso).unwrap().timestamp_millis()
}

#[tokio::test]
async fn replay_is_ack_then_archive_oldest_first_then_live_and_since_is_inclusive() {
    let e = env().await;
    let mut c = paired(&e, "bridge").await;
    let key = c.key();
    // Subscribing with a channel registers the interest (no `since` needed).
    ok(&mut c, "events.subscribe", json!({"events":["channel.data"],"channel":"#roadstr","dataTypes":[336]})).await;
    drop(c);
    tokio::time::sleep(Duration::from_millis(100)).await;
    for i in 0..3u8 {
        e.radio.inject_channel_data("#roadstr", 336, &[i], RxMeta { snr_db: Some(-3.0), hops: Some(1), ..Default::default() });
    }
    e.radio.inject_channel_data("#roadstr", 335, b"not wanted", RxMeta::default());
    e.radio.inject_channel_data("Public", 336, b"not wanted", RxMeta::default());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(e.d.hub.store.archive_len().unwrap(), 3);

    let mut c = TestClient::connect(&e.url, "bridge").await.unwrap().with_key(key.clone());
    assert_eq!(c.handshake(true, T).await.unwrap()["type"], "hello");
    c.send_json(json!({"id":1,"method":"events.subscribe","params":{"events":["channel.data"],"channel":"#roadstr","dataTypes":[336],"since":0}}))
        .await
        .unwrap();
    let ack = c.recv(T).await.unwrap();
    assert_eq!((ack["id"].clone(), ack["ok"].clone()), (json!(1), json!(true)), "ack comes first: {ack}");
    let mut got = vec![];
    for _ in 0..3 {
        let ev = c.recv(T).await.unwrap();
        assert_eq!(ev["subscriptionId"], "s1");
        assert_eq!((ev["event"]["snrDb"].clone(), ev["event"]["hops"].clone()), (json!(-3.0), json!(1)));
        got.push((ev["event"]["payload"].as_str().unwrap().to_string(), ev["event"]["receivedAt"].as_str().unwrap().to_string()));
    }
    assert_eq!(got.iter().map(|g| g.0.clone()).collect::<Vec<_>>(), vec![b64(&[0]), b64(&[1]), b64(&[2])]);
    assert!(got[0].1 < got[1].1 && got[1].1 < got[2].1, "receivedAt is strictly increasing: {got:?}");
    // Live events follow the replay.
    e.radio.inject_channel_data("#roadstr", 336, &[9], RxMeta::default());
    assert_eq!(c.recv(T).await.unwrap()["event"]["payload"], b64(&[9]));

    // `since` is inclusive in all three formats: ISO, epoch milliseconds, epoch seconds.
    let second = got[1].1.clone();
    let ms = epoch_ms(&second);
    for (since, expect_first) in [(json!(second), 1), (json!(ms), 1), (json!(ms / 1000), 0)] {
        let mut c2 = TestClient::connect(&e.url, "bridge").await.unwrap().with_key(key.clone());
        c2.handshake(true, T).await.unwrap();
        c2.send_json(json!({"id":1,"method":"events.subscribe","params":{"channel":"#roadstr","dataTypes":[336],"since":since}})).await.unwrap();
        c2.recv(T).await.unwrap();
        let first = c2.recv(T).await.unwrap();
        assert_eq!(first["event"]["payload"], b64(&[expect_first]), "since={since}");
        if expect_first == 1 {
            assert_eq!(first["event"]["receivedAt"], got[1].1, "the frame at `since` is delivered again");
        }
    }
    e.d.stop().await;
}

#[tokio::test]
async fn replay_only_serves_what_the_client_registered_an_interest_in() {
    let e = env().await;
    let mut a = paired(&e, "a").await;
    ok(&mut a, "events.subscribe", json!({"channel":"#roadstr","dataTypes":[336]})).await;
    e.radio.inject_channel_data("#roadstr", 336, b"x", RxMeta::default());
    next_event(&mut a).await;
    let mut b = paired(&e, "b").await;
    // b subscribes to another channel and asks for old frames: it has no interest in #roadstr/336.
    b.send_json(json!({"id":1,"method":"events.subscribe","params":{"channel":"Public","since":0}})).await.unwrap();
    assert_eq!(b.recv(T).await.unwrap()["ok"], true);
    assert!(matches!(b.recv(Duration::from_millis(300)).await, Err(ClientError::Timeout)));
    e.d.stop().await;
}

#[tokio::test]
async fn pairing_interests_and_archive_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let e = env_store(base_cfg(), FakeRadio::new().with_channels(&["Public", "#roadstr"]), Store::open(&db).unwrap()).await;
    let mut c = paired(&e, "bridge").await;
    let key = c.key();
    ok(&mut c, "events.subscribe", json!({"channel":"#roadstr"})).await;
    e.radio.inject_channel_data("#roadstr", 7, b"kept", RxMeta::default());
    next_event(&mut c).await;
    drop(c);
    e.d.stop().await;

    let e = env_store(base_cfg(), FakeRadio::new().with_channels(&["Public", "#roadstr"]), Store::open(&db).unwrap()).await;
    e.radio.inject_channel_data("#roadstr", 7, b"while the client was away", RxMeta::default());
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The key was remembered: no approval.
    let mut c = TestClient::connect(&e.url, "bridge").await.unwrap().with_key(key);
    assert_eq!(c.handshake(true, T).await.unwrap()["type"], "hello");
    c.send_json(json!({"id":1,"method":"events.subscribe","params":{"channel":"#roadstr","since":0}})).await.unwrap();
    c.recv(T).await.unwrap();
    assert_eq!(c.recv(T).await.unwrap()["event"]["payload"], b64(b"kept"));
    assert_eq!(c.recv(T).await.unwrap()["event"]["payload"], b64(b"while the client was away"));
    e.d.stop().await;
}

#[tokio::test]
async fn archive_is_limited_by_count() {
    let mut cfg = base_cfg();
    cfg.archive.max_entries = 5;
    let e = env_with(cfg, FakeRadio::new().with_channels(&["#a"])).await;
    let mut c = paired(&e, "c").await;
    ok(&mut c, "events.subscribe", json!({"channel":"#a"})).await;
    for i in 0..9u8 {
        e.radio.inject_channel_data("#a", 1, &[i], RxMeta::default());
    }
    for _ in 0..9 {
        next_event(&mut c).await;
    }
    assert_eq!(e.d.hub.store.archive_len().unwrap(), 5);
    e.d.stop().await;
}

// ------------------------------------------------------------------------- slow consumer, loopback, shutdown

#[tokio::test]
async fn output_queue_over_the_limit_closes_4013() {
    let mut cfg = base_cfg();
    cfg.limits.max_queued_bytes = Some(100); // smaller than the hello itself
    let e = env_with(cfg, FakeRadio::new()).await;
    let mut c = TestClient::connect(&e.url, "slow").await.unwrap();
    match c.handshake(true, T).await {
        Err(ClientError::Closed(code)) => assert_eq!(code, Some(4013)),
        other => panic!("expected close 4013, got {other:?}"),
    }
    e.d.stop().await;
}

#[tokio::test]
async fn loopback_fake_radio_carries_data_between_two_clients() {
    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#roadstr"]).with_loopback(true)).await;
    let mut a = paired(&e, "a").await;
    let mut b = paired(&e, "b").await;
    ok(&mut b, "events.subscribe", json!({"events":["channel.data"],"channel":"#roadstr","dataTypes":[336]})).await;
    ok(&mut a, "channel.sendData", json!({"channel":"#roadstr","dataType":336,"payload":b64(b"ping")})).await;
    let frames = [next_event(&mut b).await["event"].clone(), next_event(&mut b).await["event"].clone()];
    assert!(frames.iter().any(|f| f["outgoing"] == true));
    let rx = frames.iter().find(|f| f["outgoing"] == false).unwrap();
    assert_eq!(rx["payload"], b64(b"ping"));
    e.d.stop().await;
}

#[tokio::test]
async fn shutdown_closes_connections_with_1001() {
    let e = env().await;
    let mut c = paired(&e, "c").await;
    e.d.hub.shutdown();
    assert_eq!(c.expect_close(T).await, Some(1001));
}

#[tokio::test]
async fn a_client_that_stops_reading_is_closed_4013_instead_of_growing_memory() {
    let mut cfg = base_cfg();
    cfg.limits.max_queued_bytes = Some(32 * 1024);
    let e = env_with(cfg, FakeRadio::new().with_channels(&["#a"])).await;
    let mut slow = paired(&e, "slow").await;
    ok(&mut slow, "events.subscribe", json!({"channel":"#a"})).await;
    let payload = [7u8; 160];
    for i in 0..40_000u32 {
        e.radio.inject_channel_data("#a", 1, &payload, RxMeta::default());
        if i % 50 == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        if e.d.hub.metrics.slow_closed.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            break;
        }
    }
    assert!(e.d.hub.metrics.slow_closed.load(std::sync::atomic::Ordering::Relaxed) > 0, "server never gave up on the slow client");
    // The client eventually sees the end of the stream; the close frame is best effort when the peer is stuck.
    let mut closed = false;
    for _ in 0..200_000 {
        match slow.recv(Duration::from_secs(2)).await {
            Ok(_) => continue,
            Err(ClientError::Closed(code)) => {
                assert!(code == Some(4013) || code.is_none(), "{code:?}");
                closed = true;
                break;
            }
            Err(e) => {
                closed = matches!(e, ClientError::Other(_));
                break;
            }
        }
    }
    assert!(closed);
    // Other clients are unaffected.
    let mut ok_client = paired(&e, "fast").await;
    ok(&mut ok_client, "device.info", json!({})).await;
    e.d.stop().await;
}

#[tokio::test]
async fn control_socket_approves_pairing_lists_and_revokes() {
    use meshcored::control;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("c.sock");
    let radio = Arc::new(FakeRadio::new().with_channels(&["Public"]));
    let d = Daemon::start(base_cfg(), radio, Store::open_memory().unwrap(), Some(sock.clone())).await.unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);

    let st = control::call(&sock, json!({"cmd":"status"})).await.unwrap();
    assert_eq!((st["state"].clone(), st["mode"].clone()), (json!("ready"), json!("fake")));

    let mut c = TestClient::connect(&d.url(), "Roadbeacon").await.unwrap();
    let fp = c.fingerprint();
    start_pairing(&mut c).await;
    let mut listed = json!([]);
    for _ in 0..100 {
        listed = control::call(&sock, json!({"cmd":"pair.list"})).await.unwrap();
        if !listed.as_array().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(listed[0]["fingerprint"], fp);
    assert_eq!(listed[0]["name"], "Roadbeacon");
    // A guessed fingerprint does not match anything.
    assert!(control::call(&sock, json!({"cmd":"pair.approve","fingerprint":"0000 0000 0000 0000"})).await.is_err());
    control::call(&sock, json!({"cmd":"pair.approve","fingerprint":fp.to_lowercase(),"allow":["raw"]})).await.unwrap();
    assert_eq!(c.recv(T).await.unwrap()["type"], "hello");
    let clients = control::call(&sock, json!({"cmd":"clients.list"})).await.unwrap();
    assert_eq!(clients[0]["permissions"], json!(["raw"]));
    assert_eq!(clients[0]["connections"], 1);
    assert_eq!(control::call(&sock, json!({"cmd":"clients.revoke","fingerprint":fp})).await.unwrap()["closed"], 1);
    assert_eq!(c.expect_close(T).await, Some(4003));
    assert!(control::call(&sock, json!({"cmd":"bogus"})).await.is_err());
    d.stop().await;
    assert!(!sock.exists());
}

// ------------------------------------------------------------------------- audit 2026-11-17 (WP2)

#[tokio::test]
async fn a_full_archive_replays_without_closing_the_client_as_slow() {
    // F4: 1000 maximum-size frames are far more than the default 256 KiB output limit.
    let mut cfg = base_cfg();
    cfg.archive.max_entries = 1000;
    let e = env_with(cfg, FakeRadio::new().with_channels(&["#a"])).await;
    let mut c = paired(&e, "bridge").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.data"],"channel":"#a"})).await;
    let meta = RxMeta {
        snr_db: Some(-12.75),
        rssi_dbm: Some(-118),
        hops: Some(63),
        path: Some(vec![0xab; 64]),
        path_hash_size: Some(1),
        route_type: Some(mc_radio::RouteType::Flood),
        ..Default::default()
    };
    for batch in 0..20u16 {
        for i in 0..50u16 {
            let n = batch * 50 + i;
            let mut payload = [0x5a; 163];
            payload[..2].copy_from_slice(&n.to_be_bytes());
            e.radio.inject_channel_data("#a", 7, &payload, meta.clone());
        }
        for _ in 0..50 {
            next_event(&mut c).await;
        }
    }
    assert_eq!(e.d.hub.store.archive_len().unwrap(), 1000);
    let limit = localapi::Limits::default().max_queued_bytes;

    // A second connection with the same key (the bridge after an outage) replays everything.
    let mut again = TestClient::connect(&e.url, "bridge").await.unwrap().with_key(c.key());
    assert_eq!(again.handshake(true, T).await.unwrap()["type"], "hello");
    again.send_json(json!({"id":1,"method":"events.subscribe","params":{"channel":"#a","since":0}})).await.unwrap();
    assert_eq!(again.recv(T).await.unwrap()["ok"], true);
    let mut bytes = 0;
    for n in 0..1000u16 {
        let v = again.recv(T).await.unwrap_or_else(|e| panic!("frame {n}: {e:?}"));
        bytes += v.to_string().len();
        let p = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, v["event"]["payload"].as_str().unwrap()).unwrap();
        assert_eq!(u16::from_be_bytes([p[0], p[1]]), n, "oldest first");
    }
    assert!(bytes > limit, "the replay ({bytes} bytes) must exceed the output limit ({limit}) for this test to mean anything");
    // Live events follow the replay.
    e.radio.inject_channel_data("#a", 7, b"live", RxMeta::default());
    assert_eq!(again.recv(T).await.unwrap()["event"]["payload"], b64(b"live"));
    assert_eq!(e.d.hub.metrics.slow_closed.load(std::sync::atomic::Ordering::Relaxed), 0);
    e.d.stop().await;
}

#[tokio::test]
async fn paths_are_limited_to_63_hops_and_64_bytes() {
    // F6: the header has 6 bits for the hop count; 64 hops used to be encoded as 0.
    let e = env().await;
    let mut c = paired(&e, "c").await;
    let send = |path: String, size: u8| json!({"channel":"#roadstr","dataType":1,"payload":b64(&[1]),"path":path,"pathHashSize":size});
    ok(&mut c, "channel.sendData", send("ab".repeat(63), 1)).await;
    assert_eq!(err_code(&mut c, "channel.sendData", send("ab".repeat(64), 1)).await, "bad_request");
    ok(&mut c, "channel.sendData", send("ab".repeat(64), 2)).await; // 32 hops, 64 bytes
    assert_eq!(err_code(&mut c, "channel.sendData", send("ab".repeat(66), 2)).await, "bad_request");
    ok(&mut c, "channel.sendData", send("ab".repeat(63), 3)).await; // 21 hops, 63 bytes
    assert_eq!(err_code(&mut c, "channel.sendData", send("ab".repeat(66), 3)).await, "bad_request");
    assert_eq!(e.radio.sent().len(), 3, "only the valid paths reached the radio");
    e.d.stop().await;
}

#[tokio::test]
async fn a_numeric_channel_outside_0_to_255_is_refused() {
    // F17: it used to become "every channel".
    let e = env().await;
    let mut c = paired(&e, "c").await;
    for bad in [json!(256), json!(-1), json!(1.5)] {
        assert_eq!(err_code(&mut c, "events.subscribe", json!({"channel":bad})).await, "bad_request", "{bad}");
    }
    ok(&mut c, "events.subscribe", json!({"channel":255})).await;
    e.d.stop().await;
}

#[tokio::test]
async fn control_characters_in_the_client_identity_are_refused() {
    // F20: a newline in the name would forge log lines and operator prompts.
    let e = env().await;
    for name in ["bot\nERROR forged line", "bot\u{1b}[31m"] {
        let mut c = TestClient::connect(&e.url, name).await.unwrap();
        c.send_hello().await.unwrap();
        let r = c.recv(T).await.unwrap();
        assert_eq!(r["error"]["code"], "bad_request", "{r}");
        assert_eq!(c.expect_close(T).await, Some(4003));
    }
    assert!(e.d.hub.broker.list().is_empty(), "nothing reached the operator");
    e.d.stop().await;
}

#[tokio::test]
async fn the_upgrade_needs_a_loopback_host() {
    // F21: a DNS-rebound name is refused even without an Origin header.
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let e = env().await;
    let port = e.d.addr.port();
    let with_host = |h: String| {
        let mut req = e.url.as_str().into_client_request().unwrap();
        req.headers_mut().insert("Host", h.parse().unwrap());
        req
    };
    for bad in [format!("evil.example:{port}"), "evil.example".to_string(), format!("127.0.0.1.evil:{port}")] {
        assert_eq!(http_status(tokio_tungstenite::connect_async(with_host(bad)).await.map(|_| ())), 403);
    }
    for good in [format!("localhost:{port}"), format!("127.0.0.1:{port}"), "localhost".to_string()] {
        assert!(tokio_tungstenite::connect_async(with_host(good.clone())).await.is_ok(), "{good}");
    }
    e.d.stop().await;
}

#[test]
fn loopback_host_names() {
    use meshcored::server::is_loopback_host;
    for ok in ["127.0.0.1", "127.0.0.1:8787", "localhost", "LOCALHOST:8787", "[::1]", "[::1]:8787"] {
        assert!(is_loopback_host(ok), "{ok}");
    }
    for bad in ["", "evil.example", "127.0.0.2:8787", "localhost.evil:80", "[::2]:8787", "127.0.0.1:x", "[::1]x", "localhost:"] {
        assert!(!is_loopback_host(bad), "{bad}");
    }
}

// ------------------------------------------------------------------------- radio health (2026-11-23)

fn reboot_caps() -> Capabilities {
    Capabilities {
        raw_rx: false,
        raw_tx: false,
        rx_path: true,
        rx_meta: true,
        tx_path_data: true,
        tx_path_text: false,
        direct_text: true,
        tx_result: false,
        airtime: false,
        duty_cap: false,
        noise_floor: false,
        rx_scope: true,
        rx_queued: true,
        reboot: true,
        max_payload: 163,
    }
}

#[tokio::test]
async fn radio_stats_and_device_follow_the_live_link_state() {
    let e = env().await;
    let mut c = paired(&e, "health").await;
    e.radio.set_link(json!({"state":"ready","lateReplies":3,"slowHeartbeats":1,"unansweredHeartbeats":2,"lastHeartbeatOkAt":"2026-11-23T18:00:00.000Z"}));
    let s = ok(&mut c, "radio.stats", json!({})).await;
    assert_eq!(s["connected"], true);
    assert_eq!(s["link"]["lateReplies"], 3);
    assert_eq!(s["link"]["unansweredHeartbeats"], 2);
    assert_eq!(s["link"]["lastHeartbeatOkAt"], "2026-11-23T18:00:00.000Z");
    // The driver loses the link and no event reaches the hub: what is read now still says so.
    e.radio.set_connected_quietly(false);
    assert_eq!(ok(&mut c, "radio.stats", json!({})).await["connected"], false);
    assert_eq!(ok(&mut c, "device.info", json!({})).await["connected"], false);
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"Public","dataType":1,"payload":b64(&[1])})).await, "not_connected");
    let mut late = TestClient::connect(&e.url, "late").await.unwrap();
    let hello = pair(&e, &mut late, true).await;
    assert_eq!(hello["device"]["connected"], false, "{hello}");
    // ...and the push follows within the recheck interval.
    let push = loop {
        let v = c.next_frame(Duration::from_secs(8)).await.unwrap();
        if v["type"] == "device" {
            break v;
        }
    };
    assert_eq!(push["device"]["connected"], false);
    assert_eq!(push["channels"], json!([]));
    // Back: pushed at once on the state event.
    e.radio.set_connected(true);
    let push = loop {
        let v = c.next_frame(T).await.unwrap();
        if v["type"] == "device" {
            break v;
        }
    };
    assert_eq!(push["device"]["connected"], true);
    e.d.stop().await;
}

#[tokio::test]
async fn radio_reboot_needs_the_capability_and_a_minute_between() {
    let e = env().await;
    let mut c = paired(&e, "plain").await;
    assert_eq!(err_code(&mut c, "radio.reboot", json!({})).await, "unsupported");
    e.d.stop().await;

    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#libretag"]).with_capabilities(reboot_caps())).await;
    let mut c = TestClient::connect(&e.url, "r").await.unwrap();
    let hello = pair(&e, &mut c, true).await;
    let caps: Vec<&str> = hello["capabilities"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    for want in ["radio_reboot", "rx_scope", "rx_queued", "tx_now"] {
        assert!(caps.contains(&want), "{want} in {caps:?}");
    }
    assert_eq!(ok(&mut c, "radio.reboot", json!({})).await, json!({"rebooting": true}));
    assert_eq!(e.radio.reboot_count(), 1);
    assert_eq!(err_code(&mut c, "radio.reboot", json!({})).await, "rate_limited");
    e.d.stop().await;

    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#libretag"]).with_capabilities(reboot_caps())).await;
    let mut c = paired(&e, "away").await;
    e.radio.set_connected(false);
    assert_eq!(err_code(&mut c, "radio.reboot", json!({})).await, "not_connected");
    e.d.stop().await;
}

#[tokio::test]
async fn the_second_command_type_and_the_receive_fields_reach_the_subscriber() {
    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["Public", "#libretag"]).with_capabilities(reboot_caps())).await;
    let mut c = paired(&e, "bridge").await;
    ok(&mut c, "events.subscribe", json!({"events":["channel.data"],"channel":"#libretag","dataTypes":[0xFF4C, 0xFF6C]})).await;
    let meta = RxMeta {
        snr_db: Some(-4.0),
        route_type: Some(mc_radio::RouteType::TFlood),
        hops: Some(1),
        transport_code: Some(17193),
        scope: Some("sk".into()),
        queued: true,
        ..Default::default()
    };
    e.radio.inject_channel_data("#libretag", 0xFF6C, b"cmd", meta);
    let ev = next_event(&mut c).await["event"].clone();
    assert_eq!(ev["dataType"], 0xFF6C);
    assert_eq!((ev["routeType"].as_str(), ev["transportCode"].as_u64(), ev["scope"].as_str()), (Some("tflood"), Some(17193), Some("sk")));
    assert_eq!(ev["queued"], true);
    // A live direct one: no hop count, no scope fields, no `queued`.
    let meta = RxMeta { snr_db: Some(2.0), route_type: Some(mc_radio::RouteType::Direct), path: Some(vec![]), path_hash_size: Some(1), ..Default::default() };
    e.radio.inject_channel_data("#libretag", 0xFF4C, b"cmd", meta);
    let ev = next_event(&mut c).await["event"].clone();
    assert_eq!((ev["routeType"].as_str(), ev["hops"].clone()), (Some("direct"), Value::Null));
    for k in ["transportCode", "scope", "queued"] {
        assert!(ev.get(k).is_none(), "{k}: {ev}");
    }
    e.d.stop().await;
}

#[tokio::test]
async fn priority_now_and_sent_at_on_send_data() {
    let e = env_with(base_cfg(), FakeRadio::new().with_channels(&["#libretag"])).await;
    let mut c = paired(&e, "ack").await;
    let r = ok(&mut c, "channel.sendData", json!({"channel":"#libretag","dataType":0xFF4C,"payload":b64(&[1; 13]),"path":"","priority":"now"})).await;
    assert_eq!(r["priority"], "now");
    assert!(r["sentAt"].as_str().is_some_and(|t| t.ends_with('Z')), "{r}");
    let r = ok(&mut c, "channel.sendData", json!({"channel":"#libretag","dataType":0xFF4C,"payload":b64(&[1; 13])})).await;
    assert!(r["sentAt"].is_string() && r.get("priority").is_none(), "{r}");
    assert_eq!(err_code(&mut c, "channel.sendData", json!({"channel":"#libretag","dataType":1,"payload":b64(&[1]),"priority":"urgent"})).await, "bad_request");
    assert_eq!(err_code(&mut c, "channel.sendText", json!({"channel":"#libretag","text":"x","priority":"now"})).await, "bad_request");
    e.d.stop().await;
}
