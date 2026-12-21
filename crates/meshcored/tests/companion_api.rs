//! The whole stack: a Local API client -> daemon -> `CompanionRadio` -> simulated node.

use base64::Engine;
use mc_packet as pk;
use mc_testkit::{FakeSerial, NodeSpec, TestClient};
use mc_wire::companion::{self as c, build};
use meshcored::companion::{CompanionCfg, CompanionRadio};
use meshcored::config::Config;
use meshcored::store::Store;
use meshcored::Daemon;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const T: Duration = Duration::from_secs(5);

fn cfg() -> Config {
    let mut c = Config::default();
    c.listen.port = 0;
    c.tx.quiet_ms = 0;
    c.tx.quiet_max_wait_ms = 0;
    c.limits.min_send_gap_ms = Some(0);
    c.join.auto_join = vec![];
    c
}

fn fast() -> CompanionCfg {
    CompanionCfg {
        startup_wait: Duration::from_millis(10),
        probe_timeout: Duration::from_millis(150),
        request_timeout: Duration::from_millis(150),
        quiet_after_timeout: Duration::from_millis(5),
        backoff_min: Duration::from_millis(10),
        backoff_max: Duration::from_millis(50),
        liveness: Duration::from_secs(3600),
        queue_poll: Duration::from_secs(3600),
        ..CompanionCfg::default()
    }
}

async fn pair(d: &Daemon, url: &str, perms: Vec<String>) -> (TestClient, Value) {
    let mut cl = TestClient::connect(url, "test").await.unwrap();
    let fp = cl.fingerprint();
    let hub = d.hub.clone();
    let approver = tokio::spawn(async move {
        for _ in 0..300 {
            if hub.resolve_pairing(&fp, true, perms.clone()).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let hello = cl.handshake(true, T).await.unwrap();
    approver.await.unwrap();
    assert_eq!(hello["type"], "hello", "{hello}");
    (cl, hello)
}

async fn event_of(cl: &mut TestClient, ty: &str) -> Value {
    loop {
        let v = cl.next_frame(T).await.unwrap();
        if v["type"] == "event" && v["event"]["type"] == ty {
            return v["event"].clone();
        }
    }
}

async fn device_push(cl: &mut TestClient, connected: bool) {
    loop {
        let v = cl.next_frame(T).await.unwrap();
        if v["type"] == "device" && v["device"]["connected"] == connected {
            return;
        }
    }
}

#[tokio::test]
async fn client_gets_path_rssi_and_raw_packets_and_sends_along_a_path() {
    let node = FakeSerial::new(NodeSpec::default()).with_channel(0, "Public", [1; 16]).with_channel(1, "#nostr", pk::hashtag_secret("#nostr"));
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), fast()));
    assert!(radio.wait_ready(T).await);
    let d = Daemon::start(cfg(), radio.clone(), Store::open_memory().unwrap(), None).await.unwrap();
    let (mut cl, hello) = pair(&d, &d.url(), vec!["raw".into()]).await;
    assert_eq!(hello["server"]["mode"], "companion");
    assert_eq!(hello["device"]["name"], "sim-node");
    assert_eq!(hello["device"]["firmwareVerCode"], 14);
    assert_eq!(
        hello["capabilities"],
        json!([
            "contacts", "advert_send", "regions", "channels_join", "replay", "replay_text", "radio_stats", "tx_now",
            "tx_path_data", "tx_path_text", "rx_path", "rx_meta", "raw_rx", "raw_tx", "airtime", "duty_cap", "noise_floor",
            "rx_scope", "rx_queued", "radio_reboot"
        ])
    );

    let r = cl.call("channels.list", json!({})).await.unwrap();
    assert_eq!(r["result"]["channels"].as_array().unwrap().len(), 2);
    let r = cl.call("events.subscribe", json!({"events":["channel.data","packet.raw"],"channel":"#nostr","payloadTypes":[6]})).await.unwrap();
    assert_eq!(r["ok"], true, "{r}");

    let payload = [1u8, 2, 3];
    let pkt = pk::Packet {
        header: 0x01 | (6 << 2),
        route: pk::Route::Flood,
        payload_type: 6,
        version: 0,
        transport_codes: None,
        path_hash_size: 1,
        hop_count: 1,
        path: vec![0xAB],
        payload: pk::encrypt_group(&pk::group_data_plain(0x4E53, &payload), &pk::hashtag_secret("#nostr")),
    }
    .to_bytes();
    node.hear(&pkt, -5.0, -99);
    node.queue_message(build::channel_data(-20, 1, 1, 0x4E53, &payload));
    let raw = event_of(&mut cl, "packet.raw").await;
    assert_eq!((raw["raw"].as_str().unwrap(), raw["payloadType"].clone(), raw["rssiDbm"].clone()), (hex::encode(&pkt).as_str(), json!(6), json!(-99)));
    let data = event_of(&mut cl, "channel.data").await;
    assert_eq!((data["path"].as_str(), data["rssiDbm"].clone(), data["hops"].clone(), data["routeType"].clone()), (Some("ab"), json!(-99), json!(1), json!("flood")));

    // Zero-hop and direct sends reach the node as command 62 with the right path_len.
    let b64 = base64::engine::general_purpose::STANDARD.encode(payload);
    let r = cl.call("channel.sendData", json!({"channel":"#nostr","dataType":0x4E53,"payload":b64,"path":""})).await.unwrap();
    assert_eq!(r["ok"], true, "{r}");
    let r = cl.call("channel.sendData", json!({"channel":"#nostr","dataType":0x4E53,"payload":b64,"path":"aabb"})).await.unwrap();
    assert_eq!(r["ok"], true, "{r}");
    let sent = node.commands_of(c::CMD_SEND_CHANNEL_DATA);
    assert_eq!(sent[0][..3], [62, 1, 0]);
    assert_eq!(sent[1][..5], [62, 1, 2, 0xAA, 0xBB]);
    // packet.sendRaw goes through the same scheduler.
    let r = cl.call("packet.sendRaw", json!({"raw": hex::encode(&pkt)})).await.unwrap();
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(node.commands_of(c::CMD_SEND_RAW_PACKET).len(), 1);
    let r = cl.call("packet.sendRaw", json!({"raw": "01"})).await.unwrap();
    assert_eq!(r["error"]["code"], "radio_error", "{r}");
    d.stop().await;
}

#[tokio::test]
async fn raw_needs_the_permission() {
    let node = FakeSerial::new(NodeSpec::default()).with_channel(0, "Public", [1; 16]);
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), fast()));
    assert!(radio.wait_ready(T).await);
    let d = Daemon::start(cfg(), radio, Store::open_memory().unwrap(), None).await.unwrap();
    let (mut cl, _) = pair(&d, &d.url(), vec![]).await;
    let r = cl.call("events.subscribe", json!({"events":["packet.raw"]})).await.unwrap();
    assert_eq!(r["error"]["code"], "forbidden");
    let r = cl.call("packet.sendRaw", json!({"raw": "0101"})).await.unwrap();
    assert_eq!(r["error"]["code"], "forbidden");
    assert!(node.commands_of(c::CMD_SEND_RAW_PACKET).is_empty());
    d.stop().await;
}

#[tokio::test]
async fn clients_stay_connected_and_subscribed_through_a_wedge() {
    let node = FakeSerial::new(NodeSpec::default()).with_channel(0, "Public", [1; 16]).with_channel(1, "#nostr", pk::hashtag_secret("#nostr"));
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), CompanionCfg { liveness: Duration::from_millis(60), ..fast() }));
    assert!(radio.wait_ready(T).await);
    let d = Daemon::start(cfg(), radio.clone(), Store::open_memory().unwrap(), None).await.unwrap();
    let (mut cl, _) = pair(&d, &d.url(), vec![]).await;
    let r = cl.call("events.subscribe", json!({"events":["channel.data"],"channel":"#nostr"})).await.unwrap();
    assert_eq!(r["ok"], true);
    node.wedge(mc_testkit::Unwedge::Reopen);
    device_push(&mut cl, false).await;
    device_push(&mut cl, true).await;
    node.queue_message(build::channel_data(0, 1, 0xFF, 7, &[4]));
    let ev = event_of(&mut cl, "channel.data").await;
    assert_eq!(ev["dataType"], 7);
    let s = d.hub.status_json();
    assert!(s["radio"]["wedges"].as_u64().unwrap() >= 1, "{s}");
    assert_eq!(s["state"], "ready");
    d.stop().await;
}

#[tokio::test]
async fn an_unconfirmed_send_is_reported_once_charged_and_not_repeated() {
    // Scaled down from production (send timeout 10 s, node busy 7+ s): the node answers after the
    // driver's send timeout.
    let node = FakeSerial::new(NodeSpec::default()).with_channel(0, "Public", [1; 16]).with_channel(1, "#nostr", pk::hashtag_secret("#nostr"));
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), CompanionCfg { send_timeout: Duration::from_millis(200), ..fast() }));
    assert!(radio.wait_ready(T).await);
    let d = Daemon::start(cfg(), radio.clone(), Store::open_memory().unwrap(), None).await.unwrap();
    let (mut cl, _) = pair(&d, &d.url(), vec![]).await;
    node.plan_replies(&[c::CMD_SEND_CHANNEL_DATA], &[mc_testkit::Reply::After(Duration::from_millis(500))]);
    let before = d.hub.status_json()["airtime"]["tx1hMs"].as_f64().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3]);
    let r = cl.call("channel.sendData", json!({"channel":"#nostr","dataType":0x4E53,"payload":b64})).await.unwrap();
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["error"]["code"], "radio_error", "old clients see the same code: {r}");
    assert_eq!(r["error"]["maybeSent"], true, "{r}");
    let after = d.hub.status_json()["airtime"]["tx1hMs"].as_f64().unwrap();
    assert!(after > before, "airtime charged: {before} -> {after}");
    // The late confirmation is recognised and the packet went to the node exactly once.
    for _ in 0..100 {
        if radio.diag().late_confirmations == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(radio.diag().late_confirmations, 1);
    assert_eq!(d.hub.status_json()["radio"]["lateConfirmations"], 1);
    assert_eq!(node.commands_of(c::CMD_SEND_CHANNEL_DATA).len(), 1);
    // A plain refusal has no maybeSent.
    node.reject_next_send(c::ERR_NOT_FOUND);
    let r = cl.call("channel.sendData", json!({"channel":"#nostr","dataType":0x4E53,"payload":b64})).await.unwrap();
    assert_eq!(r["error"]["code"], "radio_error", "{r}");
    assert!(r["error"].get("maybeSent").is_none(), "{r}");
    d.stop().await;
}

#[tokio::test]
async fn manual_add_is_a_control_command_and_not_an_api_method() {
    use meshcored::control;
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("c.sock");
    let node = FakeSerial::new(NodeSpec::default()).with_channel(0, "Public", [1; 16]);
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), fast()));
    assert!(radio.wait_ready(T).await);
    let d = Daemon::start(cfg(), radio, Store::open_memory().unwrap(), Some(sock.clone())).await.unwrap();

    // A paired client with every permission cannot reach it.
    let (mut cl, _) = pair(&d, &d.url(), vec!["raw".into()]).await;
    for m in ["radio.manualAdd", "radio.setOtherParams", "contacts.manualAdd"] {
        let r = cl.call(m, json!({"set":"on"})).await.unwrap();
        assert_eq!(r["ok"], false, "{m}: {r}");
    }
    assert!(node.commands_of(c::CMD_SET_OTHER_PARAMS).is_empty());

    let v = control::call(&sock, json!({"cmd":"radio.manualAdd"})).await.unwrap();
    assert_eq!(v["manualAdd"], false);
    let v = control::call(&sock, json!({"cmd":"radio.manualAdd","set":"on"})).await.unwrap();
    assert_eq!((v["manualAdd"].clone(), v["autoaddConfig"].clone()), (json!(true), json!(0)));
    assert_eq!(node.commands_of(c::CMD_SET_OTHER_PARAMS), vec![vec![38, 1]]);
    let st = control::call(&sock, json!({"cmd":"status"})).await.unwrap();
    assert_eq!(st["radio"]["manualAddContacts"], true);
    assert!(control::call(&sock, json!({"cmd":"radio.manualAdd","set":"yes"})).await.is_err());
    let v = control::call(&sock, json!({"cmd":"radio.manualAdd","set":"off"})).await.unwrap();
    assert_eq!(v["manualAdd"], false);
    assert_eq!(node.manual_add(), 0);
    d.stop().await;
}

#[tokio::test]
async fn join_compares_the_key_of_an_existing_channel_and_is_public_follows_the_key() {
    const PUBLIC_PSK: [u8; 16] = [0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72];
    let node = FakeSerial::new(NodeSpec::default())
        .with_channel(0, "Public", PUBLIC_PSK)
        .with_channel(1, "#nostr", pk::hashtag_secret("#nostr"))
        .with_channel(2, "#roadstr", [7; 16])
        .with_channel(3, "Public", [1; 16]);
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), fast()));
    assert!(radio.wait_ready(T).await);
    let d = Daemon::start(cfg(), radio.clone(), Store::open_memory().unwrap(), None).await.unwrap();
    let (mut cl, _) = pair(&d, &d.url(), vec![]).await;
    let r = cl.call("channels.join", json!({"name":"#nostr"})).await.unwrap();
    assert_eq!(r["result"], json!({"index":1,"name":"#nostr","created":false}), "{r}");
    let r = cl.call("channels.join", json!({"name":"#roadstr"})).await.unwrap();
    assert_eq!(r["error"]["code"], "channel_conflict", "{r}");
    let r = cl.call("channels.list", json!({})).await.unwrap();
    let public: Vec<bool> = r["result"]["channels"].as_array().unwrap().iter().map(|c| c["isPublic"].as_bool().unwrap()).collect();
    assert_eq!(public, vec![true, false, false, false], "a channel named Public with another key is not the public channel");
    assert!(node.commands_of(c::CMD_SET_CHANNEL).is_empty(), "nothing written to the node");
    d.stop().await;
}

#[tokio::test]
async fn a_client_that_connects_before_the_radio_still_gets_the_full_capabilities() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let node = FakeSerial::new(NodeSpec::default()).with_channel(0, "#nostr", pk::hashtag_secret("#nostr"));
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), fast()));
    assert!(radio.wait_ready(T).await);
    let d = Daemon::start(cfg(), radio.clone(), Store::open(&db).unwrap(), None).await.unwrap();
    let (_cl, live) = pair(&d, &d.url(), vec![]).await;
    d.stop().await;
    drop(radio);

    // Next start: the node does not answer yet.
    let node = FakeSerial::new(NodeSpec::default()).with_channel(0, "#nostr", pk::hashtag_secret("#nostr"));
    node.set_silent(true);
    let radio = Arc::new(CompanionRadio::start(Arc::new(node.clone()), fast()));
    let d = Daemon::start(cfg(), radio.clone(), Store::open(&db).unwrap(), None).await.unwrap();
    let (mut cl, early) = pair(&d, &d.url(), vec![]).await;
    assert_eq!(early["device"]["connected"], false);
    assert_eq!(early["capabilities"], live["capabilities"]);
    assert!(early["capabilities"].as_array().unwrap().contains(&json!("contacts")));
    let r = cl.call("contacts.list", json!({})).await.unwrap();
    assert_ne!(r["error"]["code"], "unsupported", "{r}");
    d.stop().await;
}
