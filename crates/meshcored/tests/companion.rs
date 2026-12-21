//! `CompanionRadio` over `FakeSerial`: no hardware. Covers the handshake, the sync, received frames,
//! sends, reconnects and every step of the wedge escalation.

use mc_packet as pk;
use mc_radio::*;
use mc_testkit::{FakeSerial, NodeSpec, Reply, Unwedge};
use mc_wire::companion::{self as c, build};
use meshcored::companion::{CompanionCfg, CompanionRadio, LinkState};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast::Receiver;

fn fast() -> CompanionCfg {
    CompanionCfg {
        startup_wait: Duration::from_millis(10),
        probe_attempts: 3,
        probe_timeout: Duration::from_millis(120),
        request_timeout: Duration::from_millis(120),
        send_timeout: Duration::from_millis(150),
        late_reply_window: Duration::from_secs(30),
        frame_idle: Duration::from_millis(500),
        rx_hold_at_start: false,
        quiet_after_timeout: Duration::from_millis(5),
        max_timeouts: 3,
        backoff_min: Duration::from_millis(10),
        backoff_max: Duration::from_millis(60),
        liveness: Duration::from_secs(3600),
        queue_poll: Duration::from_secs(3600),
        contacts_retry: Duration::from_millis(200),
        command_deadline: Duration::from_secs(2),
        sync_stall: Duration::from_millis(400),
        max_unreadable: 20,
        sync_clock: true,
        read_queue: true,
        app_name: "meshcored-test".into(),
        wedged_after_opens: 3,
        recover_cmd: None,
        recover_backoff: vec![Duration::ZERO],
        recover_timeout: Duration::from_secs(5),
    }
}

const PUBLIC: [u8; 16] = [0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72];

fn node() -> FakeSerial {
    FakeSerial::new(NodeSpec::default())
        .with_channel(0, "Public", PUBLIC)
        .with_channel(1, "#nostr", pk::hashtag_secret("#nostr"))
        .with_contact([1; 32], "alice", 1_800_000_000, 5)
        .with_contact([2; 32], "bob", 1_800_000_100, 9)
}

async fn start(f: &FakeSerial, cfg: CompanionCfg) -> (Arc<CompanionRadio>, Receiver<RadioEvent>) {
    let r = Arc::new(CompanionRadio::start(Arc::new(f.clone()), cfg));
    let rx = r.subscribe();
    assert!(r.wait_ready(Duration::from_secs(5)).await, "not ready: {:?}", r.last_error());
    (r, rx)
}

async fn event<F: Fn(&RadioEvent) -> bool>(rx: &mut Receiver<RadioEvent>, f: F) -> RadioEvent {
    let end = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(end, rx.recv()).await {
            Ok(Ok(e)) if f(&e) => return e,
            Ok(Ok(_)) | Ok(Err(broadcast_lag!())) => {}
            other => panic!("no matching event: {other:?}"),
        }
    }
}
macro_rules! broadcast_lag {
    () => {
        tokio::sync::broadcast::error::RecvError::Lagged(_)
    };
}
use broadcast_lag;

async fn until<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn grp_data_packet(secret: &[u8; 16], data_type: u16, data: &[u8], path: &[u8]) -> Vec<u8> {
    let payload = pk::encrypt_group(&pk::group_data_plain(data_type, data), secret);
    pk::Packet {
        header: 0x01 | (6 << 2),
        route: pk::Route::Flood,
        payload_type: 6,
        version: 0,
        transport_codes: None,
        path_hash_size: 1,
        hop_count: path.len() as u8,
        path: path.to_vec(),
        payload,
    }
    .to_bytes()
}

#[tokio::test]
async fn handshake_identity_channels_contacts() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    let i = r.info().await.unwrap();
    assert_eq!((i.name.as_str(), i.pubkey.as_str(), i.firmware_ver_code, i.connected), ("sim-node", "ab".repeat(32).as_str(), 14, true));
    let rp = i.radio.unwrap();
    assert_eq!((rp.freq_hz, rp.bw_hz, rp.sf, rp.cr, rp.tx_power_dbm), (869_618_000, 62_500, 8, 8, 22));
    let ch = r.channels().await.unwrap();
    assert_eq!(ch.iter().map(|c| (c.index, c.name.as_str(), c.is_public)).collect::<Vec<_>>(), vec![(0, "Public", true), (1, "#nostr", false)]);
    until("contacts mirrored", || f.commands_of(c::CMD_GET_CONTACTS).len() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ct = r.contacts(10).await.unwrap();
    assert_eq!(ct.iter().map(|c| c.name.clone().unwrap()).collect::<Vec<_>>(), vec!["bob", "alice"], "newest advert first");
    assert_eq!(r.capabilities().names(), vec!["tx_path_data", "tx_path_text", "rx_path", "rx_meta", "raw_rx", "raw_tx", "noise_floor", "rx_scope", "rx_queued", "radio_reboot"]);
    // The first thing sent is the probe, then APP_START, then the clock, the auto-add config (read
    // only), then the channel slots.
    let cmds = f.commands();
    assert_eq!(cmds[0], c::device_query());
    assert_eq!(cmds[1][0], c::CMD_APP_START);
    assert_eq!(cmds[2][0], c::CMD_SET_DEVICE_TIME);
    assert_eq!(cmds[3], c::get_autoadd_config());
    assert_eq!(cmds[4], c::get_channel(0));
}

#[tokio::test]
async fn boot_noise_and_a_slow_boot_are_survived() {
    let f = node().with_boot(Duration::from_millis(200), &[0x00, 0xFF, b'r', b's', b't', b'\n', b'>', 0xFF, 0xFF]);
    let (r, _rx) = start(&f, fast()).await;
    assert_eq!(r.state(), LinkState::Ready);
    assert_eq!(f.open_count(), 1, "the probe is repeated on the same link");
}

#[tokio::test]
async fn unknown_firmware_is_reported_with_the_first_bytes() {
    let f = node();
    f.set_silent(true);
    let r = CompanionRadio::start(Arc::new(f.clone()), fast());
    until("an error", || r.last_error().is_some()).await;
    let e = r.last_error().unwrap();
    assert!(e.contains("unknown firmware"), "{e}");
    assert_ne!(r.state(), LinkState::Ready);
    // It keeps trying and connects once the node answers.
    f.set_silent(false);
    assert!(r.wait_ready(Duration::from_secs(5)).await);
}

#[tokio::test]
async fn old_firmware_loses_capabilities() {
    let f = FakeSerial::new(NodeSpec { ver_code: 11, ..Default::default() }).with_channel(0, "Public", PUBLIC);
    let (r, _rx) = start(&f, fast()).await;
    // Channel data takes a path wherever channel data works (ver code 11); text along a path and
    // raw packets need CMD_SEND_RAW_PACKET (ver code 13).
    assert_eq!(r.capabilities().names(), vec!["tx_path_data", "rx_meta", "noise_floor", "rx_queued", "radio_reboot"]);
    let with_path = SendOpts { path: Some(PathSpec { bytes: vec![], hash_size: 1 }), region: None };
    r.send_channel_data(0, 1, &[1], &with_path).await.unwrap();
    assert!(matches!(r.send_channel_text(0, "x", &with_path).await, Err(RadioError::Unsupported(_))));
    assert!(matches!(r.send_raw(&[1, 2, 3]).await, Err(RadioError::Unsupported(_))));
    r.send_channel_data(0, 1, &[1], &SendOpts::default()).await.unwrap();
    let sent = f.commands_of(c::CMD_SEND_CHANNEL_DATA);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0][2], 0, "zero-hop path_len");
    assert_eq!(sent[1][2], 0xFF, "flood path_len");

    let f = FakeSerial::new(NodeSpec { ver_code: 9, ..Default::default() }).with_channel(0, "Public", PUBLIC);
    let (r, _rx) = start(&f, fast()).await;
    assert_eq!(r.send_channel_data(0, 1, &[1], &SendOpts::default()).await, Err(RadioError::UnsupportedFirmware));
    assert!(f.commands_of(c::CMD_SEND_CHANNEL_DATA).is_empty());
}

#[tokio::test]
async fn queued_messages_and_the_offline_queue() {
    let f = node();
    // Arrived while nobody listened.
    f.queue_silently(build::channel_msg_v3(-20, 1, 0xFF, 1_800_000_000, "carol: hello mesh"));
    f.queue_silently(build::channel_data(30, 0, 2, 0x4E53, &[9, 8, 7]));
    let (_r, mut rx) = start(&f, fast()).await;
    let t = event(&mut rx, |e| matches!(e, RadioEvent::ChannelText { .. })).await;
    match t {
        RadioEvent::ChannelText { channel, channel_index, sender_name, text, sent_at_ms, meta, .. } => {
            assert_eq!((channel.as_str(), channel_index, sender_name.as_str(), text.as_str()), ("#nostr", 1, "carol", "hello mesh"));
            assert_eq!(sent_at_ms, 1_800_000_000_000);
            assert_eq!((meta.snr_db, meta.route_type, meta.hops), (Some(-5.0), Some(RouteType::Direct), None));
            assert!(meta.queued, "held by the node while nobody read it");
        }
        _ => unreachable!(),
    }
    match event(&mut rx, |e| matches!(e, RadioEvent::ChannelData { .. })).await {
        RadioEvent::ChannelData { channel, data_type, payload, meta, .. } => {
            assert_eq!((channel.as_str(), data_type, payload), ("Public", 0x4E53, vec![9, 8, 7]));
            assert_eq!((meta.snr_db, meta.route_type, meta.hops, meta.path_hash_size), (Some(7.5), Some(RouteType::Flood), Some(2), Some(1)));
            assert!(meta.queued);
        }
        _ => unreachable!(),
    }
    // A message while connected arrives through MSG_WAITING.
    f.queue_message(build::contact_msg_v3(4, &[1; 6], 0xFF, 1_800_000_001, "ping"));
    match event(&mut rx, |e| matches!(e, RadioEvent::DirectText { .. })).await {
        RadioEvent::DirectText { pubkey, name, text, meta, .. } => {
            assert!(!meta.queued, "the queue was reported empty before: this one is live");
            assert_eq!((pubkey, name, text), ("01".repeat(32), Some("alice".into()), "ping".into()));
        }
        _ => unreachable!(),
    }
    assert_eq!(f.queue_len(), 0);
}

#[tokio::test]
async fn heard_packets_become_raw_events_and_give_queued_messages_their_path() {
    let f = node();
    let (_r, mut rx) = start(&f, fast()).await;
    let pkt = grp_data_packet(&pk::hashtag_secret("#nostr"), 0x4E53, &[1, 2, 3], &[0xAA, 0xBB]);
    f.hear(&pkt, -6.5, -97);
    match event(&mut rx, |e| matches!(e, RadioEvent::RawPacket { .. })).await {
        RadioEvent::RawPacket { raw, payload_type, duplicate, meta } => {
            assert_eq!((raw, payload_type, duplicate), (pkt.clone(), 6, false));
            assert_eq!((meta.snr_db, meta.rssi_dbm, meta.hops), (Some(-6.5), Some(-97), Some(2)));
            assert_eq!(meta.path, Some(vec![0xAA, 0xBB]));
            assert_eq!(meta.route_type, Some(RouteType::Flood));
        }
        _ => unreachable!(),
    }
    // The same packet over another path: raw again, flagged as a duplicate.
    f.hear(&pkt, -9.0, -101);
    match event(&mut rx, |e| matches!(e, RadioEvent::RawPacket { .. })).await {
        RadioEvent::RawPacket { duplicate, .. } => assert!(duplicate),
        _ => unreachable!(),
    }
    // The node then queues the decrypted datagram; the path and RSSI come from the log.
    f.queue_message(build::channel_data(-26, 1, 0x02, 0x4E53, &[1, 2, 3]));
    match event(&mut rx, |e| matches!(e, RadioEvent::ChannelData { .. })).await {
        RadioEvent::ChannelData { channel, meta, .. } => {
            assert_eq!(channel, "#nostr");
            assert_eq!((meta.rssi_dbm, meta.path.clone(), meta.hops, meta.snr_db), (Some(-97), Some(vec![0xAA, 0xBB]), Some(2), Some(-6.5)));
        }
        _ => unreachable!(),
    }
    // A group packet for a channel we do not have is still published.
    let stranger = grp_data_packet(&[7; 16], 1, &[5], &[]);
    f.hear(&stranger, 1.0, -80);
    event(&mut rx, |e| matches!(e, RadioEvent::RawPacket { raw, .. } if *raw == stranger)).await;
    // Junk that does not parse is dropped quietly.
    f.hear(&[0x01, 0xFF], 1.0, -80);
}

#[tokio::test]
async fn sends_encode_flood_zero_hop_and_direct_paths() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    r.send_channel_data(1, 0x4E53, &[7], &SendOpts::default()).await.unwrap();
    let zero = SendOpts { path: Some(PathSpec { bytes: vec![], hash_size: 1 }), region: None };
    r.send_channel_data(1, 0x4E53, &[7], &zero).await.unwrap();
    let direct = SendOpts { path: Some(PathSpec { bytes: vec![0xAA, 0xBB, 0xCC, 0xDD], hash_size: 2 }), region: None };
    r.send_channel_data(1, 0x4E53, &[7], &direct).await.unwrap();
    let sent = f.commands_of(c::CMD_SEND_CHANNEL_DATA);
    assert_eq!(sent[0], vec![62, 1, 0xFF, 0x53, 0x4E, 7]);
    assert_eq!(sent[1], vec![62, 1, 0x00, 0x53, 0x4E, 7]);
    assert_eq!(sent[2], vec![62, 1, 0x42, 0xAA, 0xBB, 0xCC, 0xDD, 0x53, 0x4E, 7], "2-byte hashes, 2 hops");
    assert!(matches!(r.send_channel_data(1, 1, &[0; 164], &SendOpts::default()).await, Err(RadioError::TooLarge(_))));
    // A region scopes the flood and the default is put back, in that order.
    let region = SendOpts { path: None, region: Some("eu".into()) };
    let before = f.commands().len();
    r.send_channel_text(0, "hi", &region).await.ok();
    let cmds: Vec<u8> = f.commands()[before..].iter().map(|c| c[0]).collect();
    assert_eq!(cmds, vec![c::CMD_SET_FLOOD_SCOPE_KEY, c::CMD_SEND_CHANNEL_TXT_MSG, c::CMD_SET_FLOOD_SCOPE_KEY]);
    assert_eq!(f.commands().last().unwrap(), &c::set_flood_scope(None));
    assert!(matches!(r.send_channel_text(0, &"x".repeat(200), &SendOpts::default()).await, Err(RadioError::TooLarge(_))));
    // Text along a path goes out as a raw GRP_TXT packet that the channel secret can decrypt (DESIGN 5.5).
    let before = f.commands_of(c::CMD_SEND_RAW_PACKET).len();
    r.send_channel_text(1, "hello", &direct).await.unwrap();
    let raws = f.commands_of(c::CMD_SEND_RAW_PACKET);
    assert_eq!(raws.len(), before + 1);
    let pkt = pk::Packet::parse(&raws.last().unwrap()[2..]).unwrap();
    assert_eq!((pkt.route, pkt.payload_type, pkt.hop_count, pkt.path_hash_size), (pk::Route::Direct, pk::PAYLOAD_GRP_TXT, 2, 2));
    match pk::decrypt_group(pk::PAYLOAD_GRP_TXT, &pkt.payload, &pk::hashtag_secret("#nostr")) {
        Some(pk::GroupPlain::Text { text, txt_type, .. }) => assert_eq!((text, txt_type), (b"sim-node: hello".to_vec(), 0)),
        other => panic!("{other:?}"),
    }
    let zero_text = SendOpts { path: Some(PathSpec { bytes: vec![], hash_size: 1 }), region: None };
    r.send_channel_text(1, "z", &zero_text).await.unwrap();
    let last = f.commands_of(c::CMD_SEND_RAW_PACKET).pop().unwrap();
    assert_eq!(pk::Packet::parse(&last[2..]).unwrap().hop_count, 0);
    let with_region = SendOpts { path: direct.path.clone(), region: Some("eu".into()) };
    assert!(matches!(r.send_channel_text(1, "x", &with_region).await, Err(RadioError::Unsupported(_))));
    assert!(matches!(r.send_channel_text(1, &"x".repeat(200), &direct).await, Err(RadioError::TooLarge(_))));
    // The node refuses: the error reaches the caller.
    f.reject_next_send(c::ERR_NOT_FOUND);
    assert!(matches!(r.send_channel_data(5, 1, &[1], &SendOpts::default()).await, Err(RadioError::Radio(_))));
    r.send_advert(true).await.unwrap();
    assert_eq!(f.commands_of(c::CMD_SEND_SELF_ADVERT).last().unwrap(), &vec![7, 1]);
}

#[tokio::test]
async fn raw_packets_are_validated_before_they_reach_the_radio() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    let good = grp_data_packet(&pk::hashtag_secret("#nostr"), 1, &[1], &[]);
    r.send_raw(&good).await.unwrap();
    assert_eq!(f.commands_of(c::CMD_SEND_RAW_PACKET)[0], c::send_raw_packet(1, &good));
    assert!(matches!(r.send_raw(&[0x01, 0xC1, 1, 2]).await, Err(RadioError::Radio(_))));
    // An ADVERT of someone else's identity is not sent from this radio; our own would be.
    let mut payload = vec![9u8; 32];
    payload.extend_from_slice(&[0; 100]);
    let advert = pk::Packet { header: 0x01 | (4 << 2), route: pk::Route::Flood, payload_type: 4, version: 0, transport_codes: None, path_hash_size: 1, hop_count: 0, path: vec![], payload }.to_bytes();
    assert!(matches!(r.send_raw(&advert).await, Err(RadioError::Unsupported(_))));
    assert_eq!(f.commands_of(c::CMD_SEND_RAW_PACKET).len(), 1);
}

#[tokio::test]
async fn joining_a_hashtag_channel_uses_the_first_free_slot() {
    let f = node();
    let (r, mut rx) = start(&f, fast()).await;
    let j = r.add_hashtag_channel("#roadstr").await.unwrap();
    assert_eq!(j, JoinedChannel { index: 2, created: true });
    event(&mut rx, |e| matches!(e, RadioEvent::ChannelsChanged)).await;
    assert_eq!(r.add_hashtag_channel("#roadstr").await.unwrap(), JoinedChannel { index: 2, created: false });
    assert_eq!(r.add_hashtag_channel("#nostr").await.unwrap(), JoinedChannel { index: 1, created: false });
    let set = f.commands_of(c::CMD_SET_CHANNEL);
    assert_eq!(set.len(), 1);
    assert_eq!(&set[0][34..50], &pk::hashtag_secret("#roadstr"));
    assert_eq!(r.channels().await.unwrap().len(), 3);
}

#[tokio::test]
async fn unplugging_and_reconnecting_keeps_working() {
    let f = node();
    let (r, mut rx) = start(&f, fast()).await;
    f.fail_next_opens(2);
    f.disconnect();
    until("disconnected", || r.state() != LinkState::Ready).await;
    assert!(!r.info().await.unwrap().connected);
    assert_eq!(r.send_advert(true).await, Err(RadioError::NotConnected));
    assert!(r.channels().await.unwrap().is_empty());
    assert!(r.wait_ready(Duration::from_secs(5)).await);
    assert!(f.open_count() >= 4, "two refused opens, then one that works: {}", f.open_count());
    assert!(r.info().await.unwrap().connected);
    assert_eq!(r.channels().await.unwrap().len(), 2);
    r.send_advert(false).await.unwrap();
    // The hub is told twice: down, up.
    let mut changes = 0;
    while let Ok(e) = rx.try_recv() {
        if matches!(e, RadioEvent::StateChanged) {
            changes += 1;
        }
    }
    assert!(changes >= 2, "{changes}");
    // A message that came in while the cable was out is fetched after the reconnect.
    f.disconnect();
    until("down", || r.state() != LinkState::Ready).await;
    f.queue_silently(build::channel_msg_v3(0, 0, 0xFF, 1_800_000_050, "bob: back"));
    assert!(r.wait_ready(Duration::from_secs(5)).await);
    event(&mut rx, |e| matches!(e, RadioEvent::ChannelText { text, .. } if text == "back")).await;
}

#[tokio::test]
async fn a_stalled_contact_list_leaves_a_partial_mirror_and_is_retried() {
    let f = node();
    f.stall_contacts_after(Some(1));
    let (r, _rx) = start(&f, fast()).await;
    until("first attempt", || !f.commands_of(c::CMD_GET_CONTACTS).is_empty()).await;
    until("partial", || f.commands_of(c::CMD_GET_CONTACTS).len() >= 2).await;
    assert_eq!(r.state(), LinkState::Ready);
    assert!(!r.contacts(10).await.unwrap().is_empty());
    f.stall_contacts_after(None);
    for _ in 0..300 {
        if r.contacts(10).await.unwrap().len() == 2 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the second attempt did not complete the mirror");
}

// --- wedge escalation (DESIGN 9.2)

fn wedge_cfg() -> CompanionCfg {
    CompanionCfg { liveness: Duration::from_millis(60), ..fast() }
}

async fn wedge_case(how: Unwedge) -> (Arc<CompanionRadio>, FakeSerial, Receiver<RadioEvent>) {
    let f = node();
    let (r, mut rx) = start(&f, wedge_cfg()).await;
    while rx.try_recv().is_ok() {}
    f.wedge(how);
    // The heartbeat notices, the radio is reported as disconnected, and it comes back.
    event(&mut rx, |e| matches!(e, RadioEvent::StateChanged)).await;
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    while f.is_wedged() || r.state() != LinkState::Ready {
        assert!(tokio::time::Instant::now() < end, "never recovered: {:?} {:?}", r.health(), r.last_error());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(r.info().await.unwrap().connected);
    assert_eq!(r.channels().await.unwrap().len(), 2, "channels are back");
    (r, f, rx)
}

#[tokio::test]
async fn wedge_a_app_start_is_enough() {
    let (r, f, _rx) = wedge_case(Unwedge::AppStart).await;
    let h = r.health();
    assert!(h.wedges >= 1 && h.app_start_retries >= 1, "{h:?}");
    assert_eq!((h.reopens, h.hard_resets, h.reboots), (0, 0, 0));
    assert_eq!(f.open_count(), 1, "same port");
    assert!(h.last_reason.unwrap().contains("heartbeat"));
    assert!(h.last_heartbeat_ok_ms.is_some());
}

#[tokio::test]
async fn wedge_b_reopening_the_port_helps() {
    let (r, f, _rx) = wedge_case(Unwedge::Reopen).await;
    let h = r.health();
    assert!(h.app_start_retries >= 1 && h.reopens >= 1, "{h:?}");
    assert_eq!((h.hard_resets, h.reboots), (0, 0));
    assert!(f.open_count() >= 2);
}

#[tokio::test]
async fn wedge_c_needs_a_hard_reset() {
    let (r, f, _rx) = wedge_case(Unwedge::HardReset).await;
    let h = r.health();
    assert!(h.reopens >= 1 && h.hard_resets >= 1, "{h:?}");
    assert!(f.hard_reset_count() >= 1);
    assert_eq!(h.reboots, 0);
}

#[tokio::test]
async fn wedge_d_needs_a_reboot_command() {
    let (r, f, _rx) = wedge_case(Unwedge::Reboot).await;
    let h = r.health();
    assert!(h.hard_resets >= 1 && h.reboots >= 1, "{h:?}");
    assert!(f.reboot_count() >= 1);
    assert_eq!(h.last_escalation.as_deref(), Some("reboot"));
    assert!(h.last_escalation_ms.is_some());
}

#[tokio::test]
async fn wedge_e_never_gives_up() {
    let f = node();
    let (r, _rx) = start(&f, wedge_cfg()).await;
    f.wedge(Unwedge::Never);
    until("several escalations", || {
        let h = r.health();
        h.hard_resets >= 2 && h.reboots >= 2
    })
    .await;
    assert_ne!(r.state(), LinkState::Ready);
    assert!(!r.info().await.unwrap().connected);
    assert_eq!(r.send_advert(true).await, Err(RadioError::NotConnected));
    // Power cycled by hand: it recovers on its own.
    f.unwedge();
    assert!(r.wait_ready(Duration::from_secs(5)).await);
    assert_eq!(r.health().failures_in_a_row, 0);
}

#[tokio::test]
async fn garbage_frames_in_a_row_count_as_a_wedge() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    // A response code with a body that does not decode (a `>` before a code no frame starts with
    // is dropped by the decoder already, audit F14).
    for _ in 0..25 {
        f.push(vec![0x05, 1, 2, 3]);
    }
    until("wedge noticed", || r.health().wedges >= 1).await;
    assert!(r.wait_ready(Duration::from_secs(5)).await);
    assert!(r.health().last_reason.unwrap().contains("unreadable"));
    // Unknown pushes are normal traffic and never count.
    let before = r.health().wedges;
    for _ in 0..50 {
        f.push(vec![0x81, 1, 2, 3]);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(r.health().wedges, before);
}

#[tokio::test]
async fn status_reports_the_counters() {
    let f = node();
    let (r, _rx) = start(&f, wedge_cfg()).await;
    f.wedge(Unwedge::AppStart);
    until("wedge", || r.health().wedges >= 1).await;
    let s = r.status().unwrap();
    assert_eq!(s["wedges"], 1);
    assert!(s["lastReason"].is_string() && s["lastEscalationAt"].is_string());
}

// --- late and missing answers (audit WP1)

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn data_sends(f: &FakeSerial) -> usize {
    f.commands_of(c::CMD_SEND_CHANNEL_DATA).len()
}

#[tokio::test]
async fn f2_a_late_ok_for_one_send_is_not_taken_for_the_next() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    // A's answer comes after its 150 ms send timeout; B's real answer is an error.
    f.plan_replies(&[c::CMD_SEND_CHANNEL_DATA], &[Reply::After(ms(250))]);
    let a = r.send_channel_data(1, 1, &[1], &SendOpts::default()).await;
    assert!(matches!(a, Err(RadioError::Unconfirmed(_))), "{a:?}");
    f.reject_next_send(c::ERR_NOT_FOUND);
    let b = r.send_channel_data(1, 1, &[2], &SendOpts::default()).await;
    assert!(matches!(b, Err(RadioError::Radio(_))), "B must get its own refusal, not A's late OK: {b:?}");
    let d = r.diag();
    assert_eq!((d.late_replies, d.late_confirmations, d.stray_replies), (1, 1, 0), "{d:?}");
    assert_eq!(data_sends(&f), 2, "nothing is repeated");
}

#[tokio::test]
async fn f2_a_late_error_for_one_send_does_not_fail_the_next() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    f.reject_next_send(c::ERR_TABLE_FULL);
    f.plan_replies(&[c::CMD_SEND_CHANNEL_DATA], &[Reply::After(ms(250))]);
    let a = r.send_channel_data(1, 1, &[1], &SendOpts::default()).await;
    assert!(matches!(a, Err(RadioError::Unconfirmed(_))), "{a:?}");
    r.send_channel_data(1, 1, &[2], &SendOpts::default()).await.expect("B is answered OK");
    assert_eq!(r.diag().late_confirmations, 0, "a late refusal is no confirmation");
}

#[tokio::test]
async fn f2_a_late_heartbeat_answer_is_consumed_once() {
    let f = node();
    let (r, _rx) = start(&f, CompanionCfg { liveness: ms(400), ..fast() }).await;
    f.plan_replies(&[c::CMD_GET_DEVICE_TIME], &[Reply::After(ms(200))]);
    until("the late answer", || r.diag().late_replies == 1).await;
    until("the second heartbeat", || r.health().last_heartbeat_ok_ms.is_some()).await;
    tokio::time::sleep(ms(100)).await;
    let d = r.diag();
    assert_eq!((d.late_replies, d.stray_replies, d.undecodable), (1, 0, 0), "{d:?}");
    assert_eq!(d.unanswered_heartbeats, 1, "the first heartbeat timed out");
    let link = r.link().unwrap();
    assert_eq!((link["lateReplies"].as_u64(), link["unansweredHeartbeats"].as_u64()), (Some(1), Some(1)), "{link}");
    assert!(link["lastHeartbeatOkAt"].is_string());
    assert_eq!(link["state"], "ready");
    assert_eq!(r.health().wedges, 0);
    assert_eq!(r.state(), LinkState::Ready);
}

#[tokio::test]
async fn f2_an_answer_that_never_comes_expires_and_the_link_keeps_working() {
    let f = node();
    let (r, _rx) = start(&f, CompanionCfg { late_reply_window: ms(300), ..fast() }).await;
    f.plan_replies(&[c::CMD_SEND_CHANNEL_DATA], &[Reply::Never]);
    assert!(matches!(r.send_channel_data(1, 1, &[1], &SendOpts::default()).await, Err(RadioError::Unconfirmed(_))));
    tokio::time::sleep(ms(400)).await;
    r.send_channel_data(1, 1, &[2], &SendOpts::default()).await.expect("works after the window");
    r.send_advert(true).await.unwrap();
    assert_eq!(r.state(), LinkState::Ready);
    assert_eq!(r.health().wedges, 0);
}

#[tokio::test]
async fn f1_a_job_that_waits_past_its_deadline_is_never_written() {
    let f = node();
    let (r, _rx) = start(&f, CompanionCfg { command_deadline: ms(100), send_timeout: ms(1000), ..fast() }).await;
    // A keeps the driver busy for 400 ms; B's deadline passes while it waits.
    f.plan_replies(&[c::CMD_SEND_CHANNEL_DATA], &[Reply::After(ms(400))]);
    let a = tokio::spawn({
        let r = r.clone();
        async move { r.send_channel_data(1, 1, &[1], &SendOpts::default()).await }
    });
    tokio::time::sleep(ms(30)).await;
    let b = r.send_advert(true).await;
    match b {
        Err(RadioError::Radio(m)) => assert!(m.contains("not sent"), "{m}"),
        other => panic!("{other:?}"),
    }
    a.await.unwrap().unwrap();
    assert!(f.commands_of(c::CMD_SEND_SELF_ADVERT).is_empty(), "B never reached the node");
}

fn four_channels() -> FakeSerial {
    let f = node();
    f.put_channel(2, "#roadstr", pk::hashtag_secret("#roadstr"));
    f.put_channel(3, "private", [9; 16]);
    f
}

#[tokio::test]
async fn f3_a_slot_that_answers_late_once_is_still_in_the_list() {
    let f = four_channels();
    f.plan_replies(&[c::CMD_GET_CHANNEL, 3], &[Reply::After(ms(200))]);
    let (r, _rx) = start(&f, fast()).await;
    let names: Vec<String> = r.channels().await.unwrap().into_iter().map(|c| c.name).collect();
    assert_eq!(names, vec!["Public", "#nostr", "#roadstr", "private"]);
    assert_eq!(f.open_count(), 1);
}

#[tokio::test]
async fn f3_a_slot_that_never_answers_is_not_published_as_a_short_list() {
    let f = four_channels();
    f.plan_replies(&[c::CMD_GET_CHANNEL, 3], &[Reply::Never; 40]);
    let r = CompanionRadio::start(Arc::new(f.clone()), fast());
    let mut rx = r.subscribe();
    let end = tokio::time::Instant::now() + ms(1200);
    let mut why = String::new();
    while tokio::time::Instant::now() < end {
        assert_ne!(r.state(), LinkState::Ready, "ready with a partial channel list");
        assert!(r.channels().await.unwrap().is_empty());
        if let Some(e) = r.last_error() {
            why = e;
        }
        tokio::time::sleep(ms(10)).await;
    }
    assert!(why.contains("slot 3") || why.contains("timeouts"), "{why}");
    f.clear_plans();
    assert!(r.wait_ready(Duration::from_secs(5)).await);
    assert_eq!(r.channels().await.unwrap().len(), 4);
    while rx.try_recv().is_ok() {}
}

#[tokio::test]
async fn f3_join_with_a_stale_mirror_does_not_overwrite_an_occupied_slot() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    // The phone puts a private channel in slot 2 behind the daemon's back.
    f.put_channel(2, "family", [7; 16]);
    let j = r.add_hashtag_channel("#roadstr").await.unwrap();
    assert_eq!(j, JoinedChannel { index: 3, created: true });
    assert_eq!(f.channel(2), Some(("family".into(), [7; 16])), "the private key survives");
    assert!(f.commands_of(c::CMD_SET_CHANNEL).iter().all(|c| c[1] == 3));
    let names: Vec<(u8, String)> = r.channels().await.unwrap().into_iter().map(|c| (c.index, c.name)).collect();
    assert_eq!(names[2], (2, "family".into()));
}

fn cmd_codes_since(f: &FakeSerial, before: usize) -> Vec<Vec<u8>> {
    f.commands()[before..].to_vec()
}

#[tokio::test]
async fn f8_a_late_scope_reset_is_redone_before_the_next_send() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    // [SET_FLOOD_SCOPE, 0] covers the set (with a key) and the reset: the set is answered, the reset late.
    f.plan_replies(&c::set_flood_scope(None), &[Reply::Now, Reply::After(ms(180))]);
    let before = f.commands().len();
    r.send_channel_text(0, "hi", &SendOpts { path: None, region: Some("eu".into()) }).await.unwrap();
    assert_eq!(r.status().unwrap()["scopeDirty"], true);
    r.send_channel_data(1, 1, &[1], &SendOpts::default()).await.unwrap();
    let cmds = cmd_codes_since(&f, before);
    let codes: Vec<u8> = cmds.iter().map(|c| c[0]).collect();
    assert_eq!(
        codes,
        vec![c::CMD_SET_FLOOD_SCOPE_KEY, c::CMD_SEND_CHANNEL_TXT_MSG, c::CMD_SET_FLOOD_SCOPE_KEY, c::CMD_SET_FLOOD_SCOPE_KEY, c::CMD_SEND_CHANNEL_DATA]
    );
    assert_eq!(cmds[3], c::set_flood_scope(None));
    assert_eq!(r.status().unwrap()["scopeDirty"], false);
}

#[tokio::test]
async fn f8_an_unscoped_send_is_refused_if_the_scope_cannot_be_reset() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    f.plan_replies(&c::set_flood_scope(None), &[Reply::Now, Reply::Never, Reply::Never]);
    r.send_channel_text(0, "hi", &SendOpts { path: None, region: Some("eu".into()) }).await.unwrap();
    let before = data_sends(&f);
    match r.send_channel_data(1, 1, &[1], &SendOpts::default()).await {
        Err(RadioError::Radio(m)) => assert!(m.contains("not sent"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(data_sends(&f), before, "not flooded into the old region");
}

#[tokio::test]
async fn f6_a_path_the_firmware_cannot_take_is_refused() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    let too_long = SendOpts { path: Some(PathSpec { bytes: vec![0xAA; 64], hash_size: 1 }), region: None };
    assert!(matches!(r.send_channel_data(1, 1, &[1], &too_long).await, Err(RadioError::TooLarge(_))));
    let too_many_bytes = SendOpts { path: Some(PathSpec { bytes: vec![0xAA; 66], hash_size: 3 }), region: None };
    assert!(matches!(r.send_channel_data(1, 1, &[1], &too_many_bytes).await, Err(RadioError::TooLarge(_))));
    assert_eq!(data_sends(&f), 0);
    let max = SendOpts { path: Some(PathSpec { bytes: vec![0xAA; 63], hash_size: 1 }), region: None };
    r.send_channel_data(1, 1, &[1], &max).await.unwrap();
    assert_eq!(f.commands_of(c::CMD_SEND_CHANNEL_DATA)[0][2], 63);
}

#[tokio::test]
async fn f7_a_shared_key_prefix_makes_the_sender_ambiguous() {
    let mut twin = [1u8; 32];
    twin[6..].fill(9);
    let f = node().with_contact(twin, "mallory", 1_800_000_200, 12);
    let (r, mut rx) = start(&f, fast()).await;
    until("contacts mirrored", || f.commands_of(c::CMD_GET_CONTACTS).len() == 1).await;
    for _ in 0..100 {
        if r.contacts(10).await.unwrap().len() == 3 {
            break;
        }
        tokio::time::sleep(ms(10)).await;
    }
    f.queue_message(build::contact_msg_v3(4, &[1; 6], 0xFF, 1_800_000_001, "open the door"));
    match event(&mut rx, |e| matches!(e, RadioEvent::DirectText { .. })).await {
        RadioEvent::DirectText { pubkey, name, sender_ambiguous, .. } => {
            assert_eq!((pubkey.as_str(), name, sender_ambiguous), ("010101010101", None, true));
        }
        _ => unreachable!(),
    }
    // A unique prefix still names the full key.
    f.queue_message(build::contact_msg_v3(4, &[2; 6], 0xFF, 1_800_000_002, "hi"));
    match event(&mut rx, |e| matches!(e, RadioEvent::DirectText { .. })).await {
        RadioEvent::DirectText { pubkey, sender_ambiguous, .. } => assert_eq!((pubkey, sender_ambiguous), ("02".repeat(32), false)),
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn f10_status_splits_the_counters_and_reports_rtt_and_skew() {
    let f = node();
    let (r, _rx) = start(&f, CompanionCfg { liveness: ms(100), ..fast() }).await;
    f.push(vec![0x81, 1, 2]); // a push code the driver does not use
    f.push(vec![c::RESP_OK]); // an answer nobody asked for
    f.push(vec![0x05, 1, 2]); // SELF_INFO too short to decode
    until("counters", || {
        let d = r.diag();
        d.unknown_pushes == 1 && d.stray_replies == 1 && d.undecodable == 1
    })
    .await;
    until("a heartbeat", || r.diag().heartbeat_rtt_ms.is_some()).await;
    let s = r.status().unwrap();
    for k in ["lateReplies", "strayReplies", "unknownPushes", "undecodable", "heartbeatRttMs", "heartbeatRttMaxMs", "slowHeartbeats", "clockSkewSecs"] {
        assert!(s[k].is_number(), "{k}: {s}");
    }
    assert_eq!(s["unreadableFrames"], 3, "the old total still adds up");
}

#[tokio::test]
async fn f14_a_half_frame_and_silence_do_not_swallow_the_next_answer() {
    let f = node();
    let (r, _rx) = start(&f, fast()).await;
    // `>` with a plausible code and length 100, then nothing.
    f.push_raw(&[b'>', 100, 0, 0x00]);
    tokio::time::sleep(ms(700)).await;
    r.send_advert(true).await.unwrap();
    assert_eq!(r.diag().partial_frames_dropped, 1);
}

#[tokio::test]
async fn f5_a_held_queue_is_not_read_until_released() {
    let f = node();
    let (r, mut rx) = start(&f, fast()).await;
    r.set_rx_hold(true);
    f.queue_message(build::channel_msg_v3(0, 1, 0xFF, 1_800_000_300, "dave: held"));
    tokio::time::sleep(ms(300)).await;
    assert_eq!(f.queue_len(), 1, "the message stays on the node");
    r.set_rx_hold(false);
    event(&mut rx, |e| matches!(e, RadioEvent::ChannelText { text, .. } if text == "held")).await;
    assert_eq!(f.queue_len(), 0);
}

#[tokio::test]
async fn f5_the_driver_can_start_held() {
    let f = node();
    f.queue_silently(build::channel_msg_v3(0, 1, 0xFF, 1_800_000_301, "eve: early"));
    let (r, mut rx) = start(&f, CompanionCfg { rx_hold_at_start: true, ..fast() }).await;
    tokio::time::sleep(ms(200)).await;
    assert_eq!(f.queue_len(), 1);
    r.set_rx_hold(false);
    event(&mut rx, |e| matches!(e, RadioEvent::ChannelText { text, .. } if text == "early")).await;
}

// --- contact auto-add (audit F10 experiment)

#[tokio::test]
async fn manual_add_sends_only_byte_one_and_reads_the_flag_back() {
    let f = node();
    let before = f.other_params();
    let (r, _rx) = start(&f, fast()).await;
    let s = r.status().unwrap();
    assert_eq!((s["manualAddContacts"].clone(), s["autoaddConfig"].clone(), s["contactsOnNode"].clone()), (json!(false), json!(0), json!(2)));
    assert_eq!(s["maxContacts"], 100);

    // Status only: nothing is written.
    let p = r.contact_add_policy(None).await.unwrap();
    assert!(!p.manual_add);
    assert!(f.commands_of(c::CMD_SET_OTHER_PARAMS).is_empty());

    let app_starts = f.commands_of(c::CMD_APP_START).len();
    let p = r.contact_add_policy(Some(true)).await.unwrap();
    assert_eq!(p, ContactAddPolicy { manual_add: true, autoadd_config: Some(0), autoadd_max_hops: Some(0) });
    assert_eq!(f.commands_of(c::CMD_SET_OTHER_PARAMS), vec![vec![38, 1]], "a 2-byte frame: telemetry, advert location and multi-acks stay");
    assert_eq!(f.manual_add(), 1);
    assert_eq!(f.other_params(), before);
    assert_eq!(f.commands_of(c::CMD_APP_START).len(), app_starts + 1, "the flag is read back from SELF_INFO");
    assert_eq!(r.status().unwrap()["manualAddContacts"], true);

    let p = r.contact_add_policy(Some(false)).await.unwrap();
    assert!(!p.manual_add);
    assert_eq!(f.manual_add(), 0);
    assert_eq!(f.other_params(), before);
    assert_eq!(r.status().unwrap()["manualAddContacts"], false);
}

#[tokio::test]
async fn manual_add_is_read_at_handshake_and_survives_old_firmware() {
    let f = node().with_autoadd(None);
    let (r, _rx) = start(&f, fast()).await;
    let s = r.status().unwrap();
    assert_eq!(s["autoaddConfig"], Value::Null, "the firmware refused GET_AUTOADD_CONFIG; the link is still fine");
    r.contact_add_policy(Some(true)).await.unwrap();
    // A reconnect reads the flag again from the node.
    f.disconnect();
    until("reconnected", || r.reconnects() >= 1 && r.state() == LinkState::Ready).await;
    assert_eq!(r.status().unwrap()["manualAddContacts"], true);
}

#[tokio::test]
async fn advert_and_contact_table_pushes_are_counted() {
    let f = node();
    let (r, mut rx) = start(&f, fast()).await;
    f.push(build::contact(c::PUSH_NEW_ADVERT, &[9; 32], 1, "stranger", 1_800_000_200, 0));
    event(&mut rx, |e| matches!(e, RadioEvent::Advert { name: Some(n), .. } if n == "stranger")).await;
    let mut adv = vec![c::PUSH_ADVERT];
    adv.extend_from_slice(&[1; 32]);
    f.push(adv);
    f.push(vec![c::PUSH_CONTACTS_FULL]);
    let mut del = vec![c::PUSH_CONTACT_DELETED];
    del.extend_from_slice(&[2; 32]);
    f.push(del);
    until("counted", || r.status().unwrap()["contactsDeleted"] == 1).await;
    let s = r.status().unwrap();
    assert_eq!((s["newAdverts"].clone(), s["knownAdverts"].clone(), s["contactsFull"].clone()), (json!(1), json!(1), json!(1)));
    assert_eq!(s["unknownPushes"], 0);
    let names: Vec<_> = r.contacts(10).await.unwrap().into_iter().filter_map(|c| c.name).collect();
    assert!(!names.contains(&"bob".to_string()), "an overwritten contact leaves the mirror: {names:?}");
}

fn scoped_packet(secret: &[u8; 16], data_type: u16, data: &[u8], scope: &str, direct: bool) -> Vec<u8> {
    let payload = pk::encrypt_group(&pk::group_data_plain(data_type, data), secret);
    let code = pk::transport_code(&pk::region_key(scope), 6, &payload);
    let (route, bits) = if direct { (pk::Route::TDirect, 3) } else { (pk::Route::TFlood, 0) };
    pk::Packet {
        header: bits | (6 << 2),
        route,
        payload_type: 6,
        version: 0,
        transport_codes: Some([code, 0]),
        path_hash_size: 1,
        hop_count: 1,
        path: vec![0xAA],
        payload,
    }
    .to_bytes()
}

#[tokio::test]
async fn rx_scope_transport_code_and_the_scope_name() {
    let f = node();
    let (r, mut rx) = start(&f, fast()).await;
    r.set_scope_names(vec!["sk".into(), "#sk-ba".into(), "cz".into()]);
    let pkt = scoped_packet(&pk::hashtag_secret("#nostr"), 0xFF6C, &[1, 2, 3], "sk", false);
    let want = pk::Packet::parse(&pkt).unwrap().transport_codes.unwrap()[0];
    f.hear(&pkt, -3.0, -90);
    f.queue_message(build::channel_data(-12, 1, 0x01, 0xFF6C, &[1, 2, 3]));
    match event(&mut rx, |e| matches!(e, RadioEvent::ChannelData { .. })).await {
        RadioEvent::ChannelData { data_type, meta, .. } => {
            assert_eq!(data_type, 0xFF6C);
            assert_eq!(meta.route_type, Some(RouteType::TFlood));
            assert_eq!((meta.transport_code, meta.scope.as_deref()), (Some(want), Some("sk")));
            assert_eq!(meta.hops, Some(1));
            assert!(!meta.queued, "heard live");
        }
        _ => unreachable!(),
    }
    // A scope no known name gives: the code, no name. DIRECT with codes: no hop count.
    let pkt = scoped_packet(&pk::hashtag_secret("#nostr"), 0xFF4C, &[4], "de", true);
    f.hear(&pkt, -3.0, -90);
    match event(&mut rx, |e| matches!(e, RadioEvent::RawPacket { .. })).await {
        RadioEvent::RawPacket { meta, .. } => {
            assert_eq!(meta.route_type, Some(RouteType::TDirect));
            assert!(meta.transport_code.is_some());
            assert_eq!((meta.scope, meta.hops), (None, None));
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn radio_reboot_by_command_handshakes_again() {
    let f = node();
    let (r, mut rx) = start(&f, fast()).await;
    let probes = f.commands_of(c::CMD_DEVICE_QUERY).len();
    r.reboot().await.unwrap();
    assert_eq!(f.reboot_count(), 1);
    assert_eq!(f.commands_of(c::CMD_REBOOT)[0], c::reboot());
    event(&mut rx, |_| r.state() != LinkState::Ready).await;
    assert!(r.wait_ready(Duration::from_secs(5)).await, "{:?}", r.last_error());
    assert_eq!(f.commands_of(c::CMD_DEVICE_QUERY).len(), probes + 1, "probed again after the boot");
    assert_eq!(f.open_count(), 1, "same port, no reopen");
    assert_eq!(r.health().reboots, 1);
    // While the radio is away there is nothing to reboot.
    f.disconnect();
    until("away", || r.state() != LinkState::Ready).await;
    assert_eq!(r.reboot().await, Err(RadioError::NotConnected));
}

#[tokio::test]
async fn einval_on_open_is_a_wedged_port_and_runs_the_recover_hook() {
    let dir = std::env::temp_dir().join(format!("meshcored-recover-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let mark = dir.join("runs");
    let _ = std::fs::remove_file(&mark);
    let cfg = CompanionCfg {
        wedged_after_opens: 3,
        recover_cmd: Some(format!("echo \"$MESHCORED_PORT $MESHCORED_REASON\" >> '{}'", mark.display())),
        recover_backoff: vec![Duration::ZERO, Duration::from_secs(3600)],
        ..fast()
    };
    let f = node();
    f.fail_next_opens_einval(6);
    let r = Arc::new(CompanionRadio::start(Arc::new(f.clone()), cfg));
    until("wedged", || r.health().port_wedged).await;
    assert_eq!(r.link_up(), Some(false));
    let link = r.link().unwrap();
    assert_eq!((link["state"].as_str(), link["portWedged"].as_bool()), (Some("port_wedged"), Some(true)), "{link}");
    until("the hook ran", || std::fs::read_to_string(&mark).is_ok_and(|t| !t.is_empty())).await;
    // Back-off: one run, the next one an hour later.
    until("the opens work again", || r.state() == LinkState::Ready).await;
    let runs = std::fs::read_to_string(&mark).unwrap();
    assert_eq!(runs.lines().collect::<Vec<_>>(), vec!["fake-serial port_wedged"]);
    let h = r.health();
    assert!(!h.port_wedged && h.open_failures_in_a_row == 0, "{h:?}");
    assert_eq!((h.recover_runs, h.last_recover_result.as_deref()), (1, Some("ok")));
    assert!(h.hard_resets <= 1, "resets are not counted once the port is known to be wedged: {h:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn other_open_errors_are_not_a_wedge() {
    let f = node();
    f.fail_next_opens(5);
    let r = Arc::new(CompanionRadio::start(Arc::new(f.clone()), fast()));
    until("ready", || r.state() == LinkState::Ready).await;
    assert!(!r.health().port_wedged);
    assert_eq!(r.health().recover_runs, 0);
}
