//! A real daemon over `FakeRadio`, steered through stdin. Used by the MeshCore-BTC tests (`node --test`)
//! to exercise the bot against the real Local API server. Nothing is transmitted.
//!
//! Usage: testd --state-dir DIR --port N [--allow-key BASE64_XY]...
//! Stdout: `READY <port>`, then one `SENT <json>` / `OK` line per command.
//! Stdin (JSON lines): {"cmd":"channel_text","channel","sender","text"}, {"cmd":"direct_text","pubkey","name","text","sentAtMs"},
//! {"cmd":"connected","value":bool}, {"cmd":"contact","pubkey","name"}, {"cmd":"sent"}, {"cmd":"quit"}.

use mc_radio::{Contact, RadioEvent, RxMeta};
use mc_testkit::{FakeRadio, Sent};
use meshcored::config::{AllowedClient, Config};
use meshcored::store::Store;
use meshcored::Daemon;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let (mut dir, mut port, mut keys) = (PathBuf::from("."), 0u16, vec![]);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--state-dir" => dir = args.next().unwrap().into(),
            "--port" => port = args.next().unwrap().parse()?,
            "--allow-key" => keys.push(args.next().unwrap()),
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    let mut cfg = Config::default();
    cfg.listen.port = port;
    cfg.tx.quiet_ms = 0;
    cfg.tx.quiet_max_wait_ms = 0;
    cfg.limits.min_send_gap_ms = Some(0);
    cfg.join.policy = meshcored::config::JoinPolicy::Deny;
    cfg.pairing.allow = keys
        .into_iter()
        .map(|k| AllowedClient { name: "bot".into(), public_key: k, permissions: vec![] })
        .collect();
    std::fs::create_dir_all(&dir)?;
    let radio = Arc::new(FakeRadio::new().with_channels(&["Public", "Bitcoin Club", "Friends"]));
    let store = Store::open(&dir.join("state.db"))?;
    let daemon = Daemon::start(cfg, radio.clone(), store, None).await?;
    println!("READY {}", daemon.addr.port());

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        match v["cmd"].as_str().unwrap_or_default() {
            "channel_text" => {
                let name = s("channel");
                let idx = [("Public", 0u8), ("Bitcoin Club", 1), ("Friends", 2)].iter().find(|c| c.0 == name).map_or(0, |c| c.1);
                radio.inject(RadioEvent::ChannelText {
                    channel: name,
                    channel_index: idx,
                    sender_name: s("sender"),
                    sender_key_hex: None,
                    text: s("text"),
                    sent_at_ms: chrono_ms(),
                    message_id: format!("t{}", chrono_ms()),
                    meta: RxMeta { snr_db: Some(6.25), ..Default::default() },
                });
                println!("OK");
            }
            "direct_text" => {
                radio.inject(RadioEvent::DirectText {
                    pubkey: s("pubkey"),
                    name: v["name"].as_str().map(String::from),
                    sender_ambiguous: false,
                    text: s("text"),
                    sent_at_ms: v["sentAtMs"].as_i64().unwrap_or_else(chrono_ms),
                    message_id: format!("d{}", chrono_ms()),
                    meta: RxMeta::default(),
                });
                println!("OK");
            }
            "contact" => {
                radio.add_contact(Contact { pubkey: s("pubkey"), name: Some(s("name")), kind: 1, last_seen: None });
                println!("OK");
            }
            "connected" => {
                radio.set_connected(v["value"].as_bool().unwrap_or(true));
                daemon.hub.refresh_device().await;
                println!("OK");
            }
            "sent" => {
                let list: Vec<Value> = radio
                    .sent()
                    .into_iter()
                    .map(|x| match x {
                        Sent::ChannelText { channel, text, .. } => json!({"kind":"channel","channel":channel,"text":text}),
                        Sent::DirectText { pubkey, text } => json!({"kind":"direct","pubkey":pubkey,"text":text}),
                        other => json!({"kind": format!("{other:?}")}),
                    })
                    .collect();
                println!("SENT {}", Value::Array(list));
            }
            "quit" => break,
            _ => println!("ERR unknown command"),
        }
    }
    daemon.stop().await;
    Ok(())
}

fn chrono_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}
