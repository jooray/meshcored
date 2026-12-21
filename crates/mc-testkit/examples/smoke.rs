//! Non-transmitting smoke test client for a running `meshcored`:
//!   smoke keygen <keyfile>            writes a P-256 key, prints the `[[pairing.allow]]` entry
//!   smoke run <url> <keyfile> <secs>  pairs, prints device.info, channels.list, contacts.list and a
//!                                     summary of the raw packets heard during <secs>
//! It never calls a send method.

use mc_testkit::TestClient;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("keygen") => {
            let key = SigningKey::random(&mut rand::rngs::OsRng);
            std::fs::write(&a[2], key.to_bytes()).unwrap();
            use base64::Engine;
            let point = key.verifying_key().to_encoded_point(false);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&point.as_bytes()[1..]);
            println!("[[pairing.allow]]\nname = \"smoke\"\npublic_key = \"{b64}\"\npermissions = [\"raw\"]");
        }
        Some("run") => run(&a[2], &a[3], a[4].parse().unwrap()).await,
        _ => eprintln!("usage: smoke keygen <keyfile> | smoke run <url> <keyfile> <secs>"),
    }
}

async fn run(url: &str, keyfile: &str, secs: u64) {
    let key = SigningKey::from_slice(&std::fs::read(keyfile).unwrap()).unwrap();
    let mut c = TestClient::connect(url, "smoke").await.unwrap().with_key(key);
    let hello = c.handshake(true, Duration::from_secs(10)).await.unwrap();
    println!("hello.device       {}", hello["device"]);
    println!("hello.server       {}", hello["server"]);
    println!("hello.capabilities {}", hello["capabilities"]);
    println!("hello.limits       {}", hello["limits"]);
    for m in ["device.info", "channels.list", "contacts.list"] {
        let r = c.call(m, json!({})).await.unwrap();
        let mut res = r["result"].clone();
        if m == "contacts.list" {
            let n = res["contacts"].as_array().map_or(0, Vec::len);
            let first: Vec<Value> = res["contacts"].as_array().cloned().unwrap_or_default().into_iter().take(3).map(|c| c["name"].clone()).collect();
            res = json!({"count": n, "first_names": first});
        }
        println!("{m:<14} ok={} {}", r["ok"], res);
    }
    let r = c.call("events.subscribe", json!({"events":["packet.raw","channel.data","channel.text","advert"]})).await.unwrap();
    println!("subscribe          ok={} {}", r["ok"], r["error"]);
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut raw, mut other) = (0, 0);
    while Instant::now() < end {
        let Ok(v) = c.next_frame(end.saturating_duration_since(Instant::now()).max(Duration::from_millis(50))).await else { continue };
        if v["type"] == "event" {
            let e = &v["event"];
            if e["type"] == "packet.raw" {
                raw += 1;
                if raw <= 10 {
                    println!(
                        "packet.raw #{raw}: payloadType={} len={} route={} hops={} snr={} rssi={} dup={}",
                        e["payloadType"], e["raw"].as_str().map_or(0, |s| s.len() / 2), e["routeType"], e["hops"], e["snrDb"], e["rssiDbm"], e["duplicate"]
                    );
                }
            } else {
                other += 1;
                println!("event {} (channel={} snr={} rssi={} path={})", e["type"], e["channel"], e["snrDb"], e["rssiDbm"], e["path"]);
            }
        } else if v["type"] == "device" {
            println!("device push: connected={}", v["device"]["connected"]);
        }
    }
    println!("heard {raw} raw packets, {other} other events in {secs} s");
}
