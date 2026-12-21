//! `meshcored probe <port>`: what is on this port? Opens it, handshakes, reads identity, preset,
//! channels and the contact count, and closes it. Transmits nothing, changes nothing on the node
//! (no clock sync, the offline message queue is left alone). DESIGN 15.5.

use mc_radio::Radio;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

use crate::companion::{CompanionCfg, CompanionRadio, SerialPortOpener};

pub async fn probe(port: &str, baud: u32, wait: Duration) -> anyhow::Result<Value> {
    let opener = Arc::new(SerialPortOpener { port: port.to_string(), baud });
    probe_with(opener, wait, CompanionCfg::default()).await
}

pub async fn probe_with(opener: Arc<dyn mc_radio::SerialOpener>, wait: Duration, base: CompanionCfg) -> anyhow::Result<Value> {
    let cfg = CompanionCfg { sync_clock: false, read_queue: false, app_name: "meshcored-probe".into(), ..base };
    let radio = CompanionRadio::start(opener.clone(), cfg);
    if !radio.wait_ready(wait).await {
        let why = radio.last_error().unwrap_or_else(|| "no answer".into());
        anyhow::bail!("{}: {why}", opener.describe());
    }
    // The contact mirror fills in the background; give it a moment.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let info = radio.info().await?;
    let channels = radio.channels().await?;
    let contacts = radio.contacts(500).await?;
    let caps = radio.capabilities();
    let status = radio.status().unwrap_or(Value::Null);
    Ok(json!({
        "port": opener.describe(),
        "mode": "companion",
        "firmware": status["firmware"],
        "firmwareVerCode": info.firmware_ver_code,
        "name": info.name,
        "pubkey": info.pubkey,
        "radio": info.radio.map(|r| json!({"freqHz": r.freq_hz, "bwHz": r.bw_hz, "sf": r.sf, "cr": r.cr, "txPowerDbm": r.tx_power_dbm})),
        "channels": channels.iter().map(|c| json!({"index": c.index, "name": c.name})).collect::<Vec<_>>(),
        "contacts": contacts.len(),
        "capabilities": caps.names(),
        "note": "nothing was transmitted and nothing was changed on the node",
    }))
}

pub fn print(v: &Value) {
    println!("port:      {}", v["port"].as_str().unwrap_or("?"));
    println!("mode:      {}", v["mode"].as_str().unwrap_or("?"));
    println!("firmware:  {} (ver code {})", v["firmware"].as_str().unwrap_or("?"), v["firmwareVerCode"]);
    println!("node:      {}", v["name"].as_str().unwrap_or("?"));
    println!("pubkey:    {}", v["pubkey"].as_str().unwrap_or("?"));
    if let Some(r) = v["radio"].as_object() {
        println!(
            "radio:     {} kHz, BW {} Hz, SF{}, CR4/{}, {} dBm (unchanged)",
            r["freqHz"].as_u64().unwrap_or(0) / 1000,
            r["bwHz"],
            r["sf"],
            r["cr"],
            r["txPowerDbm"]
        );
    }
    for c in v["channels"].as_array().into_iter().flatten() {
        println!("channel:   {} {}", c["index"], c["name"].as_str().unwrap_or("?"));
    }
    println!("contacts:  {}", v["contacts"]);
    println!("capabilities: {}", v["capabilities"]);
    println!("{}", v["note"].as_str().unwrap_or(""));
}
