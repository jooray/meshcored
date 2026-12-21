//! Hardware check of escalation stage (c): opens the port with the RTS reset pulse, prints what the
//! board says while it boots, then asks `DEVICE_QUERY`. Transmits nothing on the radio.
use mc_radio::SerialOpener;
use mc_wire::companion as c;
use meshcored::companion::SerialPortOpener;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() {
    let path = std::env::args().nth(1).expect("usage: hardreset <port>");
    let o = SerialPortOpener { port: path, baud: 115_200 };
    let t = Instant::now();
    let mut p = o.open(true).await.expect("open");
    let mut buf = [0u8; 512];
    let mut got = 0usize;
    let mut first = vec![];
    while t.elapsed() < Duration::from_secs(6) {
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(200), p.read(&mut buf)).await {
            if first.len() < 48 {
                first.extend_from_slice(&buf[..n.min(48 - first.len())]);
            }
            got += n;
        }
    }
    println!("bytes during boot: {got}, first: {}", String::from_utf8_lossy(&first).escape_debug());
    p.write_all(&mc_wire::encode(&c::device_query()).unwrap()).await.unwrap();
    let mut dec = mc_wire::Decoder::new();
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(200), p.read(&mut buf)).await {
            for f in dec.push(&buf[..n]) {
                if let c::Incoming::DeviceInfo(d) = c::decode(&f) {
                    println!("DEVICE_INFO after reset: ver code {} firmware {}", d.ver_code, d.version);
                    return;
                }
            }
        }
    }
    println!("no DEVICE_INFO within 3 s of the boot window");
}
