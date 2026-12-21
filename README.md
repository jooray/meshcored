# meshcored

A MeshCore companion radio talks to one program at a time. Whichever app holds the USB or
Bluetooth connection owns the mesh, and every other app has to wait or take the radio away from
it. meshcored is a small daemon that holds the radio and shares it. Other programs on the same
machine connect to it over the [MeshCore Local API](https://github.com/jooray/meshcore-local-api),
a loopback WebSocket protocol: they pair once with a key you approve, subscribe to the channels
they care about and send through the same radio.

Reticulum users will know the pattern from `rnsd`. With meshcored, a bot, a Nostr bridge and a
tracker gateway can run side by side on one computer with one LoRa node plugged into it.

## Status

Early: version 0.1.0, no releases yet.

- Works: companion mode. meshcored drives a stock MeshCore companion firmware over USB serial
  and serves Local API protocol 1 on `127.0.0.1`. The test suite (175 tests, no radio needed)
  covers the API, pairing, the companion driver against a simulated node, reconnects and
  recovery from a stuck radio. One instance has been running unattended on a Mac since
  November 2026, serving a chat bot and a Nostr bridge from a Heltec V3.
- Tested on macOS on Apple Silicon, with companion firmware v1.18.0 on a Heltec Wireless
  Stick V3. Linux uses the same code and XDG paths, but nobody has run it there yet. The CI
  builds and tests on both.
- Not built yet: KISS modem mode, where meshcored would be the MeshCore node itself and could
  report the exact time a packet left the radio (`send.result`). The `mode = "kiss"` setting is
  rejected today.
- The config file and the command line may change before 1.0. The Local API
  is versioned separately and only grows by addition.

## What you need

- A MeshCore node with the **companion USB** firmware, version `companion-v1.16.0` or newer
  (firmware ver code 13 or higher; v1.18.0 is the one tested). Somewhat older firmware connects,
  but features that need newer commands are left out of the capability list.
- Rust stable (edition 2021).
- On Linux, the libudev headers (`libudev-dev` on Debian and Ubuntu) for the serial port crate.

## Build

```sh
cargo build --release          # target/release/meshcored
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Run

Check what is on the port first. `probe` opens it, prints the firmware, identity, radio preset and
channels, and closes it. It transmits nothing and changes no settings, but opening the port resets
most boards, so a node loses any messages still waiting in its memory:

```sh
meshcored probe /dev/cu.usbserial-0001      # macOS; on Linux something like /dev/ttyUSB0
```

Then write a config (below) and start the daemon in the foreground:

```sh
meshcored run
meshcored status          # exit code 0 only when the radio is ready
```

On macOS, `meshcored install-launchd --load` writes and loads a LaunchAgent
(`~/Library/LaunchAgents/local.meshcored.plist`) that restarts the daemon if it exits; add `--print`
to see the plist first. A LaunchAgent runs only while you are logged in. On Linux, run it under a
systemd user unit; there is no installer for that yet.

### Pairing clients

A client that connects for the first time asks to pair. You approve it from the command line:

```sh
meshcored pair list
meshcored pair approve <fingerprint>            # add --allow raw for raw packet access
meshcored clients list
meshcored clients revoke <fingerprint>
```

For unattended setups, put the client's public key in the config under `[pairing] allow` instead.
When `join.policy = "ask"`, a client that wants to add a hashtag channel to the radio waits for
`meshcored join approve`.

## Configuration

`~/.config/meshcored/config.toml` (or `--config <file>`). Without a file, meshcored starts with a
simulated radio: good for trying a client, but it talks to no mesh. A minimal real config:

```toml
[listen]
port = 8787                 # ws://127.0.0.1:8787/api/v1, loopback only

[radio]
mode = "auto"               # "auto" or "companion"; "fake" is the simulator
port = "auto"               # or a path; "auto" picks the only USB serial adapter
sync_clock = true           # set the node's clock on connect; false leaves the node alone

[pairing]
# allow = [{ name = "my-bot", public_key = "<base64 of the 64-byte X||Y point>", permissions = [] }]

[join]
policy = "ask"              # ask, allow or deny

[tx]
budget = "auto"             # transmit-time cap: "auto", "5%" (of each hour) or "off"

[status_http]
enabled = false             # GET /status and /healthz on 127.0.0.1:8788

[log]
# file = "/path/to/meshcored.log"
```

State (paired clients, the message archive, airtime ledger) lives in
`~/Library/Application Support/meshcored` on macOS and `$XDG_STATE_HOME/meshcored` on Linux.
`budget = "auto"` is 80 % of the legal duty cycle for the EU 868 MHz sub-band the radio is on;
meshcored knows no other band plan yet and falls back to 0.8 % of the hour elsewhere, so outside
the EU set the budget yourself. Every key, with its default, is in [`crates/meshcored/src/config.rs`](crates/meshcored/src/config.rs).
Unknown keys are an error (except inside `[[regions]]` entries), so a typo stops the daemon instead of being ignored. meshcored warns
at startup if other users can write the config file.

## The Local API in brief

The full protocol is in [SPEC.md](https://github.com/jooray/meshcore-local-api/blob/main/SPEC.md)
of `jooray/meshcore-local-api`, with test vectors and client libraries for Kotlin, Python and
JavaScript. In short:

- A WebSocket at `ws://127.0.0.1:8787/api/v1`, JSON messages, protocol version 1.
- A client proves it holds a P-256 key; the server owner approves its fingerprint once.
- Methods: `device.info`, `channels.list`, `channels.join`, `contacts.list`, `regions.list`,
  `regions.resolve`, `events.subscribe`, `events.unsubscribe`, `channel.sendText`,
  `channel.sendData`, `direct.sendText`, `advert.send`, `radio.stats`, `radio.reboot`, and
  `packet.sendRaw` for clients with the `raw` permission.
- Events: `channel.text`, `channel.data`, `direct.text`, `advert`, `packet.raw` and `device`
  pushes.
  A subscription can ask for missed events with `since`; meshcored replays texts, and channel data
  for the channels the client subscribed to before, from its archive.
- Optional features are announced in `hello.capabilities`, so a client checks before it uses
  them. meshcored's list depends on the firmware it finds.

Received events carry path, hop count, SNR and RSSI where the firmware provides them. Sends can go
flood, zero-hop or along a given path, and can be scoped to a region.

## How it relates to the rest

- MeshCore ([meshcore-dev/MeshCore](https://github.com/meshcore-dev/MeshCore)) is the firmware.
  meshcored speaks its companion serial protocol and needs no firmware changes.
- MeshCore Hub is the same API on a phone: the MeshCore Open app with the Local API added,
  built from the `hub` branch of [jooray/meshcore-open](https://github.com/jooray/meshcore-open).
  The API is proposed upstream in
  [zjs81/meshcore-open#628](https://github.com/zjs81/meshcore-open/pull/628). A client written for
  one works with the other: use the Hub when the radio is paired to a phone, meshcored when it is
  plugged into a computer.
- Clients include [LibreTag](https://github.com/jooray/libretag) and its Nostr bridge,
  [Roadbeacon](https://github.com/jooray/roadbeacon) and a MeshCore chat bot.

## Roadmap

1. Done: the Local API server, the companion driver, airtime accounting and a transmit cap, raw
   packets, `probe`, node pinning (a different node on the port is refused until you run
   `meshcored radio accept`), launchd support, the HTTP status endpoint.
2. Next: Linux as a tested platform with a systemd unit, a first tagged release with binaries,
   and the dependency updates that are due (rusqlite, p256).
3. Later, if measurements show it is worth it: KISS modem mode, where meshcored runs the MeshCore
   packet layer itself.

## Security

meshcored listens on loopback only, refuses browser connections (any `Origin` header) and
unexpected `Host` headers, and gives the radio only to clients you approved. See
[SECURITY.md](SECURITY.md) to report a problem.

## Licence

MIT, see [LICENSE](LICENSE). The protocol specification and its client libraries in
`jooray/meshcore-local-api` are MIT as well.

## Contact

Issues and questions: [GitHub issues](https://github.com/jooray/meshcored/issues).

<!-- jooray-links:start -->
### More from me

**Related projects**

- [MeshCore Local API](https://github.com/jooray/meshcore-local-api): the protocol meshcored serves
- [LibreTag](https://github.com/jooray/libretag): open LoRa tracker tag, a Local API client
- [Roadbeacon](https://github.com/jooray/roadbeacon): road events over the mesh

**Full project showcase:** [all my projects](https://juraj.bednar.io/showcase/).

I write about building things on [my blog](https://juraj.bednar.io/en/blog-en/). I also wrote a cypherpunk novel, [Tamers of Entropy](https://tamersofentropy.net/), and there is a [trailer](https://tamersofentropy.net/#trailer).
<!-- jooray-links:end -->
