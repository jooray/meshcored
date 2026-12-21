//! Typed companion protocol: command encoders and a tolerant decoder for responses and pushes.
//!
//! Layouts follow `MyMesh.cpp` (ver code 14). The decoder accepts frames longer than expected
//! (newer firmware appends fields) and never panics; a frame it cannot read becomes
//! [`Incoming::Unknown`] so the caller can log its code and length and move on.

pub const CMD_APP_START: u8 = 1;
pub const CMD_SEND_TXT_MSG: u8 = 2;
pub const CMD_SEND_CHANNEL_TXT_MSG: u8 = 3;
pub const CMD_GET_CONTACTS: u8 = 4;
pub const CMD_GET_DEVICE_TIME: u8 = 5;
pub const CMD_SET_DEVICE_TIME: u8 = 6;
pub const CMD_REBOOT: u8 = 19;
pub const CMD_SEND_SELF_ADVERT: u8 = 7;
pub const CMD_SYNC_NEXT_MESSAGE: u8 = 10;
pub const CMD_GET_BATT_AND_STORAGE: u8 = 20;
pub const CMD_DEVICE_QUERY: u8 = 22;
pub const CMD_GET_CHANNEL: u8 = 31;
pub const CMD_SET_CHANNEL: u8 = 32;
pub const CMD_SET_OTHER_PARAMS: u8 = 38;
pub const CMD_SET_FLOOD_SCOPE_KEY: u8 = 54;
pub const CMD_GET_STATS: u8 = 56;
pub const CMD_GET_AUTOADD_CONFIG: u8 = 59;
pub const CMD_SEND_CHANNEL_DATA: u8 = 62;
pub const CMD_SEND_RAW_PACKET: u8 = 65;

pub const RESP_OK: u8 = 0;
pub const RESP_ERR: u8 = 1;
pub const RESP_CONTACTS_START: u8 = 2;
pub const RESP_CONTACT: u8 = 3;
pub const RESP_END_OF_CONTACTS: u8 = 4;
pub const RESP_SELF_INFO: u8 = 5;
pub const RESP_SENT: u8 = 6;
pub const RESP_CONTACT_MSG_RECV: u8 = 7;
pub const RESP_CHANNEL_MSG_RECV: u8 = 8;
pub const RESP_CURR_TIME: u8 = 9;
pub const RESP_NO_MORE_MESSAGES: u8 = 10;
pub const RESP_BATT_AND_STORAGE: u8 = 12;
pub const RESP_DEVICE_INFO: u8 = 13;
pub const RESP_CONTACT_MSG_RECV_V3: u8 = 16;
pub const RESP_CHANNEL_MSG_RECV_V3: u8 = 17;
pub const RESP_CHANNEL_INFO: u8 = 18;
pub const RESP_STATS: u8 = 24;
pub const RESP_AUTOADD_CONFIG: u8 = 25;
pub const RESP_CHANNEL_DATA_RECV: u8 = 27;

pub const PUSH_ADVERT: u8 = 0x80;
pub const PUSH_MSG_WAITING: u8 = 0x83;
pub const PUSH_LOG_RX_DATA: u8 = 0x88;
pub const PUSH_NEW_ADVERT: u8 = 0x8A;
/// The node overwrote its oldest contact to make room (auto-add with "overwrite oldest").
pub const PUSH_CONTACT_DELETED: u8 = 0x8F;
/// The node's contact table is full; a new advert was not added.
pub const PUSH_CONTACTS_FULL: u8 = 0x90;

pub const ERR_UNSUPPORTED_CMD: u8 = 1;
pub const ERR_NOT_FOUND: u8 = 2;
pub const ERR_TABLE_FULL: u8 = 3;
pub const ERR_BAD_STATE: u8 = 4;
pub const ERR_ILLEGAL_ARG: u8 = 6;

/// `path_len` meaning flood (also "not a flood" on received frames).
pub const PATH_FLOOD: u8 = 0xFF;
/// Frame sizes: the companion protocol limit is 172 bytes.
pub const MAX_COMPANION_FRAME: usize = 172;

pub const STATS_RADIO: u8 = 1;

// --- commands

/// Protocol version the host announces; >= 3 gives V3 frames with SNR.
pub const APP_TARGET_VER: u8 = 3;

pub fn device_query() -> Vec<u8> {
    vec![CMD_DEVICE_QUERY, APP_TARGET_VER]
}

pub fn app_start(app_name: &str) -> Vec<u8> {
    let mut v = vec![CMD_APP_START, APP_TARGET_VER, 0, 0, 0, 0, 0, 0];
    v.extend_from_slice(app_name.as_bytes());
    v
}

pub fn set_device_time(secs: u32) -> Vec<u8> {
    let mut v = vec![CMD_SET_DEVICE_TIME];
    v.extend_from_slice(&secs.to_le_bytes());
    v
}

pub fn get_device_time() -> Vec<u8> {
    vec![CMD_GET_DEVICE_TIME]
}

/// The firmware reboots and sends no answer.
pub fn reboot() -> Vec<u8> {
    vec![CMD_REBOOT, b'r', b'e', b'b', b'o', b'o', b't']
}

pub fn get_channel(idx: u8) -> Vec<u8> {
    vec![CMD_GET_CHANNEL, idx]
}

pub fn set_channel(idx: u8, name: &str, secret: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![CMD_SET_CHANNEL, idx];
    let mut n = [0u8; 32];
    let b = name.as_bytes();
    let l = b.len().min(31);
    n[..l].copy_from_slice(&b[..l]);
    v.extend_from_slice(&n);
    v.extend_from_slice(secret);
    v
}

pub fn get_contacts(since: Option<u32>) -> Vec<u8> {
    let mut v = vec![CMD_GET_CONTACTS];
    if let Some(s) = since {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

pub fn sync_next_message() -> Vec<u8> {
    vec![CMD_SYNC_NEXT_MESSAGE]
}

pub fn get_battery() -> Vec<u8> {
    vec![CMD_GET_BATT_AND_STORAGE]
}

pub fn get_radio_stats() -> Vec<u8> {
    vec![CMD_GET_STATS, STATS_RADIO]
}

/// `CMD_SET_OTHER_PARAMS` with only byte 1 (`manual_add_contacts`). The firmware (companion v1.18,
/// `MyMesh.cpp`) reads telemetry modes, `advert_loc_policy` and `multi_acks` only when the frame is
/// at least 3, 4 or 5 bytes long, so this 2-byte frame leaves them as they are. It saves the prefs
/// to flash and answers `OK`. `true` = manual add (the node no longer adds contacts by itself, unless
/// the auto-add type bits of `CMD_SET_AUTOADD_CONFIG` say so).
pub fn set_manual_add_contacts(manual: bool) -> Vec<u8> {
    vec![CMD_SET_OTHER_PARAMS, manual as u8]
}

pub fn get_autoadd_config() -> Vec<u8> {
    vec![CMD_GET_AUTOADD_CONFIG]
}

pub fn send_self_advert(flood: bool) -> Vec<u8> {
    vec![CMD_SEND_SELF_ADVERT, flood as u8]
}

pub fn send_channel_text(idx: u8, timestamp: u32, text: &str) -> Vec<u8> {
    let mut v = vec![CMD_SEND_CHANNEL_TXT_MSG, 0, idx];
    v.extend_from_slice(&timestamp.to_le_bytes());
    v.extend_from_slice(text.as_bytes());
    v
}

/// `[2][txt_type 0][attempt 0][timestamp LE32][pubkey prefix 6][text]`
pub fn send_direct_text(prefix: &[u8; 6], timestamp: u32, text: &str) -> Vec<u8> {
    let mut v = vec![CMD_SEND_TXT_MSG, 0, 0];
    v.extend_from_slice(&timestamp.to_le_bytes());
    v.extend_from_slice(prefix);
    v.extend_from_slice(text.as_bytes());
    v
}

/// `[62][idx][path_len][path bytes][data_type LE16][data]`. `path_len` is [`PATH_FLOOD`] for a
/// flood, `0` for zero-hop, otherwise the encoded length byte and `path` holds `count * size` bytes.
pub fn send_channel_data(
    idx: u8,
    path_len: u8,
    path: &[u8],
    data_type: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut v = vec![CMD_SEND_CHANNEL_DATA, idx, path_len];
    if path_len != PATH_FLOOD {
        v.extend_from_slice(path);
    }
    v.extend_from_slice(&data_type.to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// `[65][priority][packet]`
pub fn send_raw_packet(priority: u8, packet: &[u8]) -> Vec<u8> {
    let mut v = vec![CMD_SEND_RAW_PACKET, priority];
    v.extend_from_slice(packet);
    v
}

/// `[54][0][key16]` scopes the next floods to a region; without a key it resets to the default.
pub fn set_flood_scope(key: Option<&[u8; 16]>) -> Vec<u8> {
    let mut v = vec![CMD_SET_FLOOD_SCOPE_KEY, 0];
    if let Some(k) = key {
        v.extend_from_slice(k);
    }
    v
}

// --- responses and pushes

#[derive(Clone, Debug, PartialEq)]
pub struct DeviceInfo {
    pub ver_code: u8,
    pub max_contacts: u16,
    pub max_channels: u8,
    pub build_date: String,
    pub manufacturer: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SelfInfo {
    pub adv_type: u8,
    pub tx_power_dbm: u8,
    pub max_tx_power_dbm: u8,
    pub pubkey: [u8; 32],
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    pub cr: u8,
    /// `manual_add_contacts` (byte 47); bit 0 set = the node does not add contacts by itself.
    pub manual_add_contacts: u8,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ContactRecord {
    pub pubkey: [u8; 32],
    pub kind: u8,
    pub flags: u8,
    pub out_path_len: u8,
    pub name: String,
    pub last_advert: u32,
    pub lastmod: Option<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Incoming {
    Ok,
    Err(u8),
    DeviceInfo(DeviceInfo),
    SelfInfo(SelfInfo),
    ContactsStart(u32),
    Contact(ContactRecord),
    EndOfContacts(u32),
    Sent,
    ChannelInfo {
        idx: u8,
        name: String,
        secret: [u8; 16],
    },
    NoMoreMessages,
    ChannelMsg {
        snr_q: i8,
        idx: u8,
        path_len: u8,
        txt_type: u8,
        timestamp: u32,
        text: Vec<u8>,
    },
    ContactMsg {
        snr_q: i8,
        prefix: [u8; 6],
        path_len: u8,
        txt_type: u8,
        timestamp: u32,
        text: Vec<u8>,
    },
    ChannelData {
        snr_q: i8,
        idx: u8,
        path_len: u8,
        data_type: u16,
        data: Vec<u8>,
    },
    DeviceTime(u32),
    Battery {
        millivolts: u16,
    },
    /// `RESP_AUTOADD_CONFIG`: the type bits and the hop limit for auto-adding contacts.
    AutoaddConfig {
        config: u8,
        max_hops: u8,
    },
    RadioStats {
        noise_floor_dbm: i16,
        last_rssi_dbm: i8,
        last_snr_q: i8,
        tx_air_secs: u32,
        rx_air_secs: u32,
    },
    // pushes
    PushAdvert {
        pubkey: [u8; 32],
    },
    PushNewAdvert(ContactRecord),
    PushMsgWaiting,
    PushContactDeleted {
        pubkey: [u8; 32],
    },
    PushContactsFull,
    PushLogRxData {
        snr_q: i8,
        rssi: i8,
        raw: Vec<u8>,
    },
    /// Anything else, including pushes we do not use.
    Unknown {
        code: u8,
        len: usize,
    },
}

impl Incoming {
    /// Codes >= 0x80 are unsolicited and never answer a command.
    pub fn is_push(&self) -> bool {
        match self {
            Incoming::PushAdvert { .. }
            | Incoming::PushNewAdvert(_)
            | Incoming::PushMsgWaiting
            | Incoming::PushContactDeleted { .. }
            | Incoming::PushContactsFull
            | Incoming::PushLogRxData { .. } => true,
            Incoming::Unknown { code, .. } => *code >= 0x80,
            _ => false,
        }
    }
}

/// A fixed-width NUL-padded string.
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn contact(f: &[u8]) -> Option<ContactRecord> {
    // [code][pub 32][type][flags][out_path_len][out_path 64][name 32][last_advert 4][lat 4][lon 4][lastmod 4]
    if f.len() < 1 + 32 + 3 + 64 + 32 + 4 {
        return None;
    }
    let name_at = 1 + 32 + 3 + 64;
    Some(ContactRecord {
        pubkey: f[1..33].try_into().ok()?,
        kind: f[33],
        flags: f[34],
        out_path_len: f[35],
        name: cstr(&f[name_at..name_at + 32]),
        last_advert: u32le(f, name_at + 32)?,
        lastmod: u32le(f, name_at + 32 + 12),
    })
}

/// Decodes one frame payload (without the `>` and length). Never fails: unreadable frames are
/// `Unknown`.
pub fn decode(f: &[u8]) -> Incoming {
    let unknown = || Incoming::Unknown {
        code: f.first().copied().unwrap_or(0),
        len: f.len(),
    };
    let Some(&code) = f.first() else {
        return Incoming::Unknown { code: 0, len: 0 };
    };
    let r = (|| -> Option<Incoming> {
        match code {
            RESP_OK => Some(Incoming::Ok),
            RESP_ERR => Some(Incoming::Err(f.get(1).copied().unwrap_or(0))),
            RESP_DEVICE_INFO if f.len() >= 80 => Some(Incoming::DeviceInfo(DeviceInfo {
                ver_code: f[1],
                max_contacts: f[2] as u16 * 2,
                max_channels: f[3],
                build_date: cstr(&f[8..20]),
                manufacturer: cstr(&f[20..60]),
                version: cstr(&f[60..80]),
            })),
            RESP_SELF_INFO if f.len() >= 58 => Some(Incoming::SelfInfo(SelfInfo {
                adv_type: f[1],
                tx_power_dbm: f[2],
                max_tx_power_dbm: f[3],
                pubkey: f[4..36].try_into().ok()?,
                freq_khz: u32le(f, 48)?,
                bw_hz: u32le(f, 52)?,
                sf: f[56],
                cr: f[57],
                manual_add_contacts: f[47],
                name: String::from_utf8_lossy(&f[58..])
                    .trim_end_matches('\0')
                    .to_string(),
            })),
            RESP_CONTACTS_START => u32le(f, 1).map(Incoming::ContactsStart),
            RESP_CONTACT => contact(f).map(Incoming::Contact),
            RESP_END_OF_CONTACTS => Some(Incoming::EndOfContacts(u32le(f, 1).unwrap_or(0))),
            RESP_SENT => Some(Incoming::Sent),
            RESP_CHANNEL_INFO if f.len() >= 2 + 32 + 16 => Some(Incoming::ChannelInfo {
                idx: f[1],
                name: cstr(&f[2..34]),
                secret: f[34..50].try_into().ok()?,
            }),
            RESP_NO_MORE_MESSAGES => Some(Incoming::NoMoreMessages),
            RESP_CHANNEL_MSG_RECV_V3 if f.len() >= 4 + 1 + 1 + 1 + 4 => {
                Some(Incoming::ChannelMsg {
                    snr_q: f[1] as i8,
                    idx: f[4],
                    path_len: f[5],
                    txt_type: f[6],
                    timestamp: u32le(f, 7)?,
                    text: f[11..].to_vec(),
                })
            }
            RESP_CHANNEL_MSG_RECV if f.len() >= 1 + 1 + 1 + 1 + 4 => Some(Incoming::ChannelMsg {
                snr_q: 0,
                idx: f[1],
                path_len: f[2],
                txt_type: f[3],
                timestamp: u32le(f, 4)?,
                text: f[8..].to_vec(),
            }),
            RESP_CONTACT_MSG_RECV_V3 if f.len() >= 4 + 6 + 1 + 1 + 4 => {
                Some(Incoming::ContactMsg {
                    snr_q: f[1] as i8,
                    prefix: f[4..10].try_into().ok()?,
                    path_len: f[10],
                    txt_type: f[11],
                    timestamp: u32le(f, 12)?,
                    text: f[16..].to_vec(),
                })
            }
            RESP_CONTACT_MSG_RECV if f.len() > 6 + 1 + 1 + 4 => Some(Incoming::ContactMsg {
                snr_q: 0,
                prefix: f[1..7].try_into().ok()?,
                path_len: f[7],
                txt_type: f[8],
                timestamp: u32le(f, 9)?,
                text: f[13..].to_vec(),
            }),
            // [27][snr][r1][r2][idx][path_len][type LE16][len][data]
            RESP_CHANNEL_DATA_RECV if f.len() >= 9 => {
                let len = f[8] as usize;
                Some(Incoming::ChannelData {
                    snr_q: f[1] as i8,
                    idx: f[4],
                    path_len: f[5],
                    data_type: u16::from_le_bytes([f[6], f[7]]),
                    data: f.get(9..9 + len)?.to_vec(),
                })
            }
            RESP_CURR_TIME if f.len() >= 5 => u32le(f, 1).map(Incoming::DeviceTime),
        RESP_BATT_AND_STORAGE if f.len() >= 3 => Some(Incoming::Battery {
                millivolts: u16::from_le_bytes([f[1], f[2]]),
            }),
            RESP_STATS if f.len() >= 2 + 2 + 1 + 1 + 8 && f[1] == STATS_RADIO => {
                Some(Incoming::RadioStats {
                    noise_floor_dbm: i16::from_le_bytes([f[2], f[3]]),
                    last_rssi_dbm: f[4] as i8,
                    last_snr_q: f[5] as i8,
                    tx_air_secs: u32le(f, 6)?,
                    rx_air_secs: u32le(f, 10)?,
                })
            }
            PUSH_ADVERT if f.len() >= 33 => Some(Incoming::PushAdvert {
                pubkey: f[1..33].try_into().ok()?,
            }),
            PUSH_NEW_ADVERT => contact(f).map(Incoming::PushNewAdvert),
            PUSH_MSG_WAITING => Some(Incoming::PushMsgWaiting),
            PUSH_CONTACT_DELETED if f.len() >= 33 => Some(Incoming::PushContactDeleted {
                pubkey: f[1..33].try_into().ok()?,
            }),
            PUSH_CONTACTS_FULL => Some(Incoming::PushContactsFull),
            RESP_AUTOADD_CONFIG if f.len() >= 3 => Some(Incoming::AutoaddConfig { config: f[1], max_hops: f[2] }),
            PUSH_LOG_RX_DATA if f.len() >= 4 => Some(Incoming::PushLogRxData {
                snr_q: f[1] as i8,
                rssi: f[2] as i8,
                raw: f[3..].to_vec(),
            }),
            _ => None,
        }
    })();
    r.unwrap_or_else(unknown)
}

// --- builders for the other direction, used by the simulator in `mc-testkit`

pub mod build {
    //! Encoders for radio-to-host frames (what a node sends). Used by test simulators.
    use super::*;

    fn padded(s: &str, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        let b = s.as_bytes();
        let l = b.len().min(n - 1);
        v[..l].copy_from_slice(&b[..l]);
        v
    }

    pub fn device_info(
        ver: u8,
        max_contacts: u8,
        max_channels: u8,
        manufacturer: &str,
        version: &str,
    ) -> Vec<u8> {
        let mut v = vec![RESP_DEVICE_INFO, ver, max_contacts / 2, max_channels];
        v.extend_from_slice(&[0; 4]);
        v.extend(padded("16 Nov 2026", 12));
        v.extend(padded(manufacturer, 40));
        v.extend(padded(version, 20));
        if ver >= 9 {
            v.extend_from_slice(&[0, 0]);
        }
        v
    }

    #[allow(clippy::too_many_arguments)]
    pub fn self_info(
        name: &str,
        pubkey: &[u8; 32],
        tx_power: u8,
        freq_khz: u32,
        bw_hz: u32,
        sf: u8,
        cr: u8,
    ) -> Vec<u8> {
        let mut v = vec![RESP_SELF_INFO, 1, tx_power, 22];
        v.extend_from_slice(pubkey);
        v.extend_from_slice(&[0; 8]); // lat, lon
        v.extend_from_slice(&[0, 0, 0, 0]); // multi_acks, advert_loc, telemetry, manual_add
        v.extend_from_slice(&freq_khz.to_le_bytes());
        v.extend_from_slice(&bw_hz.to_le_bytes());
        v.push(sf);
        v.push(cr);
        v.extend_from_slice(name.as_bytes());
        v
    }

    pub fn channel_info(idx: u8, name: &str, secret: &[u8; 16]) -> Vec<u8> {
        let mut v = vec![RESP_CHANNEL_INFO, idx];
        v.extend(padded(name, 32));
        v.extend_from_slice(secret);
        v
    }

    pub fn contact(
        code: u8,
        pubkey: &[u8; 32],
        kind: u8,
        name: &str,
        last_advert: u32,
        lastmod: u32,
    ) -> Vec<u8> {
        let mut v = vec![code];
        v.extend_from_slice(pubkey);
        v.extend_from_slice(&[kind, 0, 0xFF]);
        v.extend_from_slice(&[0; 64]);
        v.extend(padded(name, 32));
        v.extend_from_slice(&last_advert.to_le_bytes());
        v.extend_from_slice(&[0; 8]);
        v.extend_from_slice(&lastmod.to_le_bytes());
        v
    }

    pub fn channel_msg_v3(snr_q: i8, idx: u8, path_len: u8, timestamp: u32, text: &str) -> Vec<u8> {
        let mut v = vec![
            RESP_CHANNEL_MSG_RECV_V3,
            snr_q as u8,
            0,
            0,
            idx,
            path_len,
            0,
        ];
        v.extend_from_slice(&timestamp.to_le_bytes());
        v.extend_from_slice(text.as_bytes());
        v
    }

    pub fn contact_msg_v3(
        snr_q: i8,
        prefix: &[u8; 6],
        path_len: u8,
        timestamp: u32,
        text: &str,
    ) -> Vec<u8> {
        let mut v = vec![RESP_CONTACT_MSG_RECV_V3, snr_q as u8, 0, 0];
        v.extend_from_slice(prefix);
        v.extend_from_slice(&[path_len, 0]);
        v.extend_from_slice(&timestamp.to_le_bytes());
        v.extend_from_slice(text.as_bytes());
        v
    }

    pub fn channel_data(snr_q: i8, idx: u8, path_len: u8, data_type: u16, data: &[u8]) -> Vec<u8> {
        let mut v = vec![RESP_CHANNEL_DATA_RECV, snr_q as u8, 0, 0, idx, path_len];
        v.extend_from_slice(&data_type.to_le_bytes());
        v.push(data.len() as u8);
        v.extend_from_slice(data);
        v
    }

    pub fn log_rx(snr_q: i8, rssi: i8, raw: &[u8]) -> Vec<u8> {
        let mut v = vec![PUSH_LOG_RX_DATA, snr_q as u8, rssi as u8];
        v.extend_from_slice(raw);
        v
    }

    pub fn radio_stats(noise_floor: i16, rssi: i8, snr_q: i8, tx: u32, rx: u32) -> Vec<u8> {
        let mut v = vec![RESP_STATS, STATS_RADIO];
        v.extend_from_slice(&noise_floor.to_le_bytes());
        v.push(rssi as u8);
        v.push(snr_q as u8);
        v.extend_from_slice(&tx.to_le_bytes());
        v.extend_from_slice(&rx.to_le_bytes());
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_layouts() {
        assert_eq!(device_query(), vec![22, 3]);
        assert_eq!(app_start("x")[..8], [1, 3, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            send_channel_data(2, PATH_FLOOD, &[], 0x4E53, &[9]),
            vec![62, 2, 0xFF, 0x53, 0x4E, 9]
        );
        assert_eq!(
            send_channel_data(2, 0, &[], 1, &[7]),
            vec![62, 2, 0, 1, 0, 7],
            "zero-hop has no path bytes"
        );
        assert_eq!(
            send_channel_data(0, 2, &[0xAA, 0xBB], 1, &[7]),
            vec![62, 0, 2, 0xAA, 0xBB, 1, 0, 7],
            "direct: path_len, the path, then the data type"
        );
        assert_eq!(send_raw_packet(1, &[1, 2, 3]), vec![65, 1, 1, 2, 3]);
        assert_eq!(get_contacts(None), vec![4]);
        assert_eq!(get_contacts(Some(5)), vec![4, 5, 0, 0, 0]);
        assert_eq!(set_flood_scope(None), vec![54, 0]);
        assert_eq!(set_manual_add_contacts(true), vec![38, 1], "only byte 1: other params stay");
        assert_eq!(set_manual_add_contacts(false), vec![38, 0]);
        assert_eq!(get_autoadd_config(), vec![59]);
        assert_eq!(set_flood_scope(Some(&[7; 16])).len(), 18);
        assert_eq!(
            send_channel_text(1, 2, "hi"),
            vec![3, 0, 1, 2, 0, 0, 0, b'h', b'i']
        );
    }

    #[test]
    fn decode_roundtrips_what_the_simulator_builds() {
        match decode(&build::device_info(14, 100, 8, "Heltec", "v1.18.0")) {
            Incoming::DeviceInfo(d) => assert_eq!(
                (d.ver_code, d.max_channels, d.version.as_str()),
                (14, 8, "v1.18.0")
            ),
            o => panic!("{o:?}"),
        }
        match decode(&build::self_info(
            "node", &[7; 32], 22, 869_618, 62_500, 8, 8,
        )) {
            Incoming::SelfInfo(s) => assert_eq!(
                (s.name.as_str(), s.freq_khz, s.bw_hz, s.sf),
                ("node", 869_618, 62_500, 8)
            ),
            o => panic!("{o:?}"),
        }
        match decode(&build::channel_info(3, "#nostr", &[5; 16])) {
            Incoming::ChannelInfo { idx, name, secret } => {
                assert_eq!((idx, name.as_str(), secret), (3, "#nostr", [5; 16]))
            }
            o => panic!("{o:?}"),
        }
        match decode(&build::contact(
            RESP_CONTACT,
            &[9; 32],
            1,
            "bob",
            1000,
            2000,
        )) {
            Incoming::Contact(c) => assert_eq!(
                (c.name.as_str(), c.last_advert, c.lastmod),
                ("bob", 1000, Some(2000))
            ),
            o => panic!("{o:?}"),
        }
        match decode(&build::channel_data(-30, 1, 0xFF, 0x4E53, &[1, 2, 3])) {
            Incoming::ChannelData {
                snr_q,
                idx,
                path_len,
                data_type,
                data,
            } => {
                assert_eq!(
                    (snr_q, idx, path_len, data_type, data),
                    (-30, 1, 0xFF, 0x4E53, vec![1, 2, 3])
                )
            }
            o => panic!("{o:?}"),
        }
        match decode(&build::channel_msg_v3(8, 0, 2, 77, "a: b")) {
            Incoming::ChannelMsg {
                snr_q,
                path_len,
                timestamp,
                text,
                ..
            } => {
                assert_eq!(
                    (snr_q, path_len, timestamp, text),
                    (8, 2, 77, b"a: b".to_vec())
                )
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(
            decode(&build::log_rx(-20, -90, &[1, 2])),
            Incoming::PushLogRxData {
                snr_q: -20,
                rssi: -90,
                raw: vec![1, 2]
            }
        );
        assert!(matches!(
            decode(&build::radio_stats(-105, -80, 12, 3, 4)),
            Incoming::RadioStats {
                noise_floor_dbm: -105,
                ..
            }
        ));
    }

    #[test]
    fn short_and_unknown_frames_never_panic() {
        for code in 0..=255u8 {
            for len in 0..40 {
                let mut f = vec![code];
                f.extend(std::iter::repeat_n(0xFF, len));
                let _ = decode(&f);
            }
        }
        assert_eq!(decode(&[]), Incoming::Unknown { code: 0, len: 0 });
        assert_eq!(decode(&[0x90]), Incoming::PushContactsFull);
        assert!(decode(&[0x90]).is_push());
        assert_eq!(decode(&[0x8F, 1]), Incoming::Unknown { code: 0x8F, len: 2 });
        assert!(decode(&[0x8F, 1]).is_push());
        assert_eq!(decode(&[25, 0x02, 3]), Incoming::AutoaddConfig { config: 2, max_hops: 3 });
        let mut si = build::self_info("n", &[7; 32], 22, 869_618, 62_500, 8, 8);
        assert!(matches!(decode(&si), Incoming::SelfInfo(SelfInfo { manual_add_contacts: 0, .. })));
        si[47] = 1;
        assert!(matches!(decode(&si), Incoming::SelfInfo(SelfInfo { manual_add_contacts: 1, .. })));
        assert!(!decode(&[RESP_OK]).is_push());
        // a data frame whose length byte lies is not parsed
        assert!(matches!(
            decode(&[27, 0, 0, 0, 0, 0xFF, 1, 0, 50, 1]),
            Incoming::Unknown { .. }
        ));
    }
}
