//! MeshCore packet parsing and the group-channel crypto needed to read what a companion node logs
//! (push 0x88). Pure functions over bytes, no I/O (DESIGN 1.2).
//!
//! Wire format (`MeshCore/src/Packet.h`): `header` (route type bits 0-1, payload type bits 2-5,
//! version bits 6-7), 4 bytes of transport codes for route types 0 and 3, `path_len` (hash size - 1
//! in the top two bits, hop count in the low six), the path, then the payload.

// `aes` 0.8 still hands out generic-array 0.14, whose constructors are deprecated in favour of 1.x.
#![allow(deprecated)]

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub const MAX_PACKET: usize = 255;
pub const MAX_PATH_BYTES: usize = 64;

pub const PAYLOAD_ADVERT: u8 = 0x04;
pub const PAYLOAD_GRP_TXT: u8 = 0x05;
pub const PAYLOAD_GRP_DATA: u8 = 0x06;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    TFlood,
    Flood,
    Direct,
    TDirect,
}

impl Route {
    pub fn is_flood(self) -> bool {
        matches!(self, Route::TFlood | Route::Flood)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub header: u8,
    pub route: Route,
    pub payload_type: u8,
    pub version: u8,
    pub transport_codes: Option<[u16; 2]>,
    pub path_hash_size: u8,
    pub hop_count: u8,
    pub path: Vec<u8>,
    pub payload: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Short,
    BadPathLen,
    TooLong,
}

/// `path_len` rules of `Packet::isValidPathLen`: hash size 1..=3 (the value 3 in the top bits is
/// reserved) and at most 64 path bytes.
pub fn decode_path_len(path_len: u8) -> Option<(u8, u8)> {
    let size = (path_len >> 6) + 1;
    let count = path_len & 63;
    if size > 3 || count as usize * size as usize > MAX_PATH_BYTES {
        return None;
    }
    Some((size, count))
}

/// The `path_len` byte for `count` hashes of `hash_size` bytes, or `None` if the firmware would
/// not take it: hash size outside 1..=3, more than 63 hops (the count has 6 bits; 64 would wrap
/// to 0) or more than 64 path bytes (audit F6).
pub fn encode_path_len(hash_size: u8, count: u8) -> Option<u8> {
    if !(1..=3).contains(&hash_size) || count > 63 || count as usize * hash_size as usize > MAX_PATH_BYTES {
        return None;
    }
    Some(((hash_size - 1) << 6) | count)
}

/// For packets already in memory (parsed, so valid): the old masking form.
fn path_len_byte(hash_size: u8, count: u8) -> u8 {
    ((hash_size.clamp(1, 3) - 1) << 6) | (count & 63)
}

impl Packet {
    pub fn parse(raw: &[u8]) -> Result<Packet, ParseError> {
        if raw.len() > MAX_PACKET {
            return Err(ParseError::TooLong);
        }
        let header = *raw.first().ok_or(ParseError::Short)?;
        let route = match header & 3 {
            0 => Route::TFlood,
            1 => Route::Flood,
            2 => Route::Direct,
            _ => Route::TDirect,
        };
        let mut i = 1;
        let transport_codes = if matches!(route, Route::TFlood | Route::TDirect) {
            let b = raw.get(i..i + 4).ok_or(ParseError::Short)?;
            i += 4;
            Some([u16::from_le_bytes([b[0], b[1]]), u16::from_le_bytes([b[2], b[3]])])
        } else {
            None
        };
        let pl = *raw.get(i).ok_or(ParseError::Short)?;
        i += 1;
        let (path_hash_size, hop_count) = decode_path_len(pl).ok_or(ParseError::BadPathLen)?;
        let n = path_hash_size as usize * hop_count as usize;
        let path = raw.get(i..i + n).ok_or(ParseError::Short)?.to_vec();
        i += n;
        // The firmware refuses an empty payload.
        if i >= raw.len() {
            return Err(ParseError::Short);
        }
        Ok(Packet {
            header,
            route,
            payload_type: (header >> 2) & 0x0F,
            version: header >> 6,
            transport_codes,
            path_hash_size,
            hop_count,
            path,
            payload: raw[i..].to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.header];
        if let Some([a, b]) = self.transport_codes {
            out.extend_from_slice(&a.to_le_bytes());
            out.extend_from_slice(&b.to_le_bytes());
        }
        out.push(path_len_byte(self.path_hash_size, self.hop_count));
        out.extend_from_slice(&self.path);
        out.extend_from_slice(&self.payload);
        out
    }

    /// `SHA256([payloadType] ‖ payload)[0:8]`, as in `Packet::calculatePacketHash` (TRACE also
    /// mixes in `path_len`).
    pub fn hash(&self) -> [u8; 8] {
        let mut h = Sha256::new();
        h.update([self.payload_type]);
        if self.payload_type == 0x09 {
            h.update([path_len_byte(self.path_hash_size, self.hop_count)]);
        }
        h.update(&self.payload);
        let d = h.finalize();
        let mut out = [0u8; 8];
        out.copy_from_slice(&d[..8]);
        out
    }

    /// For an ADVERT: the 32-byte public key at the start of the payload.
    pub fn advert_pubkey(&self) -> Option<&[u8]> {
        (self.payload_type == PAYLOAD_ADVERT).then(|| self.payload.get(..32)).flatten()
    }
}

/// `SHA256("#name")[0:16]`, the secret of a hashtag channel (the name includes the `#`).
pub fn hashtag_secret(name: &str) -> [u8; 16] {
    let d = Sha256::digest(name.as_bytes());
    let mut k = [0u8; 16];
    k.copy_from_slice(&d[..16]);
    k
}

/// `SHA256(secret)[0]`, the one-byte channel hash at the front of a group payload.
pub fn channel_hash(secret: &[u8; 16]) -> u8 {
    Sha256::digest(secret)[0]
}

/// Region (flood scope) key: `SHA256("#name")[0:16]`.
pub fn region_key(name: &str) -> [u8; 16] {
    let n = name.trim_start_matches('#');
    hashtag_secret(&format!("#{n}"))
}

/// Flood-scope transport code (`TransportKey::calcTransportCode` in the firmware):
/// `HMAC-SHA256(key, payload_type || payload)[0..2]` little-endian, with 0 and 0xFFFF reserved
/// (0 becomes 1, 0xFFFF becomes 0xFFFE).
pub fn transport_code(key: &[u8; 16], payload_type: u8, payload: &[u8]) -> u16 {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    m.update(&[payload_type]);
    m.update(payload);
    let d = m.finalize().into_bytes();
    match u16::from_le_bytes([d[0], d[1]]) {
        0 => 1,
        0xFFFF => 0xFFFE,
        c => c,
    }
}

/// What a group packet carried after decryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupPlain {
    Text { timestamp: u32, txt_type: u8, text: Vec<u8> },
    Data { data_type: u16, data: Vec<u8> },
}

/// Verifies the MAC and decrypts a GRP_TXT / GRP_DATA payload with a 128-bit channel secret.
/// `None` for a different channel (hash or MAC mismatch) or a malformed plaintext.
pub fn decrypt_group(payload_type: u8, payload: &[u8], secret: &[u8; 16]) -> Option<GroupPlain> {
    if payload.len() < 3 + 16 || !(payload.len() - 3).is_multiple_of(16) || payload[0] != channel_hash(secret) {
        return None;
    }
    let (mac, cipher) = (&payload[1..3], &payload[3..]);
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(secret);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key).ok()?;
    m.update(cipher);
    if m.finalize().into_bytes()[..2] != *mac {
        return None;
    }
    let aes = Aes128::new(GenericArray::from_slice(secret));
    let mut plain = cipher.to_vec();
    for block in plain.chunks_mut(16) {
        aes.decrypt_block(GenericArray::from_mut_slice(block));
    }
    match payload_type {
        PAYLOAD_GRP_TXT if plain.len() >= 5 => {
            let end = plain[5..].iter().position(|&b| b == 0).map_or(plain.len(), |p| p + 5);
            Some(GroupPlain::Text {
                timestamp: u32::from_le_bytes(plain[..4].try_into().ok()?),
                txt_type: plain[4],
                text: plain[5..end].to_vec(),
            })
        }
        PAYLOAD_GRP_DATA if plain.len() >= 3 => {
            let len = plain[2] as usize;
            let data = plain.get(3..3 + len)?.to_vec();
            Some(GroupPlain::Data { data_type: u16::from_le_bytes([plain[0], plain[1]]), data })
        }
        _ => None,
    }
}

/// Test and tooling helper: builds a group payload (the inverse of [`decrypt_group`]).
pub fn encrypt_group(plain: &[u8], secret: &[u8; 16]) -> Vec<u8> {
    use aes::cipher::BlockEncrypt;
    let aes = Aes128::new(GenericArray::from_slice(secret));
    let mut buf = plain.to_vec();
    while !buf.len().is_multiple_of(16) || buf.is_empty() {
        buf.push(0);
    }
    for block in buf.chunks_mut(16) {
        aes.encrypt_block(GenericArray::from_mut_slice(block));
    }
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(secret);
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("hmac key");
    m.update(&buf);
    let mac = m.finalize().into_bytes();
    let mut out = vec![channel_hash(secret), mac[0], mac[1]];
    out.extend_from_slice(&buf);
    out
}

/// Builds the plaintext of a GRP_DATA payload.
pub fn group_data_plain(data_type: u16, data: &[u8]) -> Vec<u8> {
    let mut v = data_type.to_le_bytes().to_vec();
    v.push(data.len() as u8);
    v.extend_from_slice(data);
    v
}

/// Builds the plaintext of a GRP_TXT payload.
pub fn group_text_plain(timestamp: u32, text: &str) -> Vec<u8> {
    let mut v = timestamp.to_le_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(text.as_bytes());
    v
}

/// A complete GRP_TXT packet for `CMD_SEND_RAW_PACKET` (DESIGN 5.5: text along an explicit path).
/// `text` is the full message including the `"name: "` prefix the firmware would add. A path of
/// `None` floods; `Some(&[])` is zero-hop; otherwise the packet is `Direct` along `path`.
pub fn build_group_text_packet(
    secret: &[u8; 16],
    timestamp: u32,
    text: &str,
    path: Option<(&[u8], u8)>,
) -> Result<Vec<u8>, ParseError> {
    let payload = encrypt_group(&group_text_plain(timestamp, text), secret);
    let (route, hash_size, hops, path_bytes) = match path {
        None => (1u8, 1u8, 0u8, vec![]),
        Some((bytes, size)) => {
            let size = size.clamp(1, 3);
            if bytes.len() % size as usize != 0 || bytes.len() > MAX_PATH_BYTES {
                return Err(ParseError::BadPathLen);
            }
            (2u8, size, (bytes.len() / size as usize) as u8, bytes.to_vec())
        }
    };
    let path_len = encode_path_len(hash_size, hops).ok_or(ParseError::BadPathLen)?;
    let mut out = vec![route | (PAYLOAD_GRP_TXT << 2), path_len];
    out.extend_from_slice(&path_bytes);
    out.extend_from_slice(&payload);
    if out.len() > MAX_PACKET {
        return Err(ParseError::TooLong);
    }
    Ok(out)
}

/// Encoded length of a group packet (header, path_len, `path_bytes`, hash, MAC, padded cipher) for a
/// plaintext of `plain_len` bytes. Used for airtime estimates.
pub fn group_packet_len(plain_len: usize, path_bytes: usize) -> usize {
    2 + path_bytes + 3 + plain_len.div_ceil(16).max(1) * 16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_roundtrip_flood_with_path() {
        // header: flood (1) | GRP_DATA (6 << 2) ; 2 hops of 1 byte
        let raw = vec![0x01 | (6 << 2), 0x02, 0xAA, 0xBB, 1, 2, 3];
        let p = Packet::parse(&raw).unwrap();
        assert_eq!((p.route, p.payload_type, p.hop_count, p.path_hash_size), (Route::Flood, 6, 2, 1));
        assert_eq!(p.path, vec![0xAA, 0xBB]);
        assert_eq!(p.payload, vec![1, 2, 3]);
        assert_eq!(p.to_bytes(), raw);
    }

    #[test]
    fn transport_codes_match_the_libretag_vectors() {
        // docs/vectors/quiet-mesh-v1.json, "transport".
        let p19: Vec<u8> = (0u8..19).collect();
        let p51: Vec<u8> = (0u8..51).collect();
        assert_eq!(hex(&region_key("sk")), "c26ecefb900fce28903c710064858d66");
        assert_eq!(transport_code(&region_key("sk"), 6, &p19), 17193);
        assert_eq!(transport_code(&region_key("#sk"), 6, &p19), 17193);
        assert_eq!(hex(&region_key("sk-test")), "19f68579f4d2de73150b85696955eab2");
        assert_eq!(transport_code(&region_key("sk-test"), 6, &p51), 18031);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn parse_transport_codes_and_wide_hashes() {
        // TFlood, GRP_TXT, 2-byte hashes x 1 hop, codes 0x1234 and 0
        let raw = vec![(5 << 2), 0x34, 0x12, 0, 0, (1 << 6) | 1, 0xCA, 0xFE, 9];
        let p = Packet::parse(&raw).unwrap();
        assert_eq!(p.transport_codes, Some([0x1234, 0]));
        assert_eq!((p.path_hash_size, p.hop_count), (2, 1));
        assert_eq!(p.to_bytes(), raw);
    }

    #[test]
    fn zero_hop_direct_has_empty_path() {
        let p = Packet::parse(&[0x02 | (6 << 2), 0, 7]).unwrap();
        assert_eq!((p.route, p.hop_count, p.path.len()), (Route::Direct, 0, 0));
    }

    #[test]
    fn rejects_bad_packets() {
        assert_eq!(Packet::parse(&[]), Err(ParseError::Short));
        assert_eq!(Packet::parse(&[0x01]), Err(ParseError::Short));
        assert_eq!(Packet::parse(&[0x01, 0x05, 1, 2]), Err(ParseError::Short));
        assert_eq!(Packet::parse(&[0x01, 0xC1, 1, 2]), Err(ParseError::BadPathLen));
        assert_eq!(Packet::parse(&[0x01, 0x01, 1]), Err(ParseError::Short), "empty payload");
        assert_eq!(Packet::parse(&vec![1u8; 256]), Err(ParseError::TooLong));
    }

    #[test]
    fn group_crypto_roundtrip_and_wrong_channel() {
        let secret = hashtag_secret("#nostr");
        let other = hashtag_secret("#roadstr");
        let pl = encrypt_group(&group_data_plain(0x4E53, &[1, 2, 3, 4, 5]), &secret);
        assert_eq!(
            decrypt_group(PAYLOAD_GRP_DATA, &pl, &secret),
            Some(GroupPlain::Data { data_type: 0x4E53, data: vec![1, 2, 3, 4, 5] })
        );
        assert_eq!(decrypt_group(PAYLOAD_GRP_DATA, &pl, &other), None);
        let mut bad = pl.clone();
        bad[1] ^= 1;
        assert_eq!(decrypt_group(PAYLOAD_GRP_DATA, &bad, &secret), None, "MAC mismatch");
        let t = encrypt_group(&group_text_plain(1_700_000_000, "bob: hello"), &secret);
        assert_eq!(
            decrypt_group(PAYLOAD_GRP_TXT, &t, &secret),
            Some(GroupPlain::Text { timestamp: 1_700_000_000, txt_type: 0, text: b"bob: hello".to_vec() })
        );
    }

    #[test]
    fn hash_ignores_the_path_except_for_trace() {
        let a = Packet::parse(&[0x01 | (6 << 2), 0x01, 0xAA, 1, 2, 3]).unwrap();
        let b = Packet::parse(&[0x01 | (6 << 2), 0x02, 0xAA, 0xBB, 1, 2, 3]).unwrap();
        assert_eq!(a.hash(), b.hash());
    }

    #[test]
    fn builds_group_text_packets() {
        let secret = hashtag_secret("#bot");
        let raw = build_group_text_packet(&secret, 1_700_000_000, "bot: hi", Some((&[0xAA, 0xBB], 1))).unwrap();
        let p = Packet::parse(&raw).unwrap();
        assert_eq!((p.route, p.payload_type, p.hop_count, p.path.clone()), (Route::Direct, PAYLOAD_GRP_TXT, 2, vec![0xAA, 0xBB]));
        assert_eq!(
            decrypt_group(PAYLOAD_GRP_TXT, &p.payload, &secret),
            Some(GroupPlain::Text { timestamp: 1_700_000_000, txt_type: 0, text: b"bot: hi".to_vec() })
        );
        let zero = Packet::parse(&build_group_text_packet(&secret, 1, "x: y", Some((&[], 1))).unwrap()).unwrap();
        assert_eq!((zero.route, zero.hop_count), (Route::Direct, 0));
        let flood = Packet::parse(&build_group_text_packet(&secret, 1, "x: y", None).unwrap()).unwrap();
        assert_eq!(flood.route, Route::Flood);
        assert!(build_group_text_packet(&secret, 1, "x", Some((&[1, 2, 3], 2))).is_err());
        assert_eq!(group_packet_len(12, 2), raw.len() - 16 + 16);
    }

    #[test]
    fn region_key_is_the_hashtag_key() {
        assert_eq!(region_key("eu"), hashtag_secret("#eu"));
        assert_eq!(region_key("#eu"), hashtag_secret("#eu"));
    }

    #[test]
    fn path_len_boundaries() {
        assert_eq!(encode_path_len(1, 63), Some(63));
        assert_eq!(encode_path_len(1, 64), None, "64 hops would wrap to 0");
        assert_eq!(encode_path_len(2, 32), Some(0x40 | 32));
        assert_eq!(encode_path_len(2, 33), None, "66 path bytes");
        assert_eq!(encode_path_len(3, 21), Some(0x80 | 21));
        assert_eq!(encode_path_len(3, 22), None, "66 path bytes");
        assert_eq!(encode_path_len(0, 1), None);
        assert_eq!(encode_path_len(4, 1), None);
        for (size, count) in [(1, 63), (2, 32), (3, 21)] {
            assert_eq!(decode_path_len(encode_path_len(size, count).unwrap()), Some((size, count)));
        }
        assert!(build_group_text_packet(&[1; 16], 1, "x", Some((&[0xAA; 64], 1))).is_err(), "64 hops");
        assert!(build_group_text_packet(&[1; 16], 1, "x", Some((&[0xAA; 63], 1))).is_ok());
    }
}
