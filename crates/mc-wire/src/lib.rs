//! Companion serial framing (`<`/`>` + len16LE + payload). Pure functions over bytes, no I/O.
//!
//! The frame codec lives here; typed commands and responses are in [`companion`] (layouts checked
//! against `MeshCore/examples/companion_radio/MyMesh.cpp`, v1.18.0).

pub mod companion;

/// Host to radio.
pub const FRAME_TO_RADIO: u8 = b'<';
/// Radio to host.
pub const FRAME_FROM_RADIO: u8 = b'>';
/// Largest payload `encode` accepts and the limit of a decoder made with [`Decoder::with_marker`].
pub const MAX_FRAME: usize = 4096;
/// Largest radio-to-host payload [`Decoder::new`] waits for. The companion firmware's frames are at
/// most 172 bytes (`MAX_FRAME_SIZE`); a bigger length after a `>` is boot noise, not a frame.
pub const MAX_RADIO_FRAME: usize = 300;

pub const CMD_APP_START: u8 = 0x01;
pub const CMD_SET_DEVICE_TIME: u8 = 0x06;
pub const CMD_SYNC_NEXT_MESSAGE: u8 = 0x0A;
pub const CMD_GET_CHANNEL: u8 = 0x1F;
pub const CMD_SET_CHANNEL: u8 = 0x20;
pub const CMD_SEND_CHANNEL_DATA: u8 = 0x3E;
pub const RESP_OK: u8 = 0x00;
pub const RESP_ERR: u8 = 0x01;
pub const RESP_SELF_INFO: u8 = 0x05;
pub const RESP_NO_MORE: u8 = 0x0A;
pub const RESP_CHANNEL_INFO: u8 = 0x12;
pub const RESP_CHANNEL_DATA: u8 = 0x1B;
pub const PUSH_MSG_WAITING: u8 = 0x83;
/// `path_len` meaning "flood / path unknown".
pub const OUT_PATH_UNKNOWN: u8 = 0xFF;

#[derive(Debug, PartialEq, Eq)]
pub enum EncodeError {
    TooLong,
}

/// Encodes a host-to-radio frame.
pub fn encode(payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    encode_with(FRAME_TO_RADIO, payload)
}

/// Encodes with an explicit marker (`>` is what a simulated radio emits).
pub fn encode_with(marker: u8, payload: &[u8]) -> Result<Vec<u8>, EncodeError> {
    if payload.len() > MAX_FRAME {
        return Err(EncodeError::TooLong);
    }
    let mut out = Vec::with_capacity(3 + payload.len());
    out.push(marker);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Incremental decoder for radio-to-host frames. Garbage between frames is skipped
/// (resynchronises on the next `>`). A length above the limit, or (radio-to-host) a first payload
/// byte that is no companion code, means the `>` was noise: the marker is dropped and the search
/// goes on inside what followed it, so a real frame there is not swallowed.
pub struct Decoder {
    buf: Vec<u8>,
    marker: u8,
    max_len: usize,
    check_code: bool,
    /// Bytes skipped while looking for a marker, for diagnostics.
    pub skipped: u64,
    /// Partial frames thrown away by [`Decoder::drop_partial`].
    pub dropped_partials: u64,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Could this be the first byte of a radio-to-host companion frame? Responses are below 0x40,
/// pushes 0x80 and up (`MyMesh.cpp`, v1.18.0).
pub fn plausible_radio_code(code: u8) -> bool {
    !(0x40..0x80).contains(&code)
}

impl Decoder {
    /// Radio-to-host frames (`>`), at most [`MAX_RADIO_FRAME`] bytes, with a code check.
    pub fn new() -> Self {
        Decoder { max_len: MAX_RADIO_FRAME, check_code: true, ..Self::with_marker(FRAME_FROM_RADIO) }
    }

    /// Any marker, up to [`MAX_FRAME`] bytes, no code check (a simulated radio reading `<`).
    pub fn with_marker(marker: u8) -> Self {
        Decoder {
            buf: Vec::new(),
            marker,
            max_len: MAX_FRAME,
            check_code: false,
            skipped: 0,
            dropped_partials: 0,
        }
    }

    /// True while a frame has started but is not complete.
    pub fn has_partial(&self) -> bool {
        !self.buf.is_empty()
    }

    /// Throws away a frame that started but never finished (the line went quiet in the middle).
    /// Returns whether there was one.
    pub fn drop_partial(&mut self) -> bool {
        if self.buf.is_empty() {
            return false;
        }
        self.skipped += self.buf.len() as u64;
        self.dropped_partials += 1;
        self.buf.clear();
        true
    }

    /// Feeds bytes and returns every complete frame payload.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(bytes);
        let mut frames = Vec::new();
        loop {
            match self.buf.iter().position(|&b| b == self.marker) {
                None => {
                    self.skipped += self.buf.len() as u64;
                    self.buf.clear();
                    break;
                }
                Some(p) if p > 0 => {
                    self.skipped += p as u64;
                    self.buf.drain(..p);
                }
                Some(_) => {}
            }
            if self.buf.len() < 3 {
                break;
            }
            let len = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize;
            let bad_code = self.check_code && len > 0 && self.buf.len() > 3 && !plausible_radio_code(self.buf[3]);
            if len > self.max_len || bad_code {
                self.skipped += 1;
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < 3 + len {
                break;
            }
            frames.push(self.buf[3..3 + len].to_vec());
            self.buf.drain(..3 + len);
        }
        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_split_arbitrarily() {
        let payload: Vec<u8> = (0..=200).collect();
        let wire = encode_with(FRAME_FROM_RADIO, &payload).unwrap();
        for cut in 0..wire.len() {
            let mut d = Decoder::new();
            let mut got = d.push(&wire[..cut]);
            got.extend(d.push(&wire[cut..]));
            assert_eq!(got, vec![payload.clone()], "cut {cut}");
        }
    }

    #[test]
    fn resyncs_after_garbage_and_handles_two_frames() {
        let mut wire = vec![0x00, 0xFF, b'x'];
        wire.extend(encode_with(b'>', &[1, 2, 3]).unwrap());
        wire.extend(encode_with(b'>', &[]).unwrap());
        let mut d = Decoder::new();
        assert_eq!(d.push(&wire), vec![vec![1, 2, 3], vec![]]);
        assert_eq!(d.skipped, 3);
    }

    #[test]
    fn oversized_length_is_skipped_not_stuck() {
        let mut d = Decoder::new();
        let mut wire = vec![b'>', 0xFF, 0xFF];
        wire.extend(encode_with(b'>', &[9]).unwrap());
        assert_eq!(d.push(&wire), vec![vec![9]]);
    }

    #[test]
    fn a_bogus_length_in_boot_noise_does_not_swallow_the_next_frame() {
        // `>` + length 3000: far above any companion frame, so the marker is noise.
        let mut wire = vec![b'r', b'>', 0xB8, 0x0B, b'x', b'y'];
        wire.extend(encode_with(b'>', &[0x00]).unwrap());
        let mut d = Decoder::new();
        assert_eq!(d.push(&wire), vec![vec![0x00]]);
        // A plausible length but a code no companion frame starts with: also noise.
        let mut wire = vec![b'>', 20, 0, 0x55];
        wire.extend(encode_with(b'>', &[0x05, 1]).unwrap());
        assert_eq!(d.push(&wire), vec![vec![0x05, 1]]);
        // A decoder for the other direction keeps the old, larger limit.
        let mut d = Decoder::with_marker(b'<');
        let big = vec![0x55; 1000];
        assert_eq!(d.push(&encode_with(b'<', &big).unwrap()), vec![big]);
    }

    #[test]
    fn a_partial_frame_followed_by_silence_is_dropped() {
        let mut d = Decoder::new();
        // `>` with length 100 and a valid code, then the line goes quiet.
        assert!(d.push(&[b'>', 100, 0, 0x00, 1, 2]).is_empty());
        assert!(d.has_partial());
        assert!(d.drop_partial());
        assert!(!d.has_partial() && !d.drop_partial());
        assert_eq!(d.dropped_partials, 1);
        assert_eq!(d.push(&encode_with(b'>', &[0x0A]).unwrap()), vec![vec![0x0A]]);
    }

    #[test]
    fn encode_prefix_and_limit() {
        assert_eq!(encode(&[0x01, 0x03]).unwrap(), vec![b'<', 2, 0, 1, 3]);
        assert_eq!(encode(&vec![0; MAX_FRAME + 1]), Err(EncodeError::TooLong));
    }
}
