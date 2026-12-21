//! Conformance vectors from the MeshCore Local API specification
//! (<https://github.com/jooray/meshcore-local-api>, `vectors/`), copied into `tests/vectors/`.

use base64::Engine;
use localapi::crypto::{decode_public_key, fingerprint, verify};
use localapi::{challenge_message_ok, is_hashtag_name, is_nonce, is_region_name, parse_since, PAIRING_PREFIX};
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[test]
fn pairing_keys_and_fingerprints() {
    let v = load("pairing.json");
    let raw = decode_public_key(s(&v["testKey"]["publicKey"])).expect("test key decodes");
    assert_eq!(fingerprint(&raw), s(&v["testKey"]["fingerprint"]));
    let other = decode_public_key(s(&v["otherKey"]["publicKey"])).unwrap();
    assert_eq!(fingerprint(&other), s(&v["otherKey"]["fingerprint"]));
    assert_eq!(fingerprint(&[0u8; 64]), s(&v["fingerprintOfZeroBytes"]["fingerprint"]));
    for k in v["invalidPublicKeys"].as_array().unwrap() {
        assert!(decode_public_key(s(&k["publicKey"])).is_none(), "{}", k["why"]);
    }
}

#[test]
fn pairing_signatures() {
    let v = load("pairing.json");
    let key = decode_public_key(s(&v["testKey"]["publicKey"])).unwrap();
    let other = decode_public_key(s(&v["otherKey"]["publicKey"])).unwrap();
    for sig in v["validSignatures"].as_array().unwrap() {
        let msg = s(&sig["message"]);
        assert_eq!(msg, format!("{PAIRING_PREFIX}{}", s(&sig["nonce"])));
        for enc in ["derBase64", "rawBase64", "highSRawBase64", "highSDerBase64"] {
            assert!(verify(&key, msg, s(&sig[enc])), "{enc} for nonce {}", sig["nonce"]);
            assert!(!verify(&other, msg, s(&sig[enc])), "{enc} must fail against the other key");
        }
    }
    let inv = &v["invalidSignatures"];
    let key = decode_public_key(s(&inv["publicKey"])).unwrap();
    for c in inv["cases"].as_array().unwrap() {
        assert!(!verify(&key, s(&inv["message"]), s(&c["signatureBase64"])), "{}", c["why"]);
    }
}

#[test]
fn signature_over_the_old_prefix_is_not_a_pairing_signature() {
    let v = load("pairing.json");
    let key = decode_public_key(s(&v["testKey"]["publicKey"])).unwrap();
    let sig = &v["validSignatures"][0];
    let legacy = format!("meshcore-open-pair-v1:{}", s(&sig["nonce"]));
    assert!(!verify(&key, &legacy, s(&sig["derBase64"])));
}

#[test]
fn challenge_check_and_nonce_shape() {
    let v = load("pairing.json");
    let c = &v["challengeMessageCheck"];
    let nonce = s(&c["nonce"]);
    for m in c["accept"].as_array().unwrap() {
        assert!(challenge_message_ok(nonce, s(m)), "{m}");
    }
    for m in c["reject"].as_array().unwrap() {
        assert!(!challenge_message_ok(nonce, s(m)), "{m:?}");
    }
    for n in v["nonceShape"]["accept"].as_array().unwrap() {
        assert!(is_nonce(s(n)), "{n}");
    }
    for n in v["nonceShape"]["reject"].as_array().unwrap() {
        assert!(!is_nonce(s(n)), "{n}");
    }
    // What this server generates fits the shape.
    assert!(is_nonce(&localapi::crypto::new_nonce()));
}

#[test]
fn validators() {
    let v = load("validators.json");
    for c in v["hashtagChannelNames"]["cases"].as_array().unwrap() {
        assert_eq!(is_hashtag_name(s(&c["name"])), c["valid"].as_bool().unwrap(), "{}", c["name"]);
    }
    for c in v["regionNames"]["cases"].as_array().unwrap() {
        assert_eq!(is_region_name(s(&c["name"])), c["wellFormed"].as_bool().unwrap(), "{}", c["name"]);
    }
    for c in v["since"]["cases"].as_array().unwrap() {
        let r = parse_since(&c["since"]);
        match c.get("epochMs") {
            Some(ms) => assert_eq!(r.unwrap(), ms.as_i64().unwrap(), "{}", c["since"]),
            None => assert_eq!(r.unwrap_err().code, "bad_request", "{}", c["since"]),
        }
    }
    for c in v["hashtagChannelKeys"]["cases"].as_array().unwrap() {
        let key = mc_packet::hashtag_secret(s(&c["name"]));
        assert_eq!(base64::engine::general_purpose::STANDARD.encode(key), s(&c["keyBase64"]), "{}", c["name"]);
    }
}
