use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

#[derive(Debug)]
pub enum ClientError {
    Timeout,
    /// The socket ended; carries the close code if one was received.
    Closed(Option<u16>),
    Other(String),
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A minimal Local API client with a P-256 identity.
pub struct TestClient {
    pub ws: Ws,
    key: SigningKey,
    pub name: String,
    next_id: i64,
    /// Events and pushes that arrived while waiting for a response.
    pub backlog: Vec<Value>,
}

impl TestClient {
    /// The raw WebSocket upgrade, optionally with an `Origin` header.
    #[allow(clippy::result_large_err)]
    pub async fn connect_raw(url: &str, origin: Option<&str>) -> Result<Ws, tokio_tungstenite::tungstenite::Error> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut req = url.into_client_request()?;
        if let Some(o) = origin {
            req.headers_mut().insert("Origin", o.parse().unwrap());
        }
        let (ws, _) = tokio_tungstenite::connect_async(req).await?;
        Ok(ws)
    }

    pub async fn connect(url: &str, name: &str) -> Result<Self, ClientError> {
        let ws = Self::connect_raw(url, None).await.map_err(|e| ClientError::Other(e.to_string()))?;
        Ok(TestClient {
            ws,
            key: SigningKey::random(&mut rand::rngs::OsRng),
            name: name.into(),
            next_id: 1,
            backlog: vec![],
        })
    }

    /// Reuses an identity (the key stays the same across connections).
    pub fn with_key(mut self, key: SigningKey) -> Self {
        self.key = key;
        self
    }

    pub fn key(&self) -> SigningKey {
        self.key.clone()
    }

    pub fn public_key_b64(&self) -> String {
        let point = self.key.verifying_key().to_encoded_point(false);
        base64::engine::general_purpose::STANDARD.encode(&point.as_bytes()[1..])
    }

    pub fn fingerprint(&self) -> String {
        let point = self.key.verifying_key().to_encoded_point(false);
        localapi::crypto::fingerprint(&point.as_bytes()[1..])
    }

    pub fn sign(&self, message: &str, der: bool) -> String {
        let sig: Signature = self.key.sign(message.as_bytes());
        let b = if der { sig.to_der().as_bytes().to_vec() } else { sig.to_bytes().to_vec() };
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    pub async fn send_json(&mut self, v: Value) -> Result<(), ClientError> {
        self.ws.send(Message::Text(v.to_string())).await.map_err(|e| ClientError::Other(e.to_string()))
    }

    pub async fn send_hello(&mut self) -> Result<(), ClientError> {
        let v = json!({"type":"hello","client":{"name":self.name,"version":"0.1","publicKey":self.public_key_b64()}});
        self.send_json(v).await
    }

    /// Next text frame as JSON, or the close code.
    pub async fn recv(&mut self, timeout: Duration) -> Result<Value, ClientError> {
        loop {
            let next = tokio::time::timeout(timeout, self.ws.next()).await.map_err(|_| ClientError::Timeout)?;
            match next {
                Some(Ok(Message::Text(t))) => {
                    return serde_json::from_str(&t).map_err(|e| ClientError::Other(e.to_string()))
                }
                Some(Ok(Message::Close(f))) => return Err(ClientError::Closed(f.map(|CloseFrame { code, .. }| code.into()))),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(ClientError::Other(e.to_string())),
                None => return Err(ClientError::Closed(None)),
            }
        }
    }

    /// Waits for the close frame (skipping any text frames) and returns its code.
    pub async fn expect_close(&mut self, timeout: Duration) -> Option<u16> {
        loop {
            match self.recv(timeout).await {
                Err(ClientError::Closed(c)) => return c,
                Err(_) => return None,
                Ok(_) => continue,
            }
        }
    }

    /// hello, challenge, pair; returns the next frame after `pair` (hello or an error).
    pub async fn handshake(&mut self, der: bool, timeout: Duration) -> Result<Value, ClientError> {
        self.send_hello().await?;
        let ch = self.recv(timeout).await?;
        let msg = ch["message"].as_str().unwrap_or_default().to_string();
        // SPEC 5.5: never sign a message that is not the pairing prefix plus this challenge's nonce.
        if !localapi::challenge_message_ok(ch["nonce"].as_str().unwrap_or_default(), &msg) {
            return Err(ClientError::Other(format!("refusing to sign challenge {ch}")));
        }
        let sig = self.sign(&msg, der);
        self.send_json(json!({"type":"pair","signature":sig})).await?;
        self.recv(timeout).await
    }

    /// Sends a request and returns its response; other frames go to `backlog`.
    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(json!({"id":id,"method":method,"params":params})).await?;
        loop {
            let v = self.recv(Duration::from_secs(5)).await?;
            if v.get("id") == Some(&json!(id)) {
                return Ok(v);
            }
            self.backlog.push(v);
        }
    }

    /// Next event/push, from the backlog first.
    pub async fn next_frame(&mut self, timeout: Duration) -> Result<Value, ClientError> {
        if !self.backlog.is_empty() {
            return Ok(self.backlog.remove(0));
        }
        self.recv(timeout).await
    }
}
