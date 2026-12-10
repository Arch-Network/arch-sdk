use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};
use serde_json::Value;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::client::error::Result;
use crate::client::transport::RpcTransport;

/// Maximum request payload size; matches validator `rpc::http::MAX_REQUEST_SIZE`.
const MAX_REQUEST_SIZE: u64 = 10 * 1024 * 1024;

/// Maximum response payload size; matches validator `rpc::http::MAX_RESPONSE_SIZE`.
const MAX_RESPONSE_SIZE: u64 = 100 * 1024 * 1024;

/// Maximum time to wait for the connection to be established. Reconnects
/// happen with the stream lock held, so this bounds how long an unreachable
/// server makes the callers sharing the client wait on each other.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct TcpClient {
    /// Server address, for reconnecting.
    addr: SocketAddr,

    /// The connection, if it is known to be at a message boundary.
    ///
    /// Responses carry no request id on the wire and are matched to requests
    /// by position only. A call takes the stream out for its duration and
    /// puts it back only after reading its complete response, so a call that
    /// fails or is cancelled part way drops the connection instead of leaving
    /// its response (or half a frame) for the next call to read as its own.
    /// The next call then reconnects.
    stream: Mutex<Option<TcpStream>>,
}

impl TcpClient {
    pub fn new(addr: String) -> Result<Self> {
        let addr = SocketAddr::from_str(&addr).map_err(TcpClientError::InvalidAddress)?;
        let std_stream = std::net::TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .map_err(TcpClientError::ConnectFailed)?;
        std_stream
            .set_nonblocking(true)
            .map_err(TcpClientError::ConnectFailed)?;
        let stream = TcpStream::from_std(std_stream).map_err(TcpClientError::ConnectFailed)?;
        Ok(Self {
            addr,
            stream: Mutex::new(Some(stream)),
        })
    }

    /// Serializes the request payload.
    fn serialize_request(val: &str) -> Result<Vec<u8>> {
        let mut serialized = Vec::new();
        BorshSerialize::serialize(val, &mut serialized).map_err(TcpClientError::BorshSerialize)?;

        if serialized.len() as u64 > MAX_REQUEST_SIZE {
            return Err(TcpClientError::PayloadTooLarge {
                len: serialized.len() as u64,
                limit: MAX_REQUEST_SIZE,
            }
            .into());
        }

        Ok(serialized)
    }

    async fn write_all(stream: &mut TcpStream, serialized: &[u8]) -> Result<()> {
        let len = serialized.len() as u64;
        let prefix = len.to_be_bytes();
        stream
            .write_all(&prefix)
            .await
            .map_err(TcpClientError::SocketWrite)?;
        stream
            .write_all(serialized)
            .await
            .map_err(TcpClientError::SocketWrite)?;

        Ok(())
    }

    /// Reads the next message from the socket.
    async fn read_response<T: BorshDeserialize>(stream: &mut TcpStream) -> Result<T> {
        let mut prefix = [0_u8; 8];
        stream
            .read_exact(&mut prefix)
            .await
            .map_err(TcpClientError::SocketRead)?;
        let payload_len = u64::from_be_bytes(prefix);

        if payload_len > MAX_RESPONSE_SIZE {
            return Err(TcpClientError::PayloadTooLarge {
                len: payload_len,
                limit: MAX_RESPONSE_SIZE,
            }
            .into());
        }

        // Grow with received bytes instead of allocating the claimed size up front.
        let mut payload = Vec::new();
        stream
            .take(payload_len)
            .read_to_end(&mut payload)
            .await
            .map_err(TcpClientError::SocketRead)?;

        if payload.len() as u64 != payload_len {
            return Err(TcpClientError::IncompletePayload {
                expected: payload_len,
                actual: payload.len() as u64,
            }
            .into());
        }

        let mut cursor = &payload[..];
        let ret = T::deserialize_reader(&mut cursor).map_err(TcpClientError::BorshDeserialize)?;

        Ok(ret)
    }
}

#[async_trait]
impl RpcTransport for TcpClient {
    async fn call(&self, json: &Value) -> Result<String> {
        // Nothing has been sent yet, so a failure here leaves the connection usable.
        let request = Self::serialize_request(&json.to_string())?;

        let mut guard = self.stream.lock().await;

        // From here on the stream is owned by this call. Returning early or
        // being dropped at any await below closes the connection.
        let mut stream = match guard.take() {
            Some(stream) => stream,
            None => tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(self.addr))
                .await
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))
                .and_then(|connected| connected)
                .map_err(TcpClientError::ConnectFailed)?,
        };
        Self::write_all(&mut stream, &request).await?;
        let ret = Self::read_response(&mut stream).await?;

        *guard = Some(stream);
        Ok(ret)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TcpClientError {
    #[error("Failed to parse server address: {0}")]
    InvalidAddress(#[from] std::net::AddrParseError),

    #[error("Failed to connect: {0}")]
    ConnectFailed(std::io::Error),

    #[error("Failed to read from socket: {0}")]
    SocketRead(std::io::Error),

    #[error("Failed to write to socket: {0}")]
    SocketWrite(std::io::Error),

    #[error("Failed to serialize: {0}")]
    BorshSerialize(std::io::Error),

    #[error("Failed to deserialize: {0}")]
    BorshDeserialize(std::io::Error),

    #[error("Payload too large: len={len}, limit={limit}")]
    PayloadTooLarge { len: u64, limit: u64 },

    #[error("Incomplete payload: expected={expected}, actual={actual}")]
    IncompletePayload { expected: u64, actual: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::TcpListener;

    async fn read_frame(stream: &mut TcpStream) -> Option<String> {
        let mut prefix = [0_u8; 8];
        stream.read_exact(&mut prefix).await.ok()?;
        let mut payload = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        stream.read_exact(&mut payload).await.ok()?;
        Some(borsh::from_slice(&payload).unwrap())
    }

    async fn write_frame(stream: &mut TcpStream, val: &str) {
        let payload = borsh::to_vec(val).unwrap();
        // The peer may already have gone away, which is what the tests exercise.
        let _ = stream
            .write_all(&(payload.len() as u64).to_be_bytes())
            .await;
        let _ = stream.write_all(&payload).await;
    }

    /// Starts a server that answers each request with `response-<request>`.
    /// The request "slow" is answered after a delay, and the first bytes of
    /// the response to "partial" are sent ahead of the rest.
    async fn start_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    while let Some(request) = read_frame(&mut stream).await {
                        let request: Value = serde_json::from_str(&request).unwrap();
                        let request = request.as_str().unwrap();
                        let response = format!("response-{request}");
                        match request {
                            "slow" => tokio::time::sleep(Duration::from_millis(200)).await,
                            "partial" => {
                                let payload = borsh::to_vec(&response).unwrap();
                                let prefix = (payload.len() as u64).to_be_bytes();
                                let _ = stream.write_all(&prefix[..3]).await;
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                            _ => {}
                        }
                        write_frame(&mut stream, &response).await;
                    }
                });
            }
        });
        addr
    }

    async fn new_client(addr: SocketAddr) -> TcpClient {
        // `new` connects with a blocking call.
        tokio::task::spawn_blocking(move || TcpClient::new(addr.to_string()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_cancelled_call_does_not_shift_responses() {
        let addr = start_server().await;
        let client = new_client(addr).await;
        assert_eq!(client.call(&json!("a")).await.unwrap(), "response-a");

        for cancelled in ["slow", "partial"] {
            // Cancel the call while it waits for the response, or part way
            // through the response frame.
            let request = json!(cancelled);
            let call = client.call(&request);
            assert!(tokio::time::timeout(Duration::from_millis(50), call)
                .await
                .is_err());

            // Wait until the abandoned response has been sent in full.
            tokio::time::sleep(Duration::from_millis(300)).await;

            assert_eq!(client.call(&json!("b")).await.unwrap(), "response-b");
            assert_eq!(client.call(&json!("c")).await.unwrap(), "response-c");
        }
    }

    #[tokio::test]
    async fn test_failed_call_does_not_shift_responses() {
        let addr = start_server().await;
        let client = new_client(addr).await;

        // An oversized request is rejected before anything is sent.
        let oversized = "x".repeat(MAX_REQUEST_SIZE as usize);
        assert!(client.call(&json!(oversized)).await.is_err());
        assert!(client.stream.lock().await.is_some());
        assert_eq!(client.call(&json!("a")).await.unwrap(), "response-a");
    }
}
