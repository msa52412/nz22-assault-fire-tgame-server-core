//! 统一网关头：`4 字节大端长度 + UTF-8 JSON 对象`（对齐 `online2022.remote.send_header/receive_header`）。
//! 客户端发送上限 4096 字节；接收侧放宽到 65536 以容忍较大响应。

use serde_json::{Map, Value};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CLIENT_HEADER_LIMIT: usize = 4096;
pub const SERVER_HEADER_LIMIT: usize = 65536;

#[derive(Debug)]
pub enum HeaderError {
    Io(io::Error),
    TooLarge(usize),
    BadJson(String),
    NotObject,
    Eof,
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeaderError::Io(e) => write!(f, "io: {e}"),
            HeaderError::TooLarge(n) => write!(f, "header exceeds limit: {n}"),
            HeaderError::BadJson(e) => write!(f, "header json invalid: {e}"),
            HeaderError::NotObject => write!(f, "header must be a json object"),
            HeaderError::Eof => write!(f, "connection closed"),
        }
    }
}

impl std::error::Error for HeaderError {}

impl From<io::Error> for HeaderError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            HeaderError::Eof
        } else {
            HeaderError::Io(e)
        }
    }
}

/// 读取一个 JSON 头；`limit` 为允许的最大字节数。
pub async fn read_header<R: AsyncRead + Unpin>(reader: &mut R, limit: usize) -> Result<Value, HeaderError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > limit {
        return Err(HeaderError::TooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let value: Value = serde_json::from_slice(&buf).map_err(|e| HeaderError::BadJson(e.to_string()))?;
    if !value.is_object() {
        return Err(HeaderError::NotObject);
    }
    Ok(value)
}

pub fn encode_header(value: &Value) -> Result<Vec<u8>, HeaderError> {
    let wire = serde_json::to_vec(value).map_err(|e| HeaderError::BadJson(e.to_string()))?;
    if wire.is_empty() || wire.len() > SERVER_HEADER_LIMIT {
        return Err(HeaderError::TooLarge(wire.len()));
    }
    let mut out = Vec::with_capacity(4 + wire.len());
    out.extend_from_slice(&(wire.len() as u32).to_be_bytes());
    out.extend_from_slice(&wire);
    Ok(out)
}

pub async fn write_header<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> Result<(), HeaderError> {
    let bytes = encode_header(value)?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub fn ok_object(pairs: &[(&str, Value)]) -> Value {
    let mut m = Map::new();
    m.insert("ok".into(), Value::Bool(true));
    for (k, v) in pairs {
        m.insert((*k).into(), v.clone());
    }
    Value::Object(m)
}

pub fn err_object(code: &str) -> Value {
    let mut m = Map::new();
    m.insert("ok".into(), Value::Bool(false));
    m.insert("error".into(), Value::from(code));
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn header_roundtrip() {
        let mut buf = Vec::new();
        let v = json!({"version":1,"service":"battle","invite_id":"00","secret":"11","initial_key":"22"});
        write_header(&mut buf, &v).await.unwrap();
        let parsed = read_header(&mut buf.as_slice(), CLIENT_HEADER_LIMIT).await.unwrap();
        assert_eq!(parsed, v);
    }

    #[tokio::test]
    async fn header_rejects_oversize_and_non_object() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&5000u32.to_be_bytes());
        buf.extend_from_slice(&[b' '; 5000]);
        assert!(matches!(read_header(&mut buf.as_slice(), CLIENT_HEADER_LIMIT).await, Err(HeaderError::TooLarge(5000))));

        let mut buf = Vec::new();
        buf.extend_from_slice(&5u32.to_be_bytes());
        buf.extend_from_slice(b"[1,2]");
        assert!(matches!(read_header(&mut buf.as_slice(), CLIENT_HEADER_LIMIT).await, Err(HeaderError::NotObject)));
    }
}
