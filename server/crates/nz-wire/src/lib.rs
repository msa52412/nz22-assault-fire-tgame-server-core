//! TPDU v14 传输帧、TSF4G AES-128-CBC 信封、AppPacket 与协议常量。
//!
//! 字节格式以 Python oracle `dev/server_src/src/nz/nz_protocol.py` 为准（客户端协议固定）：
//! - 帧头 12 字节：Magic(0x55) Version(0x0e) Cmd EncHeadLen HeadLen(u32BE) BodyLen(u32BE)
//! - 信封：AES-128-CBC（固定 IV）+ 填充 + `tsf4g` + tail，长度 `(16 if rem<=10 else 32)-rem`
//! - `AppPacket`：magic 0x8202(33282) / 0x3243(12867) 双白名单，`>HHHH` 头 + extra + body
//! - 上限 `MAX_FRAME = 2 MiB`；任何校验失败都报错，不把解密失败当有效数据。
//!
//! 性能取向：`SessionCipher` 缓存 AES 密钥调度，`*_into` 复用输出缓冲，避免每包重复分配。

use aes::Aes128;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use core::fmt;

/// 默认登录密钥（`bytes.fromhex("00112233445566778899aabbccddeeff")`）。
pub const LOGIN_KEY: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
/// 固定 IV（`bytes(range(16))`）。
pub const IV: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
/// TSF4G 尾部标记（5 字节）。
pub const MAGIC: &[u8; 5] = b"tsf4g";
/// 单帧上限（含头与密文）。
pub const MAX_FRAME: usize = 2_097_152;
/// TPDU 基础头长度。
pub const BASE_SIZE: usize = 12;
/// AppPacket 基础头长度。
pub const APP_HEAD_SIZE: usize = 8;
/// AppPacket 默认 magic（0x8202）。
pub const APP_MAGIC: u16 = 33282;
/// AppPacket zone/原生 magic（0x3243）。
pub const APP_MAGIC_ZONE: u16 = 12867;

/// 协议错误；`message` 与 Python 端 `ProtocolError` 文案逐字一致，便于差分测试比对。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub message: String,
}

impl ProtocolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProtocolError {}

fn err<T>(message: impl Into<String>) -> Result<T, ProtocolError> {
    Err(ProtocolError::new(message))
}

const ENC_KEY_MSG: &str = "AES-128 CBC requires a 16-byte key and aligned data";
const DEC_KEY_MSG: &str = "AES-128 CBC requires a 16-byte key and aligned ciphertext";

/// 校验 key 长度并构造 AES-128 调度。
fn aes_for_encrypt(key: &[u8]) -> Result<Aes128, ProtocolError> {
    if key.len() != 16 {
        return err(ENC_KEY_MSG);
    }
    Aes128::new_from_slice(key).map_err(|_| ProtocolError::new(ENC_KEY_MSG))
}

fn aes_for_decrypt(key: &[u8]) -> Result<Aes128, ProtocolError> {
    if key.len() != 16 {
        return err(DEC_KEY_MSG);
    }
    Aes128::new_from_slice(key).map_err(|_| ProtocolError::new(DEC_KEY_MSG))
}

/// 原地 CBC 加密（`data.len() % 16 == 0`，调用方保证）。
fn cbc_encrypt_block(cipher: &Aes128, data: &mut [u8]) {
    let mut prev = IV;
    for chunk in data.chunks_exact_mut(16) {
        for i in 0..16 {
            chunk[i] ^= prev[i];
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
        prev.copy_from_slice(chunk);
    }
}

/// 原地 CBC 解密（`data.len() % 16 == 0`，调用方保证）。
fn cbc_decrypt_block(cipher: &Aes128, data: &mut [u8]) {
    let mut prev = IV;
    for chunk in data.chunks_exact_mut(16) {
        let mut ciphertext = [0u8; 16];
        ciphertext.copy_from_slice(chunk);
        cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
        for i in 0..16 {
            chunk[i] ^= prev[i];
        }
        prev = ciphertext;
    }
}

/// 对齐 Python `nz_protocol.cbc_encrypt`（校验 key/空数据/16 字节对齐）。
pub fn cbc_encrypt(data: &[u8], key: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let cipher = aes_for_encrypt(key)?;
    if data.is_empty() || data.len() % 16 != 0 {
        return err(ENC_KEY_MSG);
    }
    let mut out = data.to_vec();
    cbc_encrypt_block(&cipher, &mut out);
    Ok(out)
}

/// 对齐 Python `nz_protocol.cbc_decrypt`。
pub fn cbc_decrypt(data: &[u8], key: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let cipher = aes_for_decrypt(key)?;
    if data.is_empty() || data.len() % 16 != 0 {
        return err(DEC_KEY_MSG);
    }
    let mut out = data.to_vec();
    cbc_decrypt_block(&cipher, &mut out);
    Ok(out)
}

/// 预展开密钥的会话信封器：一个连接一把 key，避免每包重复 key schedule。
#[derive(Clone)]
pub struct SessionCipher {
    cipher: Aes128,
}

impl SessionCipher {
    /// 新密钥装载（长度必须 16）。
    pub fn new(key: &[u8]) -> Result<Self, ProtocolError> {
        if key.len() != 16 {
            return err(ENC_KEY_MSG);
        }
        Ok(Self {
            cipher: Aes128::new_from_slice(key).map_err(|_| ProtocolError::new(ENC_KEY_MSG))?,
        })
    }

    /// 对齐 `seal`：空明文拒绝；填充 `(16 if rem<=10 else 32)-rem` 字节；
    /// 结构为 `data + zeros(tail-6) + "tsf4g" + tail`；可复用 `out` 缓冲。
    pub fn seal_into(&self, data: &[u8], out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        if data.is_empty() {
            return err("Client method-3 decoder rejects an empty payload");
        }
        let rem = data.len() % 16;
        let tail = if rem <= 10 { 16 - rem } else { 32 - rem };
        out.clear();
        out.reserve(data.len() + tail);
        out.extend_from_slice(data);
        out.resize(out.len() + (tail - 6), 0);
        out.extend_from_slice(MAGIC);
        out.push(tail as u8);
        cbc_encrypt_block(&self.cipher, out);
        Ok(())
    }

    /// 对齐 `seal`，返回新缓冲。
    pub fn seal(&self, data: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::new();
        self.seal_into(data, &mut out)?;
        Ok(out)
    }

    /// 对齐 `open_envelope`：解密 → 校验 `tsf4g` 尾部 → 校验 tail 长度 → 截出明文。
    pub fn open_envelope_into(&self, cipher: &[u8], out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        if cipher.is_empty() || cipher.len() % 16 != 0 {
            return err(DEC_KEY_MSG);
        }
        out.clear();
        out.extend_from_slice(cipher);
        cbc_decrypt_block(&self.cipher, out);
        let len = out.len();
        if &out[len - 6..len - 1] != MAGIC {
            return err("TSF4G trailer mismatch");
        }
        let tail = out[len - 1] as usize;
        if len <= tail {
            return err("TSF4G envelope has no valid data");
        }
        let length = len - tail;
        let rem = length % 16;
        let expected = if rem <= 10 { 16 - rem } else { 32 - rem };
        if tail != expected {
            return err("TSF4G trailer length mismatch");
        }
        out.truncate(length);
        Ok(())
    }

    /// 对齐 `open_envelope`，返回新缓冲。
    pub fn open_envelope(&self, cipher: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::new();
        self.open_envelope_into(cipher, &mut out)?;
        Ok(out)
    }
}

/// 对齐 Python `seal(data, key=LOGIN_KEY)`。
pub fn seal(data: &[u8], key: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if data.is_empty() {
        return err("Client method-3 decoder rejects an empty payload");
    }
    let cipher = aes_for_encrypt(key)?;
    let session = SessionCipher { cipher };
    session.seal(data)
}

/// 对齐 Python `open_envelope(cipher, key=LOGIN_KEY)`。
pub fn open_envelope(cipher: &[u8], key: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let session = SessionCipher { cipher: aes_for_decrypt(key)? };
    session.open_envelope(cipher)
}

/// TPDU v14 帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub cmd: u8,
    pub enc_head_length: u8,
    pub ext: Vec<u8>,
    pub cipher: Vec<u8>,
}

impl Frame {
    pub fn new(cmd: u8, enc_head_length: u8, ext: Vec<u8>, cipher: Vec<u8>) -> Self {
        Self { cmd, enc_head_length, ext, cipher }
    }

    /// 编码为 wire 字节（`encode_into` 的便捷版）。
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(BASE_SIZE + self.ext.len() + self.cipher.len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// 编码进复用缓冲；校验 `head_length + cipher_len <= MAX_FRAME`。
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        let head_length = BASE_SIZE + self.ext.len();
        if head_length + self.cipher.len() > MAX_FRAME {
            return err("TPDU frame exceeds configured bound");
        }
        out.clear();
        out.reserve(head_length + self.cipher.len());
        out.push(85);
        out.push(14);
        out.push(self.cmd);
        out.push(self.enc_head_length);
        out.extend_from_slice(&(head_length as u32).to_be_bytes());
        out.extend_from_slice(&(self.cipher.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.ext);
        out.extend_from_slice(&self.cipher);
        Ok(())
    }
}

/// 流式拆帧缓冲（对齐 Python `FrameBuffer`：feed 入队，pop 取完整帧，finish 查半帧）。
#[derive(Debug, Default)]
pub struct FrameBuffer {
    data: Vec<u8>,
}

impl FrameBuffer {
    pub fn new() -> Self {
        Self { data: Vec::new() }
    }

    /// 追加字节；超过 `MAX_FRAME * 2` 报错（防恶意长度撑爆内存）。
    pub fn feed(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        self.data.extend_from_slice(data);
        if self.data.len() > MAX_FRAME * 2 {
            return err("TPDU receive buffer exceeds bound");
        }
        Ok(())
    }

    /// 尝试取出一个完整帧；数据不足返回 `Ok(None)`。
    pub fn pop(&mut self) -> Result<Option<Frame>, ProtocolError> {
        if self.data.len() < BASE_SIZE {
            return Ok(None);
        }
        let magic = self.data[0];
        let version = self.data[1];
        if magic != 85 || version != 14 {
            return err(format!("TPDU magic/version mismatch: {magic:#x}/{version}"));
        }
        let cmd = self.data[2];
        let enc_head_length = self.data[3];
        let head_length = u32::from_be_bytes([self.data[4], self.data[5], self.data[6], self.data[7]]) as usize;
        let cipher_length =
            u32::from_be_bytes([self.data[8], self.data[9], self.data[10], self.data[11]]) as usize;
        if head_length < BASE_SIZE || head_length + cipher_length > MAX_FRAME {
            return err("TPDU lengths are outside valid bounds");
        }
        let total = head_length + cipher_length;
        if self.data.len() < total {
            return Ok(None);
        }
        let ext = self.data[BASE_SIZE..head_length].to_vec();
        let cipher = self.data[head_length..total].to_vec();
        self.data.drain(..total);
        Ok(Some(Frame { cmd, enc_head_length, ext, cipher }))
    }

    /// 流结束：若还有半帧未消费则报错。
    pub fn finish(&self) -> Result<(), ProtocolError> {
        if !self.data.is_empty() {
            return err("TCP stream ended mid-frame");
        }
        Ok(())
    }

    /// 当前缓冲字节数（用于背压/指标）。
    pub fn buffered(&self) -> usize {
        self.data.len()
    }
}

/// 应用层包（0x8202 / 0x3243）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPacket {
    pub command: u16,
    pub body: Vec<u8>,
    pub extra_header: Vec<u8>,
    pub magic: u16,
}

impl AppPacket {
    /// 默认 magic（0x8202）构造。
    pub fn new(command: u16, body: Vec<u8>) -> Self {
        Self { command, body, extra_header: Vec::new(), magic: APP_MAGIC }
    }

    /// 编码为字节（对齐 `AppPacket.encode`）。
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.magic != APP_MAGIC && self.magic != APP_MAGIC_ZONE {
            return err("Application magic or command is outside supported bounds");
        }
        let head_length = APP_HEAD_SIZE + self.extra_header.len();
        if head_length > 0xffff || self.body.len() > 0xffff {
            return err("Application packet size exceeds u16 length");
        }
        let mut out = Vec::with_capacity(head_length + self.body.len());
        out.extend_from_slice(&self.magic.to_be_bytes());
        out.extend_from_slice(&self.command.to_be_bytes());
        out.extend_from_slice(&(head_length as u16).to_be_bytes());
        out.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.extra_header);
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    /// 解码（对齐 `AppPacket.decode`）。
    pub fn decode(data: &[u8]) -> Result<AppPacket, ProtocolError> {
        if data.len() < APP_HEAD_SIZE {
            return err("GEO/zone application header is truncated");
        }
        let magic = u16::from_be_bytes([data[0], data[1]]);
        let command = u16::from_be_bytes([data[2], data[3]]);
        let head_length = u16::from_be_bytes([data[4], data[5]]) as usize;
        let body_length = u16::from_be_bytes([data[6], data[7]]) as usize;
        if (magic != APP_MAGIC && magic != APP_MAGIC_ZONE) || head_length < APP_HEAD_SIZE {
            return err("GEO/zone application header is invalid");
        }
        if head_length + body_length != data.len() {
            return err("C2GEO declared lengths differ from actual data");
        }
        Ok(AppPacket {
            command,
            body: data[head_length..].to_vec(),
            extra_header: data[APP_HEAD_SIZE..head_length].to_vec(),
            magic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_all_sizes() {
        let s = SessionCipher::new(&LOGIN_KEY).unwrap();
        let mut buf = Vec::new();
        for size in 1..=120 {
            let data: Vec<u8> = (0..size).map(|i| (i * 37 + 11) as u8).collect();
            let sealed = s.seal(&data).unwrap();
            assert_eq!(sealed.len() % 16, 0);
            let opened = s.open_envelope(&sealed).unwrap();
            assert_eq!(opened, data);
            s.seal_into(&data, &mut buf).unwrap();
            assert_eq!(buf, sealed);
        }
    }

    #[test]
    fn frame_buffer_sticky_packets() {
        let s = SessionCipher::new(&LOGIN_KEY).unwrap();
        let mut stream = Vec::new();
        for i in 0..3u8 {
            let f = Frame::new(i, 0, vec![i; i as usize], s.seal(&[i; 40]).unwrap());
            stream.extend_from_slice(&f.encode().unwrap());
        }
        let mut fb = FrameBuffer::new();
        fb.feed(&stream[..7]).unwrap();
        assert!(fb.pop().unwrap().is_none());
        fb.feed(&stream[7..]).unwrap();
        let mut got = 0;
        while let Some(frame) = fb.pop().unwrap() {
            assert_eq!(frame.cmd, got as u8);
            got += 1;
        }
        assert_eq!(got, 3);
        fb.finish().unwrap();
    }
}
