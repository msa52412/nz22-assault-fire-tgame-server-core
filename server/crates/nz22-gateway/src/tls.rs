//! 网关 TLS 材料：优先读取 PEM；缺省为 `server_name`（默认 `nz2022.private`）生成自签 CA+服务器证书（SAN）。

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

pub struct TlsMaterial {
    pub cert_pem: String,
    pub key_pem: String,
}

pub fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// 生成自签证书（CA:TRUE + SAN 含 `server_name`），可同时作为客户端 `server_ca.pem` 信任锚。
pub fn generate_self_signed(server_name: &str) -> Result<TlsMaterial, String> {
    let mut params = rcgen::CertificateParams::new(vec![server_name.to_string()]).map_err(|e| e.to_string())?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, server_name);
    params.distinguished_name = dn;
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    Ok(TlsMaterial { cert_pem: cert.pem(), key_pem: key.serialize_pem() })
}

pub fn load_material(cert_path: &Path, key_path: &Path) -> Result<TlsMaterial, String> {
    let cert_pem = std::fs::read_to_string(cert_path).map_err(|e| format!("read cert {}: {e}", cert_path.display()))?;
    let key_pem = std::fs::read_to_string(key_path).map_err(|e| format!("read key {}: {e}", key_path.display()))?;
    Ok(TlsMaterial { cert_pem, key_pem })
}

pub fn acceptor_from_pem(material: &TlsMaterial) -> Result<TlsAcceptor, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(material.cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse cert pem: {e}"))?;
    if certs.is_empty() {
        return Err("cert pem empty".into());
    }
    let key = PrivateKeyDer::from_pem_slice(material.key_pem.as_bytes()).map_err(|e| format!("parse key pem: {e}"))?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("server config: {e}"))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
