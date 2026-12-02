//! Port of `internal/mitm/`: the certificate authority, the per-host
//! certificate cache, the hostname filter and the TLS middleman.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use base64::Engine as _;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use ua3f_core::common::ConnStream;
use ua3f_core::config::Config;

const CERT_VALIDITY_SECONDS: i64 = 365 * 24 * 60 * 60;

/// Errors raised by the MitM layer.
#[derive(Debug, thiserror::Error)]
pub enum MitmError {
    #[error("no PKCS#12 provided")]
    NoPkcs12,
    #[error("failed to base64-decode PKCS#12: {0}")]
    Base64(String),
    #[error("failed to decode PKCS#12: {0}")]
    DecodePkcs12(String),
    #[error("failed to encode PKCS#12: {0}")]
    EncodePkcs12(String),
    #[error("PKCS#12 private key does not implement crypto.Signer")]
    NotASigner,
    #[error("failed to generate CA private key: {0}")]
    CaKey(String),
    #[error("failed to generate serial number: {0}")]
    Serial(String),
    #[error("failed to create CA certificate: {0}")]
    CaCertificate(String),
    #[error("failed to generate leaf key: {0}")]
    LeafKey(String),
    #[error("failed to create leaf certificate: {0}")]
    LeafCertificate(String),
    #[error("failed to build TLS configuration: {0}")]
    TlsConfig(String),
    #[error("failed to load system trust roots: {0}")]
    TrustRoots(String),
    #[error("MitM CA init failed: {0}")]
    Init(String),
    #[error("MitM: failed to get cert for {host}: {source}")]
    Certificate {
        host: String,
        #[source]
        source: Box<MitmError>,
    },
    #[error("MitM: client TLS handshake failed: {0}")]
    ClientHandshake(String),
    #[error("MitM: server TLS handshake failed for {server_name}: {source}")]
    ServerHandshake {
        server_name: String,
        #[source]
        source: io::Error,
    },
    #[error("MitM: invalid server name {0}: {1}")]
    ServerName(String, String),
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// The MitM certificate authority (`mitm.CA`).
pub struct Ca {
    cert: X509,
    key: PKey<Private>,
}

impl Ca {
    /// `LoadCA`: base64-encoded PKCS#12 data.
    pub fn load(p12_base64: &str, passphrase: &str) -> Result<Self, MitmError> {
        if p12_base64.is_empty() {
            return Err(MitmError::NoPkcs12);
        }
        Self::decode_p12(p12_base64, passphrase)
    }

    /// `GenerateCA`: a fresh ECDSA P-256 root CA.
    pub fn generate() -> Result<Self, MitmError> {
        let key = generate_ec_key().map_err(MitmError::CaKey)?;

        let mut builder = X509Builder::new().map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .set_version(2)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        let serial = random_serial().map_err(MitmError::Serial)?;
        builder
            .set_serial_number(&serial)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;

        let mut name = X509NameBuilder::new()
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        name.append_entry_by_nid(Nid::COMMONNAME, "UA3F Generated Root CA")
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "UA3F")
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        let name = name.build();

        builder
            .set_subject_name(&name)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .set_issuer_name(&name)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        let not_before = Asn1Time::from_unix(now_unix() - 24 * 60 * 60)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .set_not_before(&not_before)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        let not_after = Asn1Time::from_unix(now_unix() + 10 * CERT_VALIDITY_SECONDS)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .set_not_after(&not_after)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .set_pubkey(&key)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;

        let basic_constraints = BasicConstraints::new()
            .critical()
            .ca()
            .pathlen(1)
            .build()
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .append_extension(basic_constraints)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;

        let key_usage = KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .append_extension(key_usage)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;

        let subject_key_id = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        builder
            .append_extension(subject_key_id)
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;

        builder
            .sign(&key, MessageDigest::sha256())
            .map_err(|error| MitmError::CaCertificate(error.to_string()))?;
        let cert = builder.build();

        Ok(Self { cert, key })
    }

    /// `DecodeP12`.
    pub fn decode_p12(p12_base64: &str, passphrase: &str) -> Result<Self, MitmError> {
        let data = base64::engine::general_purpose::STANDARD
            .decode(p12_base64)
            .map_err(|error| MitmError::Base64(error.to_string()))?;
        let pkcs12 = openssl::pkcs12::Pkcs12::from_der(&data)
            .map_err(|error| MitmError::DecodePkcs12(error.to_string()))?;
        let parsed = pkcs12
            .parse2(passphrase)
            .map_err(|error| MitmError::DecodePkcs12(error.to_string()))?;
        let cert = parsed.cert.ok_or(MitmError::NotASigner)?;
        let key = parsed.pkey.ok_or(MitmError::NotASigner)?;
        Ok(Self { cert, key })
    }

    /// `EncodeP12`.
    pub fn encode_p12(&self, passphrase: &str) -> Result<String, MitmError> {
        let pkcs12 = openssl::pkcs12::Pkcs12::builder()
            .name("UA3F")
            .pkey(&self.key)
            .cert(&self.cert)
            .build2(passphrase)
            .map_err(|error| MitmError::EncodePkcs12(error.to_string()))?;
        let data = pkcs12
            .to_der()
            .map_err(|error| MitmError::EncodePkcs12(error.to_string()))?;
        Ok(base64::engine::general_purpose::STANDARD.encode(data))
    }

    /// `CertPEM`.
    pub fn cert_pem(&self) -> Result<Vec<u8>, MitmError> {
        self.cert
            .to_pem()
            .map_err(|error| MitmError::CaCertificate(error.to_string()))
    }

    /// The CA certificate DER (second element of every served chain).
    pub fn cert_der(&self) -> Result<Vec<u8>, MitmError> {
        self.cert
            .to_der()
            .map_err(|error| MitmError::CaCertificate(error.to_string()))
    }

    /// The CA certificate (tests / verification).
    pub fn certificate(&self) -> &X509 {
        &self.cert
    }

    fn issue_certificate(&self, host: &str) -> Result<(X509, PKey<Private>), MitmError> {
        let key = generate_ec_key().map_err(MitmError::LeafKey)?;

        let mut builder = X509Builder::new().map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        builder
            .set_version(2)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        let serial = random_serial().map_err(MitmError::Serial)?;
        builder
            .set_serial_number(&serial)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;

        let mut name = X509NameBuilder::new()
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        name.append_entry_by_nid(Nid::COMMONNAME, host)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "UA3F MitM")
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        let name = name.build();

        builder
            .set_subject_name(&name)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        builder
            .set_issuer_name(self.cert.subject_name())
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        let not_before = Asn1Time::from_unix(now_unix() - 60 * 60)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        builder
            .set_not_before(&not_before)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        let not_after = Asn1Time::from_unix(now_unix() + CERT_VALIDITY_SECONDS)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        builder
            .set_not_after(&not_after)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        builder
            .set_pubkey(&key)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;

        let key_usage = KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        builder
            .append_extension(key_usage)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;

        let extended_key_usage = ExtendedKeyUsage::new()
            .server_auth()
            .build()
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        builder
            .append_extension(extended_key_usage)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;

        let subject_alt_name = {
            let context = builder.x509v3_context(Some(&self.cert), None);
            let mut subject_alt_name = SubjectAlternativeName::new();
            if host.parse::<std::net::IpAddr>().is_ok() {
                subject_alt_name.ip(host);
            } else {
                subject_alt_name.dns(host);
            }
            subject_alt_name
                .build(&context)
                .map_err(|error| MitmError::LeafCertificate(error.to_string()))?
        };
        builder
            .append_extension(subject_alt_name)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;

        let authority_key_id = {
            let context = builder.x509v3_context(Some(&self.cert), None);
            AuthorityKeyIdentifier::new()
                .keyid(true)
                .issuer(true)
                .build(&context)
                .map_err(|error| MitmError::LeafCertificate(error.to_string()))?
        };
        builder
            .append_extension(authority_key_id)
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;

        builder
            .sign(&self.key, MessageDigest::sha256())
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        Ok((builder.build(), key))
    }
}

fn generate_ec_key() -> Result<PKey<Private>, String> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|error| error.to_string())?;
    let key = EcKey::generate(&group).map_err(|error| error.to_string())?;
    PKey::from_ec_key(key).map_err(|error| error.to_string())
}

fn random_serial() -> Result<openssl::asn1::Asn1Integer, String> {
    let mut number = BigNum::new().map_err(|error| error.to_string())?;
    number
        .rand(128, MsbOption::MAYBE_ZERO, false)
        .map_err(|error| error.to_string())?;
    number.to_asn1_integer().map_err(|error| error.to_string())
}

/// A TLS configuration for one hostname (`tls.Certificate` + `tls.Config`).
pub type HostTlsConfig = Arc<rustls::ServerConfig>;

/// `CertManager`: dynamically generates and caches leaf certificates.
pub struct CertManager {
    ca: Arc<Ca>,
    cache: Mutex<HashMap<String, HostTlsConfig>>,
}

impl CertManager {
    pub fn new(ca: Arc<Ca>) -> Self {
        Self {
            ca,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// `GetCertificateForHost`.
    pub fn get_certificate_for_host(&self, host: &str) -> Result<HostTlsConfig, MitmError> {
        let host = if host.is_empty() { "localhost" } else { host };
        {
            let cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(config) = cache.get(host) {
                return Ok(config.clone());
            }
        }

        let (leaf, key) = self.ca.issue_certificate(host)?;
        let leaf_der = leaf
            .to_der()
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;
        let ca_der = self.ca.cert_der()?;
        let key_der = key
            .private_key_to_pkcs8()
            .map_err(|error| MitmError::LeafCertificate(error.to_string()))?;

        let chain = vec![
            CertificateDer::from(leaf_der),
            CertificateDer::from(ca_der),
        ];
        let private_key = PrivateKeyDer::try_from(key_der)
            .map_err(|error| MitmError::TlsConfig(error.to_string()))?;
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, private_key)
            .map_err(|error| MitmError::TlsConfig(error.to_string()))?;
        let config = Arc::new(config);

        let mut cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
        cache.insert(host.to_string(), config.clone());
        Ok(config)
    }
}

/// One hostname filter entry (`mitm.HostnameEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostnameEntry {
    pub domain: String,
    pub port: String,
    pub all_port: bool,
}

impl HostnameEntry {
    fn match_port(&self, port: &str) -> bool {
        self.all_port || self.port == port
    }
}

/// `HostnameFilter`.
#[derive(Debug, Default, Clone)]
pub struct HostnameFilter {
    entries: Vec<HostnameEntry>,
}

impl HostnameFilter {
    /// `NewHostnameFilter`.
    pub fn new(hostname: &str) -> Self {
        let hostname = hostname.trim();
        if hostname.is_empty() {
            log::info!("MitM hostname filter is empty, no hostnames will be intercepted");
            return Self::default();
        }

        let mut entries = Vec::new();
        for part in hostname.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match parse_hostname_entry(part) {
                Ok(entry) => entries.push(entry),
                Err(error) => log::error!(
                    "MitM hostname filter parse error entry={part} error={error}"
                ),
            }
        }

        if entries.is_empty() {
            log::info!("MitM hostname filter is empty, no hostnames will be intercepted");
            return Self::default();
        }

        log::info!("MitM hostname filter configured entries={}", entries.len());
        Self { entries }
    }

    /// `Allow`.
    pub fn allow(&self, server_name: &str, port: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.match_port(port) && match_domain(&entry.domain, server_name))
    }

    /// The parsed entries (tests).
    pub fn entries(&self) -> &[HostnameEntry] {
        &self.entries
    }
}

fn parse_hostname_entry(input: &str) -> Result<HostnameEntry, String> {
    let mut entry = HostnameEntry {
        domain: String::new(),
        port: "443".to_string(),
        all_port: false,
    };

    if let Some(last_colon) = input.rfind(':') {
        let port_str = &input[last_colon + 1..];
        if let Ok(port) = port_str.parse::<i64>() {
            if !(0..=65535).contains(&port) {
                return Err(format!("port {port} out of range (0-65535)"));
            }
            entry.domain = input[..last_colon].to_string();
            if port == 0 {
                entry.all_port = true;
                entry.port = "0".to_string();
            } else {
                entry.port = port_str.to_string();
            }
        } else {
            entry.domain = input.to_string();
        }
    } else {
        entry.domain = input.to_string();
    }

    entry.domain = entry.domain.trim().to_string();
    if entry.domain.is_empty() {
        return Err("empty domain".to_string());
    }

    Ok(entry)
}

/// `matchDomain`: case-insensitive `path.Match` glob matching.
pub fn match_domain(pattern: &str, server_name: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let name: Vec<char> = server_name.to_lowercase().chars().collect();
    match glob_match(&pattern, &name) {
        Ok(matched) => matched,
        Err(()) => pattern.iter().collect::<String>() == name.iter().collect::<String>(),
    }
}

fn glob_match(pattern: &[char], name: &[char]) -> Result<bool, ()> {
    if pattern.is_empty() {
        return Ok(name.is_empty());
    }
    match pattern[0] {
        '*' => {
            let mut index = 0;
            loop {
                if glob_match(&pattern[1..], &name[index..])? {
                    return Ok(true);
                }
                if index >= name.len() || name[index] == '/' {
                    return Ok(false);
                }
                index += 1;
            }
        }
        '?' => {
            if name.is_empty() || name[0] == '/' {
                Ok(false)
            } else {
                glob_match(&pattern[1..], &name[1..])
            }
        }
        '[' => {
            if name.is_empty() {
                return Ok(false);
            }
            let (matched, rest) = match_class(&pattern[1..], name[0])?;
            if matched {
                glob_match(rest, &name[1..])
            } else {
                Ok(false)
            }
        }
        '\\' => {
            if pattern.len() < 2 {
                return Err(());
            }
            if !name.is_empty() && name[0] == pattern[1] {
                glob_match(&pattern[2..], &name[1..])
            } else {
                Ok(false)
            }
        }
        literal => {
            if !name.is_empty() && name[0] == literal {
                glob_match(&pattern[1..], &name[1..])
            } else {
                Ok(false)
            }
        }
    }
}

fn match_class(pattern: &[char], target: char) -> Result<(bool, &[char]), ()> {
    let mut index = 0;
    let negated = pattern.first() == Some(&'^');
    if negated {
        index += 1;
    }

    let mut matched = false;
    let mut first = true;
    loop {
        if index >= pattern.len() {
            return Err(());
        }
        let current = pattern[index];
        if current == ']' && !first {
            index += 1;
            break;
        }
        first = false;

        let (start, next) = if current == '\\' {
            if index + 1 >= pattern.len() {
                return Err(());
            }
            (pattern[index + 1], index + 2)
        } else {
            (current, index + 1)
        };

        if next < pattern.len() && pattern[next] == '-' && next + 1 < pattern.len() && pattern[next + 1] != ']' {
            let end = if pattern[next + 1] == '\\' {
                if next + 2 >= pattern.len() {
                    return Err(());
                }
                pattern[next + 2]
            } else {
                pattern[next + 1]
            };
            let advance = if pattern[next + 1] == '\\' { next + 3 } else { next + 2 };
            if start <= target && target <= end {
                matched = true;
            }
            index = advance;
        } else {
            if start == target {
                matched = true;
            }
            index = next;
        }
    }

    Ok((matched != negated, &pattern[index..]))
}

/// A byte stream that first replays the bytes already peeked during sniffing.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The decrypted client side of an intercepted connection.
pub struct MitmClientStream {
    inner: tokio_rustls::server::TlsStream<PrefixedStream<Box<dyn ConnStream>>>,
}

impl AsyncRead for MitmClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MitmClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ConnStream for MitmClientStream {}

/// The decrypted server side of an intercepted connection.
pub struct MitmServerStream {
    inner: tokio_rustls::client::TlsStream<Box<dyn ConnStream>>,
}

impl AsyncRead for MitmServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MitmServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ConnStream for MitmServerStream {}

/// The outcome of [`MiddleMan::handle_tls`].
pub enum MitmOutcome {
    /// The hostname filter did not allow MitM; the original streams are
    /// handed back untouched.
    Skipped {
        l_conn: Box<dyn ConnStream>,
        r_conn: Box<dyn ConnStream>,
    },
    /// TLS was terminated on both sides; the decrypted streams are handed
    /// back.
    Intercepted {
        l_conn: Box<dyn ConnStream>,
        r_conn: Box<dyn ConnStream>,
    },
}

/// `MiddleMan`.
pub struct MiddleMan {
    pub cert_manager: CertManager,
    pub hostname_filter: HostnameFilter,
    pub insecure_skip_verify: bool,
    connector: TlsConnector,
}

impl MiddleMan {
    /// `NewMiddleMan`: `None` when MitM is disabled.
    pub fn new(cfg: &Config) -> Result<Option<Self>, MitmError> {
        if !cfg.mitm.enabled {
            return Ok(None);
        }

        let ca = Ca::load(&cfg.mitm.ca_p12_base64, &cfg.mitm.ca_passphrase)
            .map_err(|error| MitmError::Init(error.to_string()))?;
        log::info!("MitM enabled, CA certificate loaded");

        let hostname_filter = HostnameFilter::new(&cfg.mitm.hostname);
        let connector = build_connector(cfg.mitm.insecure_skip_verify)?;

        Ok(Some(Self {
            cert_manager: CertManager::new(Arc::new(ca)),
            hostname_filter,
            insecure_skip_verify: cfg.mitm.insecure_skip_verify,
            connector,
        }))
    }

    /// `HandleTLS`: intercepts the TLS connection.
    ///
    /// `prelude` contains the bytes already consumed from the client while
    /// sniffing the ClientHello; they are replayed to the TLS server side.
    pub async fn handle_tls(
        &self,
        l_conn: Box<dyn ConnStream>,
        prelude: Vec<u8>,
        r_conn: Box<dyn ConnStream>,
        server_name: &str,
        dest_port: &str,
    ) -> Result<MitmOutcome, MitmError> {
        if !self.hostname_filter.allow(server_name, dest_port) {
            log::debug!(
                "MitM: skipping connection serverName={server_name} destPort={dest_port}"
            );
            return Ok(MitmOutcome::Skipped { l_conn, r_conn });
        }

        log::info!("MitM: intercepting HTTPS connection serverName={server_name} destPort={dest_port}");

        let host_config = self
            .cert_manager
            .get_certificate_for_host(server_name)
            .map_err(|source| MitmError::Certificate {
                host: server_name.to_string(),
                source: Box::new(source),
            })?;

        let acceptor = TlsAcceptor::from(host_config);
        let client_tls = acceptor
            .accept(PrefixedStream::new(prelude, l_conn))
            .await
            .map_err(|error| MitmError::ClientHandshake(error.to_string()))?;
        log::info!("MitM: client TLS handshake completed serverName={server_name}");

        let server_name_parsed = ServerName::try_from(server_name.to_string())
            .map_err(|error| MitmError::ServerName(server_name.to_string(), error.to_string()))?;
        let server_tls = self
            .connector
            .connect(server_name_parsed, r_conn)
            .await
            .map_err(|error| MitmError::ServerHandshake {
                server_name: server_name.to_string(),
                source: error,
            })?;
        log::info!("MitM: server TLS handshake completed serverName={server_name}");

        Ok(MitmOutcome::Intercepted {
            l_conn: Box::new(MitmClientStream { inner: client_tls }),
            r_conn: Box::new(MitmServerStream { inner: server_tls }),
        })
    }
}

fn build_connector(insecure_skip_verify: bool) -> Result<TlsConnector, MitmError> {
    let config = if insecure_skip_verify {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        let result = rustls_native_certs::load_native_certs();
        for certificate in result.certs {
            roots
                .add(certificate)
                .map_err(|error| MitmError::TrustRoots(error.to_string()))?;
        }
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

/// `InsecureSkipVerify: true`: accepts any server certificate.
#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

impl fmt::Debug for MiddleMan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MiddleMan")
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hostname_entry_table() {
        let cases: [(&str, &str, &str, bool, bool); 10] = [
            ("example.com", "example.com", "443", false, false),
            ("example.com:8443", "example.com", "8443", false, false),
            ("example.com:0", "example.com", "0", true, false),
            ("*.example.com", "*.example.com", "443", false, false),
            ("*.example.com:0", "*.example.com", "0", true, false),
            ("*.example.com:8443", "*.example.com", "8443", false, false),
            ("*", "*", "443", false, false),
            ("*:0", "*", "0", true, false),
            (":443", "", "", false, true),
            ("example.com:99999", "", "", false, true),
        ];

        for (input, domain, port, all_port, want_err) in cases {
            let result = parse_hostname_entry(input);
            if want_err {
                assert!(result.is_err(), "expected error for {input:?}");
                continue;
            }
            let entry = result.expect(input);
            assert_eq!(entry.domain, domain, "domain for {input:?}");
            assert_eq!(entry.port, port, "port for {input:?}");
            assert_eq!(entry.all_port, all_port, "all_port for {input:?}");
        }
    }

    #[test]
    fn match_domain_table() {
        let cases: [(&str, &str, bool); 18] = [
            ("example.com", "example.com", true),
            ("example.com", "Example.COM", true),
            ("example.com", "foo.example.com", false),
            ("*.example.com", "foo.example.com", true),
            ("*.example.com", "bar.example.com", true),
            ("*.example.com", "example.com", false),
            ("*.example.com", "foo.bar.example.com", true),
            ("*", "anything.com", true),
            ("*", "foo.bar.baz", true),
            ("api.example.com", "api.example.com", true),
            ("api.example.com", "other.example.com", false),
            ("api-?.example.com", "api-1.example.com", true),
            ("api-?.example.com", "api-a.example.com", true),
            ("api-?.example.com", "api-ab.example.com", false),
            ("[ab].example.com", "a.example.com", true),
            ("[ab].example.com", "b.example.com", true),
            ("[ab].example.com", "c.example.com", false),
            ("api-[0-9].example.com", "api-5.example.com", true),
        ];

        for (pattern, name, want) in cases {
            assert_eq!(match_domain(pattern, name), want, "{pattern} vs {name}");
        }
        assert!(!match_domain("api-[0-9].example.com", "api-a.example.com"));
    }

    #[test]
    fn hostname_filter_allow_table() {
        let cases: [(&str, &str, &str, bool); 18] = [
            ("", "anything.com", "443", false),
            ("", "anything.com", "8443", false),
            ("example.com", "example.com", "443", true),
            ("example.com", "example.com", "8443", false),
            ("example.com", "other.com", "443", false),
            ("example.com:8443", "example.com", "8443", true),
            ("example.com:8443", "example.com", "443", false),
            ("example.com:0", "example.com", "443", true),
            ("example.com:0", "example.com", "8443", true),
            ("example.com:0", "other.com", "443", false),
            ("*.example.com", "foo.example.com", "443", true),
            ("*.example.com", "example.com", "443", false),
            ("*.example.com", "a.b.example.com", "443", true),
            ("example.com, *.test.com", "example.com", "443", true),
            ("example.com, *.test.com", "foo.test.com", "443", true),
            ("example.com, *.test.com", "other.com", "443", false),
            ("*", "anything.com", "443", true),
            ("*", "anything.com", "8443", false),
        ];

        for (hostname, server_name, port, want) in cases {
            let filter = HostnameFilter::new(hostname);
            assert_eq!(
                filter.allow(server_name, port),
                want,
                "hostname={hostname:?} server={server_name} port={port}"
            );
        }
        assert!(HostnameFilter::new("*:0").allow("anything.com", "8443"));
    }
}
