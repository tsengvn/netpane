use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use flow_store::arena::create_private_dir;
use moka::future::Cache;
use proxy_domain::CaCertStatus;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    SanType, SerialNumber,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::server::{
    ClientHello, ResolvesServerCert, ServerSessionMemoryCache, StoresServerSessions,
};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    AlertDescription, ClientConfig, DigitallySignedStruct, KeyLog, RootCertStore, ServerConfig,
    SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use time::{Duration as TimeDuration, OffsetDateTime};

pub const ROOT_CA_PEM_FILENAME: &str = "netpane-root-ca.pem";
pub const ROOT_CA_KEY_FILENAME: &str = "netpane-root-ca-key.pem";
pub const ROOT_CA_DER_FILENAME: &str = "netpane-root-ca.der";
pub const ROOT_CA_SUBJECT_CN: &str = "Netpane Root CA";
pub const LEAF_CERT_CACHE_CAPACITY: u64 = 4_096;
const TLS_SESSION_CACHE_CAPACITY: usize = 1_024;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate generation error: {0}")]
    CertGeneration(String),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Return the `ring` crypto provider (used instead of `aws-lc-rs` for full GNU/MSVC/macOS portability).
#[must_use]
#[allow(deprecated)]
pub fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Ensure `rustls` uses the `ring` crypto provider (never `aws-lc-rs`, for full GNU/MSVC/macOS portability).
pub fn ensure_crypto_provider() {
    let _ = ring_crypto_provider().install_default();
}

/// Normalize a hostname or IP literal for certificate SANs and cache keys.
#[must_use]
pub fn normalize_cert_host(host: &str) -> String {
    let trimmed = host.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    stripped.trim_end_matches('.').to_ascii_lowercase()
}

/// Compute lowercase hex SHA-256 fingerprint of DER-encoded certificate bytes.
#[must_use]
pub fn sha256_fingerprint_hex(der_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(der_bytes);
    hex::encode(hasher.finalize())
}

/// Thread-safe NSS `SSLKEYLOGFILE` writer attached to both downstream and upstream TLS configs.
pub struct FileKeyLog {
    file: Mutex<File>,
}

impl fmt::Debug for FileKeyLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKeyLog").finish_non_exhaustive()
    }
}

impl FileKeyLog {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts.open(path)?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }
}

impl KeyLog for FileKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let line = format!(
            "{label} {} {}\n",
            hex::encode(client_random),
            hex::encode(secret)
        );
        let mut guard = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = guard.write_all(line.as_bytes());
        let _ = guard.flush();
    }

    fn will_log(&self, _label: &str) -> bool {
        true
    }
}

/// Pre-built per-origin leaf certificate and reusable downstream `ServerConfig`s (H1 & H2+H1)
/// sharing the `CertificateAuthority`'s TLS session resumption cache.
pub struct CachedLeafBundle {
    pub certified_key: Arc<CertifiedKey>,
    pub server_config_h1: Arc<ServerConfig>,
    pub server_config_h2: Arc<ServerConfig>,
}

impl fmt::Debug for CachedLeafBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedLeafBundle").finish_non_exhaustive()
    }
}

/// Local ECDSA P-256 Root CA with a single pre-generated ephemeral session leaf keypair,
/// unique per-certificate RFC 5280 serial numbers, cached OS trust status, and a 4,096-entry
/// `moka` singleflight cache of pre-built `ServerConfig`s.
pub struct CertificateAuthority {
    ca_dir: PathBuf,
    cert_pem_path: PathBuf,
    cert_der_path: PathBuf,
    cert_pem: String,
    ca_der: CertificateDer<'static>,
    subject_cn: String,
    fingerprint_sha256: String,
    not_after_unix: i64,
    ca_cert: Certificate,
    ca_key_pair: KeyPair,
    leaf_key_pair: KeyPair,
    leaf_signing_key: Arc<dyn SigningKey>,
    session_nonce: [u8; 16],
    serial_counter: AtomicU64,
    session_storage: Arc<dyn StoresServerSessions + Send + Sync>,
    key_log: Option<Arc<dyn KeyLog>>,
    cached_trust: Mutex<(bool, String)>,
    leaf_cache: Cache<String, Arc<CachedLeafBundle>>,
}

impl fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("ca_dir", &self.ca_dir)
            .field("subject_cn", &self.subject_cn)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("not_after_unix", &self.not_after_unix)
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Load an existing Root CA from `ca_dir` or generate & persist a new ECDSA P-256 Root CA.
    pub fn load_or_generate(ca_dir: &Path) -> Result<Self, TlsError> {
        Self::load_or_generate_with_keylog(ca_dir, None)
    }

    /// Load or generate a Root CA and attach an optional `SSLKEYLOGFILE` logger to cached
    /// downstream `ServerConfig`s.
    pub fn load_or_generate_with_keylog(
        ca_dir: &Path,
        key_log: Option<Arc<dyn KeyLog>>,
    ) -> Result<Self, TlsError> {
        ensure_crypto_provider();
        create_private_dir(ca_dir)?;

        let cert_pem_path = ca_dir.join(ROOT_CA_PEM_FILENAME);
        let cert_key_path = ca_dir.join(ROOT_CA_KEY_FILENAME);
        let cert_der_path = ca_dir.join(ROOT_CA_DER_FILENAME);

        let (cert_pem, ca_der, subject_cn, not_after_unix, ca_cert, ca_key_pair) =
            if cert_pem_path.exists() && cert_key_path.exists() {
                let cert_pem = fs::read_to_string(&cert_pem_path)?;
                let key_pem = fs::read_to_string(&cert_key_path)?;
                let ca_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| {
                    TlsError::CertGeneration(format!("failed to parse Root CA PEM: {e}"))
                })?;
                let ca_key_pair = KeyPair::from_pem(&key_pem).map_err(|e| {
                    TlsError::CertGeneration(format!("failed to parse Root CA private key: {e}"))
                })?;
                let params = CertificateParams::from_ca_cert_pem(&cert_pem).map_err(|e| {
                    TlsError::CertGeneration(format!("failed to parse Root CA parameters: {e}"))
                })?;
                let subject_cn = extract_cn_from_dn(&params.distinguished_name)
                    .unwrap_or_else(|| ROOT_CA_SUBJECT_CN.to_string());
                let not_after_unix = params.not_after.unix_timestamp();
                let ca_cert = params.self_signed(&ca_key_pair).map_err(|e| {
                    TlsError::CertGeneration(format!("failed to reconstruct Root CA issuer: {e}"))
                })?;

                // Only write companion DER file when missing or out of sync with the PEM.
                let needs_der_write =
                    fs::read(&cert_der_path).ok().as_deref() != Some(ca_der.as_ref());
                if needs_der_write {
                    write_file_bytes(&cert_der_path, ca_der.as_ref(), false)?;
                }
                (
                    cert_pem,
                    ca_der,
                    subject_cn,
                    not_after_unix,
                    ca_cert,
                    ca_key_pair,
                )
            } else {
                let ca_key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
                    TlsError::CertGeneration(format!("failed to generate Root CA keypair: {e}"))
                })?;
                let mut params = CertificateParams::default();
                let mut dn = DistinguishedName::new();
                dn.push(DnType::CommonName, ROOT_CA_SUBJECT_CN);
                dn.push(DnType::OrganizationName, "Netpane Local Proxy");
                params.distinguished_name = dn;
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

                let now = OffsetDateTime::now_utc();
                params.not_before = now - TimeDuration::hours(24);
                params.not_after = now + TimeDuration::days(3650);
                let not_after_unix = params.not_after.unix_timestamp();

                let ca_cert = params.self_signed(&ca_key_pair).map_err(|e| {
                    TlsError::CertGeneration(format!("failed to self-sign Root CA: {e}"))
                })?;
                let cert_pem = ca_cert.pem();
                let key_pem = ca_key_pair.serialize_pem();
                let ca_der = ca_cert.der().clone();

                write_file_bytes(&cert_pem_path, cert_pem.as_bytes(), false)?;
                write_file_bytes(&cert_key_path, key_pem.as_bytes(), true)?;
                write_file_bytes(&cert_der_path, ca_der.as_ref(), false)?;

                (
                    cert_pem,
                    ca_der,
                    ROOT_CA_SUBJECT_CN.to_string(),
                    not_after_unix,
                    ca_cert,
                    ca_key_pair,
                )
            };

        let fingerprint_sha256 = sha256_fingerprint_hex(ca_der.as_ref());

        // Single ephemeral ECDSA P-256 leaf keypair reused for all leaf certs minted in this session.
        let leaf_key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
            TlsError::CertGeneration(format!("failed to generate ephemeral leaf keypair: {e}"))
        })?;
        let leaf_key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_pair.serialize_der()));
        let leaf_signing_key =
            rustls::crypto::ring::sign::any_ecdsa_type(&leaf_key_der).map_err(|e| {
                TlsError::CertGeneration(format!("failed to build ring ECDSA signing key: {e}"))
            })?;

        let mut session_nonce = [0u8; 16];
        getrandom::fill(&mut session_nonce)
            .map_err(|e| TlsError::CertGeneration(format!("failed to sample serial nonce: {e}")))?;

        let initial_trust = query_os_trust(ca_der.as_ref(), &cert_pem_path, &fingerprint_sha256);

        let leaf_cache = Cache::builder()
            .max_capacity(LEAF_CERT_CACHE_CAPACITY)
            .build();

        Ok(Self {
            ca_dir: ca_dir.to_path_buf(),
            cert_pem_path,
            cert_der_path,
            cert_pem,
            ca_der,
            subject_cn,
            fingerprint_sha256,
            not_after_unix,
            ca_cert,
            ca_key_pair,
            leaf_key_pair,
            leaf_signing_key,
            session_nonce,
            serial_counter: AtomicU64::new(1),
            session_storage: ServerSessionMemoryCache::new(TLS_SESSION_CACHE_CAPACITY),
            key_log,
            cached_trust: Mutex::new(initial_trust),
            leaf_cache,
        })
    }

    #[must_use]
    pub fn ca_dir(&self) -> &Path {
        &self.ca_dir
    }

    #[must_use]
    pub fn cert_pem_path(&self) -> &Path {
        &self.cert_pem_path
    }

    #[must_use]
    pub fn cert_der_path(&self) -> &Path {
        &self.cert_der_path
    }

    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        self.ca_der.as_ref()
    }

    #[must_use]
    pub fn subject_cn(&self) -> &str {
        &self.subject_cn
    }

    #[must_use]
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    #[must_use]
    pub fn not_after_unix(&self) -> i64 {
        self.not_after_unix
    }

    /// Re-query the OS trust store and update the cached trust result (called after cert install).
    pub fn refresh_trust_status(&self) -> (bool, String) {
        let fresh = query_os_trust(
            self.ca_der.as_ref(),
            &self.cert_pem_path,
            &self.fingerprint_sha256,
        );
        let mut guard = self
            .cached_trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = fresh.clone();
        fresh
    }

    /// Build a `CaCertStatus` snapshot using the cached OS trust state (no per-poll OS syscall/spawn).
    #[must_use]
    pub fn status(&self, unknown_ca_hosts: Vec<String>) -> CaCertStatus {
        let (trusted_in_os, trust_detail) = self
            .cached_trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        CaCertStatus {
            exists: self.cert_pem_path.exists() && self.cert_der_path.exists(),
            cert_pem_path: self.cert_pem_path.to_string_lossy().into_owned(),
            cert_der_path: self.cert_der_path.to_string_lossy().into_owned(),
            subject_cn: self.subject_cn.clone(),
            fingerprint_sha256: self.fingerprint_sha256.clone(),
            not_after_unix: self.not_after_unix,
            trusted_in_os,
            trust_detail,
            unknown_ca_hosts,
        }
    }

    /// Export the Root CA PEM certificate to an arbitrary destination path.
    pub fn export_pem(&self, out_path: &Path) -> std::io::Result<()> {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        write_file_bytes(out_path, self.cert_pem.as_bytes(), false)
    }

    /// Generate a fresh ephemeral leaf certificate (24-hour validity, unique serial, `ServerAuth`)
    /// signed by this Root CA for real OS Keychain trust verification (`SecTrustEvaluateWithError`).
    /// Returns `(leaf_der, root_ca_der)`.
    pub fn generate_ephemeral_verify_cert_der(
        &self,
        host: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), TlsError> {
        let normalized = {
            let candidate = normalize_cert_host(host);
            if candidate.is_empty() {
                "verify.netpane.local".to_string()
            } else {
                candidate
            }
        };

        let mut params = CertificateParams::default();
        params.serial_number = Some(self.next_unique_serial(&normalized, Some("verify")));

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized.clone());
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::hours(1);
        params.not_after = now + TimeDuration::hours(23);
        params.subject_alt_names = vec![host_to_san(&normalized)?];

        let leaf_cert = params
            .signed_by(&self.leaf_key_pair, &self.ca_cert, &self.ca_key_pair)
            .map_err(|e| {
                TlsError::CertGeneration(format!(
                    "failed to sign ephemeral verify cert for '{normalized}': {e}"
                ))
            })?;

        Ok((leaf_cert.der().to_vec(), self.ca_der.as_ref().to_vec()))
    }

    /// Mint or retrieve a cached leaf `CertifiedKey` for `host` with singleflight coalescing.
    pub async fn mint_leaf_certified_key(&self, host: &str) -> Result<Arc<CertifiedKey>, TlsError> {
        let bundle = self.get_or_mint_leaf_bundle(host, None).await?;
        Ok(Arc::clone(&bundle.certified_key))
    }

    /// Mint or retrieve a cached leaf certificate and pre-built H1 / H2+H1 `ServerConfig`s
    /// covering `primary_host` (and optional `extra_san` when `CONNECT` authority differs from SNI).
    pub async fn get_or_mint_leaf_bundle(
        &self,
        primary_host: &str,
        extra_san: Option<&str>,
    ) -> Result<Arc<CachedLeafBundle>, TlsError> {
        let primary = normalize_cert_host(primary_host);
        if primary.is_empty() {
            return Err(TlsError::CertGeneration(
                "cannot mint leaf certificate for empty host".to_string(),
            ));
        }

        let extra_normalized = extra_san
            .map(normalize_cert_host)
            .filter(|h| !h.is_empty() && h != &primary);

        let cache_key = match &extra_normalized {
            Some(extra) => format!("{primary}|{extra}"),
            None => primary.clone(),
        };

        self.leaf_cache
            .try_get_with(cache_key, async move {
                self.sign_leaf_bundle_uncached(&primary, extra_normalized.as_deref())
            })
            .await
            .map_err(|arc_err| TlsError::CertGeneration(arc_err.to_string()))
    }

    fn next_unique_serial(&self, primary_host: &str, extra_san: Option<&str>) -> SerialNumber {
        let seq = self.serial_counter.fetch_add(1, Ordering::Relaxed);
        let mut hasher = Sha256::new();
        hasher.update(self.fingerprint_sha256.as_bytes());
        hasher.update(b"|");
        hasher.update(primary_host.as_bytes());
        if let Some(extra) = extra_san {
            hasher.update(b"|");
            hasher.update(extra.as_bytes());
        }
        hasher.update(self.session_nonce);
        hasher.update(seq.to_be_bytes());
        let digest = hasher.finalize();

        // RFC 5280 §4.1.2.2: positive integer at most 20 octets (MSB = 0, guaranteed non-zero).
        let mut serial = [0u8; 20];
        serial.copy_from_slice(&digest[..20]);
        serial[0] &= 0x7f;
        serial[0] |= 0x01;
        SerialNumber::from_slice(&serial)
    }

    fn sign_leaf_bundle_uncached(
        &self,
        normalized_host: &str,
        extra_san: Option<&str>,
    ) -> Result<Arc<CachedLeafBundle>, TlsError> {
        let mut params = CertificateParams::default();
        params.serial_number = Some(self.next_unique_serial(normalized_host, extra_san));

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized_host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::hours(24);
        // 365 days from now (+1 day backdate = 366 days total <= 398-day Apple TLS limit)
        params.not_after = now + TimeDuration::days(365);

        let mut sans = Vec::with_capacity(2);
        sans.push(host_to_san(normalized_host)?);
        if let Some(extra) = extra_san
            && let Ok(extra_entry) = host_to_san(extra)
        {
            sans.push(extra_entry);
        }
        params.subject_alt_names = sans;

        let leaf_cert = params
            .signed_by(&self.leaf_key_pair, &self.ca_cert, &self.ca_key_pair)
            .map_err(|e| {
                TlsError::CertGeneration(format!(
                    "failed to sign leaf cert for '{normalized_host}': {e}"
                ))
            })?;

        let cert_chain = vec![leaf_cert.der().clone()];
        let certified_key = Arc::new(CertifiedKey::new(
            cert_chain,
            Arc::clone(&self.leaf_signing_key),
        ));

        let server_config_h1 = Arc::new(build_downstream_server_config_inner(
            Arc::clone(&certified_key),
            false,
            self.key_log.clone(),
            Some(Arc::clone(&self.session_storage)),
        )?);
        let server_config_h2 = Arc::new(build_downstream_server_config_inner(
            Arc::clone(&certified_key),
            true,
            self.key_log.clone(),
            Some(Arc::clone(&self.session_storage)),
        )?);

        Ok(Arc::new(CachedLeafBundle {
            certified_key,
            server_config_h1,
            server_config_h2,
        }))
    }
}

fn host_to_san(normalized_host: &str) -> Result<SanType, TlsError> {
    if let Ok(ip) = normalized_host.parse::<IpAddr>() {
        Ok(SanType::IpAddress(ip))
    } else {
        let ia5 = Ia5String::try_from(normalized_host.to_string()).map_err(|e| {
            TlsError::CertGeneration(format!("invalid DNS SAN hostname '{normalized_host}': {e}"))
        })?;
        Ok(SanType::DnsName(ia5))
    }
}

fn query_os_trust(ca_der: &[u8], cert_pem_path: &Path, fingerprint_sha256: &str) -> (bool, String) {
    let cert_store = os_sys::default_cert_store();
    match cert_store.is_ca_trusted(ca_der, cert_pem_path, fingerprint_sha256) {
        Ok((trusted, detail)) => (trusted, detail),
        Err(err) => (false, format!("Unable to verify OS trust store: {err}")),
    }
}

#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Build a downstream MITM `rustls::ServerConfig` for a single minted `CertifiedKey`.
pub fn build_downstream_server_config(
    certified_key: Arc<CertifiedKey>,
    enable_h2: bool,
    key_log: Option<Arc<dyn KeyLog>>,
) -> Result<ServerConfig, TlsError> {
    build_downstream_server_config_inner(certified_key, enable_h2, key_log, None)
}

fn build_downstream_server_config_inner(
    certified_key: Arc<CertifiedKey>,
    enable_h2: bool,
    key_log: Option<Arc<dyn KeyLog>>,
    session_storage: Option<Arc<dyn StoresServerSessions + Send + Sync>>,
) -> Result<ServerConfig, TlsError> {
    ensure_crypto_provider();
    let provider = Arc::new(ring_crypto_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(certified_key)));

    cfg.alpn_protocols = if enable_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };

    if let Some(storage) = session_storage {
        cfg.session_storage = storage;
    }

    if let Some(kl) = key_log {
        cfg.key_log = kl;
    }

    Ok(cfg)
}

/// Build an upstream `rustls::ClientConfig` offering ALPN `["h2", "http/1.1"]`.
pub fn build_upstream_tls_config(
    insecure_upstream: bool,
    key_log: Option<Arc<dyn KeyLog>>,
) -> Result<ClientConfig, TlsError> {
    build_upstream_tls_config_with_alpn(
        insecure_upstream,
        key_log,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
}

/// Build an upstream `rustls::ClientConfig` with an explicit ALPN protocol list.
pub fn build_upstream_tls_config_with_alpn(
    insecure_upstream: bool,
    key_log: Option<Arc<dyn KeyLog>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig, TlsError> {
    ensure_crypto_provider();
    let provider = Arc::new(ring_crypto_provider());
    let mut cfg = if insecure_upstream {
        let algos = provider.signature_verification_algorithms;
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureUpstreamVerifier { algos }))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    cfg.alpn_protocols = alpn_protocols;
    if let Some(kl) = key_log {
        cfg.key_log = kl;
    }
    Ok(cfg)
}

#[derive(Debug)]
struct InsecureUpstreamVerifier {
    algos: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureUpstreamVerifier {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algos)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algos.supported_schemes()
    }
}

/// Detect whether a downstream TLS accept error indicates the client rejected our local CA
/// (`unknown_ca`, `certificate_unknown`, `bad_certificate`, or equivalent alert).
#[must_use]
pub fn is_unknown_ca_tls_error(err: &std::io::Error) -> bool {
    if let Some(rustls_err) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        && matches!(
            rustls_err,
            rustls::Error::AlertReceived(
                AlertDescription::UnknownCA
                    | AlertDescription::CertificateUnknown
                    | AlertDescription::BadCertificate
            )
        )
    {
        return true;
    }

    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("unknownca")
        || lower.contains("unknown_ca")
        || lower.contains("unknown ca")
        || lower.contains("certificateunknown")
        || lower.contains("certificate_unknown")
        || lower.contains("certificate unknown")
        || lower.contains("badcertificate")
        || lower.contains("bad_certificate")
}

fn write_file_bytes(path: &Path, bytes: &[u8], private_key: bool) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    if private_key {
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private_key;

    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn extract_cn_from_dn(dn: &DistinguishedName) -> Option<String> {
    match dn.get(&DnType::CommonName)? {
        DnValue::Utf8String(s) => Some(s.clone()),
        DnValue::PrintableString(s) => Some(s.as_str().to_string()),
        DnValue::Ia5String(s) => Some(s.as_str().to_string()),
        DnValue::TeletexString(s) => Some(s.as_str().to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TLS_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_ca_dir(prefix: &str) -> Result<PathBuf, std::io::Error> {
        let seq = TLS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "netpane-tls-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn generates_reloads_root_ca_and_preserves_sha256_fingerprint()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_ca_dir("ca-reload")?;
        let ca1 = CertificateAuthority::load_or_generate(&dir)?;
        assert!(ca1.cert_pem_path().exists());
        assert!(ca1.cert_der_path().exists());
        assert_eq!(ca1.subject_cn(), ROOT_CA_SUBJECT_CN);
        assert_eq!(ca1.fingerprint_sha256().len(), 64);

        let der_on_disk = fs::read(ca1.cert_der_path())?;
        assert_eq!(
            sha256_fingerprint_hex(&der_on_disk),
            ca1.fingerprint_sha256()
        );

        // Reload from disk: fingerprint, DER, CN, and expiry must match identically
        let ca2 = CertificateAuthority::load_or_generate(&dir)?;
        assert_eq!(ca1.fingerprint_sha256(), ca2.fingerprint_sha256());
        assert_eq!(ca1.ca_der(), ca2.ca_der());
        assert_eq!(ca1.subject_cn(), ca2.subject_cn());
        assert_eq!(ca1.not_after_unix(), ca2.not_after_unix());

        let status = ca2.status(vec!["pinned.example.com".to_string()]);
        assert!(status.exists);
        assert_eq!(status.fingerprint_sha256, ca1.fingerprint_sha256());
        assert_eq!(status.unknown_ca_hosts, vec!["pinned.example.com"]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn singleflight_cache_returns_pointer_identical_certified_key_across_32_tasks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_ca_dir("singleflight")?;
        let ca = Arc::new(CertificateAuthority::load_or_generate(&dir)?);

        let mut handles = Vec::new();
        for _ in 0..32 {
            let ca_clone = Arc::clone(&ca);
            handles.push(tokio::spawn(async move {
                ca_clone
                    .get_or_mint_leaf_bundle("Concurrent.Example.COM", None)
                    .await
            }));
        }

        let mut bundles = Vec::with_capacity(32);
        for h in handles {
            let bundle = h.await??;
            bundles.push(bundle);
        }

        let first = &bundles[0];
        for bundle in &bundles[1..] {
            assert!(
                Arc::ptr_eq(&first.certified_key, &bundle.certified_key),
                "expected singleflight moka cache to return pointer-identical Arc<CertifiedKey>"
            );
            assert!(
                Arc::ptr_eq(&first.server_config_h1, &bundle.server_config_h1),
                "expected singleflight moka cache to return pointer-identical Arc<ServerConfig>"
            );
            assert!(
                Arc::ptr_eq(&first.server_config_h2, &bundle.server_config_h2),
                "expected singleflight moka cache to return pointer-identical H2 Arc<ServerConfig>"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn distinct_domains_receive_unique_x509_serial_numbers()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_ca_dir("unique-serials")?;
        let ca = CertificateAuthority::load_or_generate(&dir)?;

        let ck_a = ca.mint_leaf_certified_key("a.example.com").await?;
        let ck_b = ca.mint_leaf_certified_key("b.example.com").await?;

        let params_a = CertificateParams::from_ca_cert_der(&ck_a.cert[0])?;
        let params_b = CertificateParams::from_ca_cert_der(&ck_b.cert[0])?;

        let serial_a = params_a
            .serial_number
            .as_ref()
            .ok_or("missing serial on a.example.com leaf")?;
        let serial_b = params_b
            .serial_number
            .as_ref()
            .ok_or("missing serial on b.example.com leaf")?;

        assert_ne!(
            serial_a.to_bytes(),
            serial_b.to_bytes(),
            "different leaf certificates must never share the same X.509 serial number"
        );
        assert!(serial_a.to_bytes().len() <= 20);
        assert!(serial_b.to_bytes().len() <= 20);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn leaf_certs_support_dns_ipv4_ipv6_and_apple_398_day_validity_after_reload()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_ca_dir("leaf-sans")?;
        let ca_initial = CertificateAuthority::load_or_generate(&dir)?;
        let root_der = ca_initial.ca_der().to_vec();
        drop(ca_initial);

        // Reload from disk and mint leaf certs for DNS, IPv4, and IPv6
        let ca = CertificateAuthority::load_or_generate(&dir)?;
        let dns_ck = ca.mint_leaf_certified_key("api.local.test").await?;
        let v4_ck = ca.mint_leaf_certified_key("127.0.0.1").await?;
        let v6_ck = ca.mint_leaf_certified_key("[::1]").await?;

        // Verify leaf validity window <= 398 days (Apple TLS policy) and exact SANs via rcgen x509 parser!
        let expected_sans = [
            SanType::DnsName(Ia5String::try_from("api.local.test".to_string())?),
            SanType::IpAddress("127.0.0.1".parse()?),
            SanType::IpAddress("::1".parse()?),
        ];
        for (ck, expected_san) in [&dns_ck, &v4_ck, &v6_ck].into_iter().zip(expected_sans) {
            let leaf_der = &ck.cert[0];
            assert!(!leaf_der.is_empty());
            let parsed = CertificateParams::from_ca_cert_der(leaf_der)?;
            let validity_days = (parsed.not_after - parsed.not_before).whole_days();
            assert!(
                validity_days <= 398,
                "leaf cert validity {validity_days} days exceeds Apple 398-day maximum"
            );
            assert!(
                validity_days >= 365,
                "leaf cert validity {validity_days} days unexpectedly short"
            );
            assert!(
                parsed.subject_alt_names.contains(&expected_san),
                "expected SAN {expected_san:?} in {:?}",
                parsed.subject_alt_names
            );
        }

        // Verify real rustls TLS handshake succeeds for DNS, IPv4, and IPv6 using ONLY original root_der!
        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(root_der))?;
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        for (host, ck) in [
            ("api.local.test", dns_ck),
            ("127.0.0.1", v4_ck),
            ("::1", v6_ck),
        ] {
            let server_cfg = Arc::new(build_downstream_server_config(ck, false, None)?);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&client_cfg));
            let (client_io, server_io) = tokio::io::duplex(16 * 1024);

            let server_name = ServerName::try_from(host.to_string())?;
            let (client_res, server_res) = tokio::join!(
                connector.connect(server_name, client_io),
                acceptor.accept(server_io)
            );
            assert!(
                client_res.is_ok(),
                "TLS client verification failed for {host}: {:?}",
                client_res.err()
            );
            assert!(
                server_res.is_ok(),
                "TLS server accept failed for {host}: {:?}",
                server_res.err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn ephemeral_verify_cert_signed_by_root_ca_with_san() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = temp_ca_dir("verify-cert")?;
        let ca = CertificateAuthority::load_or_generate(&dir)?;

        let (leaf1, root1) = ca.generate_ephemeral_verify_cert_der("verify.netpane.local")?;
        let (leaf2, root2) = ca.generate_ephemeral_verify_cert_der("")?;
        assert_eq!(root1, ca.ca_der());
        assert_eq!(root2, ca.ca_der());

        let parsed1 = CertificateParams::from_ca_cert_der(&CertificateDer::from(leaf1.as_slice()))?;
        let parsed2 = CertificateParams::from_ca_cert_der(&CertificateDer::from(leaf2.as_slice()))?;
        let expected_san =
            SanType::DnsName(Ia5String::try_from("verify.netpane.local".to_string())?);
        assert!(parsed1.subject_alt_names.contains(&expected_san));
        assert!(parsed2.subject_alt_names.contains(&expected_san));

        let serial1 = parsed1.serial_number.as_ref().ok_or("missing serial1")?;
        let serial2 = parsed2.serial_number.as_ref().ok_or("missing serial2")?;
        assert_ne!(serial1.to_bytes(), serial2.to_bytes());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
