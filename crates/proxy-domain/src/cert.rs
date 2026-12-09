#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaCertStatus {
    pub exists: bool,
    pub cert_pem_path: String,
    pub cert_der_path: String,
    pub subject_cn: String,
    pub fingerprint_sha256: String,
    pub not_after_unix: i64,
    pub trusted_in_os: bool,
    pub trust_detail: String,
    #[serde(default)]
    pub unknown_ca_hosts: Vec<String>,
}
