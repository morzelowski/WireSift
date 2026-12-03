//! Verified TLS for a capture's configured HTTPS origin.

use std::fmt::{self, Write as _};
use std::fs::{File, metadata};
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use ring::digest::{SHA256, digest};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::Resumption;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use tokio_rustls::rustls::{
    CertificateError, CipherSuite, ClientConfig, Error as RustlsError, NoKeyLog, ProtocolVersion,
    RootCertStore, ServerConfig, crypto,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::parse_x509_certificate;

const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TlsMetadata {
    pub(crate) protocol: String,
    pub(crate) cipher: String,
    pub(crate) peer_sha256: String,
    pub(crate) not_after_ns: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConfigError {
    InvalidName,
    InvalidCa,
    UnavailableRoots,
    InvalidProtocolConfig,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidName => "The HTTPS origin identity is invalid.",
            Self::InvalidCa => "Unable to load the PEM trust anchor.",
            Self::UnavailableRoots => "No usable TLS trust anchors are available.",
            Self::InvalidProtocolConfig => "Unable to configure the TLS protocol.",
        })
    }
}

impl std::error::Error for ConfigError {}

pub(crate) fn origin_certificate_failure(error: &io::Error) -> Option<&'static str> {
    let rustls_error = error.get_ref()?.downcast_ref::<RustlsError>()?;
    let certificate = match rustls_error {
        RustlsError::InvalidCertificate(certificate) => certificate,
        RustlsError::NoCertificatesPresented => return Some("certificate_missing"),
        _ => return None,
    };
    Some(match certificate {
        CertificateError::UnknownIssuer => "certificate_unknown_issuer",
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            "certificate_expired"
        }
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            "certificate_name_mismatch"
        }
        CertificateError::Revoked => "certificate_revoked",
        _ => "certificate_invalid",
    })
}

#[derive(Clone)]
pub(crate) struct Client {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

#[derive(Clone)]
pub(crate) struct ClientFactory {
    connector: TlsConnector,
}

impl ClientFactory {
    pub(crate) fn load(ca_file: Option<&Path>) -> Result<Self, ConfigError> {
        let mut roots = RootCertStore::empty();
        if let Some(path) = ca_file {
            add_pem_roots(&mut roots, path)?;
        }
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if roots.is_empty() {
            return Err(ConfigError::UnavailableRoots);
        }

        let provider = Arc::new(crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ConfigError::InvalidProtocolConfig)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.key_log = Arc::new(NoKeyLog);
        // Each recorded connection describes the certificate presented on that connection.
        config.resumption = Resumption::disabled();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    pub(crate) fn for_host(&self, host: &str) -> Result<Client, ConfigError> {
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| ConfigError::InvalidName)?;
        Ok(Client {
            connector: self.connector.clone(),
            server_name,
        })
    }
}

impl Client {
    pub(crate) fn load(host: &str, ca_file: Option<&Path>) -> Result<Self, ConfigError> {
        ClientFactory::load(ca_file)?.for_host(host)
    }

    pub(crate) async fn connect<S>(&self, stream: S) -> io::Result<(TlsStream<S>, TlsMetadata)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let stream = self
            .connector
            .connect(self.server_name.clone(), stream)
            .await?;
        let (_, connection) = stream.get_ref();
        let protocol = match connection.protocol_version() {
            Some(ProtocolVersion::TLSv1_2) => "TLSv1.2",
            Some(ProtocolVersion::TLSv1_3) => "TLSv1.3",
            _ => return Err(unavailable_metadata()),
        };
        let cipher = connection
            .negotiated_cipher_suite()
            .ok_or_else(unavailable_metadata)?;
        let peer = connection
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or_else(unavailable_metadata)?;
        let metadata = TlsMetadata {
            protocol: protocol.to_owned(),
            cipher: cipher_name(cipher.suite()),
            peer_sha256: sha256_hex(peer.as_ref()),
            not_after_ns: certificate_expiry_ns(peer.as_ref()),
        };
        Ok((stream, metadata))
    }
}

pub(crate) fn server_acceptor(
    certificates: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
) -> Result<TlsAcceptor, ConfigError> {
    let provider = Arc::new(crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ConfigError::InvalidProtocolConfig)?
        .with_no_client_auth()
        .with_single_cert(
            certificates,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .map_err(|_| ConfigError::InvalidProtocolConfig)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn add_pem_roots(roots: &mut RootCertStore, path: &Path) -> Result<(), ConfigError> {
    let file_metadata = metadata(path).map_err(|_| ConfigError::InvalidCa)?;
    if !file_metadata.is_file() || file_metadata.len() > MAX_CA_FILE_BYTES {
        return Err(ConfigError::InvalidCa);
    }

    let mut pem = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_CA_FILE_BYTES + 1).read_to_end(&mut pem))
        .map_err(|_| ConfigError::InvalidCa)?;
    if pem.len() as u64 > MAX_CA_FILE_BYTES {
        return Err(ConfigError::InvalidCa);
    }

    let before = roots.len();
    for certificate in CertificateDer::pem_slice_iter(&pem) {
        roots
            .add(certificate.map_err(|_| ConfigError::InvalidCa)?)
            .map_err(|_| ConfigError::InvalidCa)?;
    }
    if roots.len() == before {
        return Err(ConfigError::InvalidCa);
    }
    Ok(())
}

fn unavailable_metadata() -> io::Error {
    io::Error::other("Verified origin TLS metadata is unavailable.")
}

fn cipher_name(suite: CipherSuite) -> String {
    // Keep the names stored by the Python/OpenSSL capture engine.
    match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => "ECDHE-ECDSA-AES128-GCM-SHA256",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => "ECDHE-ECDSA-AES256-GCM-SHA384",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "ECDHE-ECDSA-CHACHA20-POLY1305"
        }
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => "ECDHE-RSA-AES128-GCM-SHA256",
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => "ECDHE-RSA-AES256-GCM-SHA384",
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => "ECDHE-RSA-CHACHA20-POLY1305",
        _ => return format!("{suite:?}"),
    }
    .to_owned()
}

fn sha256_hex(der: &[u8]) -> String {
    let hash = digest(&SHA256, der);
    let mut encoded = String::with_capacity(hash.as_ref().len() * 2);
    for byte in hash.as_ref() {
        write!(&mut encoded, "{byte:02x}").expect("writing to String is infallible");
    }
    encoded
}

fn certificate_expiry_ns(der: &[u8]) -> Option<i64> {
    let (_, certificate) = parse_x509_certificate(der).ok()?;
    certificate
        .validity()
        .not_after
        .timestamp()
        .checked_mul(1_000_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_origin_certificate_errors_use_verification_taxonomy() {
        let issuer = io::Error::other(RustlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ));
        assert_eq!(
            origin_certificate_failure(&issuer),
            Some("certificate_unknown_issuer")
        );
        let expired = io::Error::other(RustlsError::InvalidCertificate(CertificateError::Expired));
        assert_eq!(
            origin_certificate_failure(&expired),
            Some("certificate_expired")
        );
        let disconnected = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(origin_certificate_failure(&disconnected), None);
    }
}
