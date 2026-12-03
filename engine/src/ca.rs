//! The local proxy CA is kept outside projects and never sent to the desktop renderer.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
};
use ring::digest::{SHA256, digest};
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use x509_parser::parse_x509_certificate;

#[cfg(not(windows))]
use std::fs::DirBuilder;
#[cfg(windows)]
#[path = "ca_windows.rs"]
mod windows_acl;

const MAX_CERT_BYTES: u64 = 16 * 1024;
const MAX_KEY_BYTES: u64 = 16 * 1024;

pub(crate) struct LocalCa {
    issuer: Issuer<'static, KeyPair>,
    certificate: CertificateDer<'static>,
    public_path: PathBuf,
}

impl LocalCa {
    pub(crate) fn ensure(directory: &Path) -> io::Result<Self> {
        prepare_directory(directory)?;
        let public_path = directory.join("cert.pem");
        let key_path = directory.join("key.pem");
        let public_exists = public_path.exists();
        let key_exists = key_path.exists();
        if !key_exists && public_exists {
            return Err(invalid_ca("The local CA private key is missing"));
        }
        let key = if key_exists {
            let pem = read_regular(&key_path, MAX_KEY_BYTES, true)?;
            KeyPair::from_pem(
                std::str::from_utf8(&pem).map_err(|_| invalid_ca("Invalid local CA key"))?,
            )
            .map_err(|_| invalid_ca("Invalid local CA key"))?
        } else {
            KeyPair::generate().map_err(|_| invalid_ca("Unable to generate the local CA key"))?
        };
        if !public_exists {
            let certificate = root_certificate(&key)?;
            if !key_exists {
                create_file(&key_path, key.serialize_pem().as_bytes(), true)?;
            }
            if let Err(error) = create_file(&public_path, certificate.pem().as_bytes(), false) {
                if !key_exists {
                    let _ = fs::remove_file(&key_path);
                }
                return Err(error);
            }
        }
        Self::load(directory)
    }

    pub(crate) fn load(directory: &Path) -> io::Result<Self> {
        check_directory(directory)?;
        let public_path = directory.join("cert.pem");
        let key_path = directory.join("key.pem");
        let key_pem = read_regular(&key_path, MAX_KEY_BYTES, true)?;
        let key = KeyPair::from_pem(
            std::str::from_utf8(&key_pem).map_err(|_| invalid_ca("Invalid local CA key"))?,
        )
        .map_err(|_| invalid_ca("Invalid local CA key"))?;
        let pem = read_regular(&public_path, MAX_CERT_BYTES, false)?;
        let pem =
            std::str::from_utf8(&pem).map_err(|_| invalid_ca("Invalid local CA certificate"))?;
        let certificate = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| invalid_ca("Invalid local CA certificate"))?;
        let (_, parsed) = parse_x509_certificate(certificate.as_ref())
            .map_err(|_| invalid_ca("Invalid local CA certificate"))?;
        if parsed.public_key().raw != key.subject_public_key_info()
            || !parsed.validity().is_valid()
            || !parsed
                .basic_constraints()
                .ok()
                .flatten()
                .is_some_and(|constraint| constraint.value.ca)
        {
            return Err(invalid_ca("Local CA certificate and key do not match"));
        }
        let issuer = Issuer::from_ca_cert_pem(pem, key)
            .map_err(|_| invalid_ca("Invalid local CA certificate"))?;
        Ok(Self {
            issuer,
            certificate,
            public_path,
        })
    }

    pub(crate) fn public_path(&self) -> &Path {
        &self.public_path
    }

    pub(crate) fn fingerprint(&self) -> String {
        digest(&SHA256, self.certificate.as_ref())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub(crate) fn issue(&self, host: &str) -> io::Result<(Vec<CertificateDer<'static>>, Vec<u8>)> {
        let mut params = CertificateParams::new(vec![host.to_owned()])
            .map_err(|_| invalid_ca("Invalid inspected hostname"))?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(7);
        let key = KeyPair::generate().map_err(|_| invalid_ca("Unable to generate a TLS key"))?;
        let certificate = params
            .signed_by(&key, &self.issuer)
            .map_err(|_| invalid_ca("Unable to sign the inspected hostname"))?;
        Ok((
            vec![certificate.der().clone(), self.certificate.clone()],
            key.serialize_der(),
        ))
    }
}

fn root_certificate(key: &KeyPair) -> io::Result<rcgen::Certificate> {
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| invalid_ca("Unable to configure the local CA"))?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "WireSift Local Inspection CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params
        .key_usages
        .extend([KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]);
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(730);
    params
        .self_signed(key)
        .map_err(|_| invalid_ca("Unable to sign the local CA"))
}

fn prepare_directory(directory: &Path) -> io::Result<()> {
    if !directory.is_absolute() {
        return Err(invalid_ca("The local CA directory must be absolute"));
    }
    let parent = directory
        .parent()
        .ok_or_else(|| invalid_ca("Invalid local CA directory"))?;
    fs::create_dir_all(parent)?;
    #[cfg(windows)]
    {
        windows_acl::check_parent(parent)?;
        windows_acl::create_directory(directory)?;
    }
    #[cfg(not(windows))]
    if !directory.exists() {
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    check_directory(directory)
}

fn check_directory(directory: &Path) -> io::Result<()> {
    if !directory.is_absolute() {
        return Err(invalid_ca("The local CA directory must be absolute"));
    }
    let info = fs::symlink_metadata(directory)?;
    if !info.is_dir() || info.file_type().is_symlink() {
        return Err(invalid_ca("Invalid local CA directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if info.permissions().mode() & 0o077 != 0 {
            return Err(invalid_ca(
                "Local CA directory is accessible to other users",
            ));
        }
    }
    #[cfg(windows)]
    windows_acl::check_private(directory, true)?;
    Ok(())
}

fn read_regular(path: &Path, limit: u64, private: bool) -> io::Result<Vec<u8>> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() || info.file_type().is_symlink() || info.len() > limit {
        return Err(invalid_ca("Invalid local CA file"));
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        if info.permissions().mode() & 0o077 != 0 {
            return Err(invalid_ca(
                "Local CA private key is accessible to other users",
            ));
        }
    }
    #[cfg(windows)]
    if private {
        windows_acl::check_private(path, false)?;
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid_ca("Invalid local CA file"));
    }
    Ok(bytes)
}

fn create_file(path: &Path, contents: &[u8], private: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(windows)]
    let mut file = if private {
        windows_acl::create_private_file(path)?
    } else {
        options.open(path)?
    };
    #[cfg(not(windows))]
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

fn invalid_ca(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
