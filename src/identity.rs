//! The signing certificate and its private key.

use anyhow::{anyhow, bail, Context, Result};
use apple_codesign::cryptography::InMemoryPrivateKey;
use apple_codesign::AppleCertificate;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use std::path::Path;
use x509_certificate::{CapturedX509Certificate, Sign};

pub struct Identity {
    pub key: InMemoryPrivateKey,
    pub cert: CapturedX509Certificate,
    /// Other certificates found in the .p12.
    pub chain: Vec<CapturedX509Certificate>,
}

impl Identity {
    /// Open a .p12. If it holds several identities, the one listed in
    /// `preferred` (the certificates of the profile) wins.
    pub fn load(path: &Path, password: &str, preferred: &[Vec<u8>]) -> Result<Self> {
        let data = std::fs::read(path).with_context(|| format!("Cannot open {}", path.display()))?;
        if data.starts_with(b"-----BEGIN") {
            bail!("The certificate file is in PEM format. A .p12 file that contains the private key is needed.");
        }
        let store = KeyStore::from_pkcs12(&data, password, Pkcs12ImportPolicy::Relaxed).map_err(|e| {
            anyhow!("Cannot open the .p12 certificate. The password is wrong, or the file is not a valid .p12 ({e}).")
        })?;
        let mut found = Vec::new();
        for (_, entry) in store.entries() {
            let KeyStoreEntry::PrivateKeyChain(entry) = entry else { continue };
            let key = InMemoryPrivateKey::from_pkcs8_der(entry.key().as_der())
                .map_err(|e| anyhow!("The private key in the .p12 is not supported: {e}"))?;
            let mut chain = entry
                .certs()
                .iter()
                .map(|c| {
                    CapturedX509Certificate::from_der(c.as_der())
                        .map_err(|e| anyhow!("Bad certificate in the .p12: {e}"))
                })
                .collect::<Result<Vec<_>>>()?;
            let public = key.public_key_data();
            if let Some(i) = chain.iter().position(|c| c.public_key_data() == public) {
                let cert = chain.remove(i);
                found.push(Self { key, cert, chain });
            }
        }
        if found.is_empty() {
            bail!("The .p12 has no certificate with a matching private key. Export the certificate together with its private key.");
        }
        let best = found
            .iter()
            .position(|id| preferred.iter().any(|p| p == id.cert.constructed_data()))
            .unwrap_or(0);
        Ok(found.swap_remove(best))
    }

    pub fn name(&self) -> String {
        self.cert.subject_common_name().unwrap_or_else(|| "(unnamed certificate)".into())
    }

    pub fn cert_is_apple(&self) -> bool {
        self.cert.chains_to_apple_root_ca()
    }
}
