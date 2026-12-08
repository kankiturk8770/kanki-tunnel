//! TLS between the controller and its clients (agents, the panel). The controller keeps one certificate
//! (its own, or a self-signed one made once and kept, so its fingerprint stays the same) and every client
//! pins the SHA-256 of that certificate: no CA, no trust on first use, the pin comes with the join command.
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub type Res<T> = Result<T, String>;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SHA-256 of a certificate (DER), lowercase hex: the pin
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    hex::encode(Sha256::digest(cert.as_ref()))
}

/// A pin as written: 64 hex digits (colons allowed, any case)
pub fn clean_pin(pin: &str) -> Res<String> {
    let p: String = pin
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if p.len() == 64 && p.bytes().all(|c| c.is_ascii_hexdigit()) {
        Ok(p)
    } else {
        Err("a pin is the SHA-256 of the controller's certificate: 64 hex digits".into())
    }
}

fn pem_blocks(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    crate::tunnel::link::pem_blocks(data)
}

/// The certificate chain and key in `cert` / `key`; when neither file exists a self-signed pair for
/// `names` is made and written there (0600), so the fingerprint stays the same across restarts.
pub fn load_or_make(
    cert: &str,
    key: &str,
    names: &[String],
) -> Res<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let have = (
        std::path::Path::new(cert).exists(),
        std::path::Path::new(key).exists(),
    );
    match have {
        (false, false) => {
            let ck = rcgen::generate_simple_self_signed(names.to_vec())
                .map_err(|e| format!("making a certificate: {}", e))?;
            crate::util::write_private(cert, &ck.cert.pem())
                .map_err(|e| format!("{}: {}", cert, e))?;
            crate::util::write_private(key, &ck.key_pair.serialize_pem())
                .map_err(|e| format!("{}: {}", key, e))?;
        }
        (true, true) => {}
        _ => {
            return Err(format!(
                "only one of {} and {} exists: both or neither",
                cert, key
            ))
        }
    }
    let c = std::fs::read(cert).map_err(|e| format!("{}: {}", cert, e))?;
    let k = std::fs::read(key).map_err(|e| format!("{}: {}", key, e))?;
    let certs: Vec<CertificateDer<'static>> = pem_blocks(&c)
        .into_iter()
        .filter(|(l, _)| l == "CERTIFICATE")
        .map(|(_, d)| CertificateDer::from(d))
        .collect();
    if certs.is_empty() {
        return Err(format!("no certificate in {}", cert));
    }
    let key = crate::tunnel::link::pem_key(&k)
        .ok_or_else(|| format!("no private key (PKCS#8, EC or RSA) in {}", key))?;
    Ok((certs, key))
}

/// The controller's TLS settings (TLS 1.2 and 1.3, HTTP/1.1 and HTTP/2)
pub fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Res<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Accepts exactly the certificate whose SHA-256 is the pin (the name is not checked: the controller is
/// often reached by IP); the handshake signatures are still verified with the certificate's key.
#[derive(Debug)]
pub struct Pinned {
    pin: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = Sha256::digest(end_entity.as_ref());
        let want = hex::decode(&self.pin).unwrap_or_default();
        // constant time: the pin is not a secret, but nothing is lost by it
        if want.len() == got.len()
            && want
                .iter()
                .zip(got.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
        {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the controller's certificate does not match the pin".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS settings of a client that pins the controller's certificate
pub fn client_config(pin: &str) -> Res<rustls::ClientConfig> {
    let p = provider();
    let v = Pinned {
        pin: clean_pin(pin)?,
        provider: p.clone(),
    };
    Ok(rustls::ClientConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(v))
        .with_no_client_auth())
}

/// An HTTP client to the controller: pinned TLS, time limits on everything
pub fn http_client(pin: &str, timeout: std::time::Duration) -> Res<reqwest::Client> {
    reqwest::Client::builder()
        .use_preconfigured_tls(client_config(pin)?)
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_read_strictly() {
        let fp = "AB:".repeat(31) + "AB";
        assert_eq!(clean_pin(&fp).map(|p| p.len()), Ok(64));
        assert!(clean_pin("abc").is_err());
        assert!(clean_pin(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn a_self_signed_certificate_is_kept() {
        let dir = std::env::temp_dir().join(format!("kt-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let (c, k) = (
            dir.join("c.pem").to_string_lossy().to_string(),
            dir.join("k.pem").to_string_lossy().to_string(),
        );
        let (a, _) = load_or_make(&c, &k, &["kt.test".into()]).expect("made");
        let (b, _) = load_or_make(&c, &k, &["other".into()]).expect("kept");
        assert_eq!(fingerprint(&a[0]), fingerprint(&b[0]));
        std::fs::remove_file(&k).expect("rm key");
        assert!(load_or_make(&c, &k, &["kt.test".into()]).is_err());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
