// Released under the MIT License.
// Copyright, 2026, by Samuel Williams.

//! A server's certificate and key made from the seed, and the configurations of the peers that use or trust them.

use crate::random::Random;
use base_endpoint::tls::{
    Acceptor, Certificate, Configuration, Connector, Identity, KeyFormat, PrivateKey, TrustStore,
};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::TLS13;
use std::sync::Arc;

/// The name the server's certificate is for, which clients connect to.
pub const SERVER_NAME: &str = "localhost";

/// An Ed25519 private key in PKCS#8 version 1 ([RFC 8410 §7](https://www.rfc-editor.org/rfc/rfc8410.html#section-7)), but for the 32 bytes of the key itself, which follow.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// A server's self-signed certificate for [`SERVER_NAME`] and its private key, made from a seed: an Ed25519 key, whose signatures, unlike ECDSA's, are of one size and depend only on what they sign, and a certificate whose serial number rcgen takes from the key and whose validity it fixes. So a seed gives the same certificate, and every handshake under it the same sizes.
#[derive(Debug)]
pub struct Credentials {
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl Credentials {
    /// The credentials of `random`'s next 32 bytes.
    pub fn new(random: &mut Random) -> Self {
        let mut der = ED25519_PKCS8_PREFIX.to_vec();
        der.resize(ED25519_PKCS8_PREFIX.len() + 32, 0);
        base_quic::wire::RandomSource::fill(random, &mut der[ED25519_PKCS8_PREFIX.len()..]);
        let key = PrivatePkcs8KeyDer::from(der);
        let pair = rcgen::KeyPair::try_from(&key)
            .expect("32 bytes after the prefix are an Ed25519 key, whatever they are");
        let certificate = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()])
            .expect("the server name is a DNS name")
            .self_signed(&pair)
            .expect("an Ed25519 key signs a certificate");
        Self {
            certificate: certificate.der().clone(),
            key,
        }
    }

    /// A base-endpoint client that trusts the certificate, for base-quic's clients.
    pub fn connector(&self) -> Connector {
        let trust_store = TrustStore::new(vec![self.base_certificate()])
            .expect("the certificate rcgen made parses");
        Connector::new(&Configuration::new().with_trust_store(trust_store))
            .expect("rustls over aws-lc-rs builds a client that trusts an Ed25519 certificate")
    }

    /// A base-endpoint server with the certificate and key, for base-quic's servers.
    pub fn acceptor(&self) -> Acceptor {
        let key = PrivateKey::from_der(KeyFormat::Pkcs8, self.key.secret_pkcs8_der());
        let identity = Identity::new(vec![self.base_certificate()], key)
            .expect("the certificate and key rcgen made parse");
        Acceptor::new(&Configuration::new().with_identity(identity))
            .expect("rustls over aws-lc-rs builds a server with an Ed25519 key")
    }

    fn base_certificate(&self) -> Certificate {
        Certificate::from_der(&self.certificate[..])
    }

    /// A quinn server with the certificate and key.
    pub fn quinn_server(&self) -> quinn_proto::ServerConfig {
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .expect("aws-lc-rs supports TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![self.certificate.clone()],
                PrivateKeyDer::from(self.key.clone_key()),
            )
            .expect("rustls over aws-lc-rs takes an Ed25519 key");
        let crypto = QuicServerConfig::try_from(config).expect("a TLS 1.3 server runs QUIC");
        quinn_proto::ServerConfig::with_crypto(Arc::new(crypto))
    }

    /// A quinn client that trusts the certificate.
    pub fn quinn_client(&self) -> quinn_proto::ClientConfig {
        let mut roots = RootCertStore::empty();
        roots
            .add(self.certificate.clone())
            .expect("the certificate rcgen made parses");
        let config = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])
            .expect("aws-lc-rs supports TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let crypto = QuicClientConfig::try_from(config).expect("a TLS 1.3 client runs QUIC");
        quinn_proto::ClientConfig::new(Arc::new(crypto))
    }
}

/// rustls over aws-lc-rs, which quinn's peers use, as base-endpoint's do.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}
