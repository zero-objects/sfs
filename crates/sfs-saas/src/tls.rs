//! The crypto provider of TLS and QUIC.
//!
//! `aws-lc-rs`, for its key exchange: with a peer that has it too, a connection
//! agrees on its key with X25519MLKEM768, so traffic recorded today does not open
//! to a quantum computer later.  What is synced is sealed before it gets here;
//! this is about who talks to whom, and the account's tokens.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::{verify_tls13_signature_with_raw_key, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, PeerIncompatible, ServerConfig,
    SignatureScheme,
};
use zeroize::Zeroizing;

/// Makes `aws-lc-rs` the provider of the process.  One the application installed
/// before stays.
pub(crate) fn install_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// TLS between two replicas of one channel, for the side that connects and the
/// side that is connected to.
///
/// Both show the same Ed25519 key, the one of the channel's replica seed
/// (`ChannelKeys::replica_seed`), as a raw public key (RFC 7250), and sign the
/// handshake with it.  So each proves to the other that it holds the
/// container's root key, for this connection and no other one; whoever arranged
/// the connection or passes it on, the relay, cannot stand in between.
#[derive(Clone)]
pub(crate) struct ReplicaTls {
    pub(crate) client: Arc<ClientConfig>,
    pub(crate) server: Arc<ServerConfig>,
}

impl ReplicaTls {
    /// The configurations for `replica_seed`, with `alpn` as the only protocol.
    pub(crate) fn new(replica_seed: &[u8; 32], alpn: &[u8]) -> Result<ReplicaTls, Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = provider.key_provider.load_private_key(PrivatePkcs8KeyDer::from(pkcs8(replica_seed).to_vec()).into())?;
        let public = key.public_key().ok_or(Error::General("an Ed25519 key without its public half".into()))?;
        let public = CertificateDer::from(public.as_ref().to_vec());
        let same = Arc::new(SameKey { public: public.clone(), provider: Arc::clone(&provider) });
        let certified = Arc::new(CertifiedKey::new(vec![public], key));

        let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(same.clone())
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(Arc::clone(&certified))));
        client.alpn_protocols = vec![alpn.to_vec()];
        client.resumption = Resumption::disabled();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(same)
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(certified)));
        server.alpn_protocols = vec![alpn.to_vec()];
        server.send_tls13_tickets = 0;
        Ok(ReplicaTls { client: Arc::new(client), server: Arc::new(server) })
    }
}

/// `seed` as the PKCS#8 form of an Ed25519 key (RFC 8410).
fn pkcs8(seed: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    const HEAD: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    Zeroizing::new([&HEAD[..], seed].concat())
}

/// Accepts the one public key, as a raw key and with a signature of this
/// handshake.
#[derive(Debug)]
struct SameKey {
    /// The key as SubjectPublicKeyInfo; rustls passes a raw key where a
    /// certificate goes.
    public: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl SameKey {
    fn is(&self, shown: &CertificateDer<'_>) -> Result<(), Error> {
        // Both are public.
        if shown.as_ref() == self.public.as_ref() {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
        }
    }

    fn signed(&self, message: &[u8], shown: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        let key = SubjectPublicKeyInfoDer::from(shown.as_ref());
        verify_tls13_signature_with_raw_key(message, &key, dss, &self.provider.signature_verification_algorithms)
    }
}

/// Only TLS 1.3 is offered.
fn no_tls12() -> Result<HandshakeSignatureValid, Error> {
    Err(Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
}

impl ServerCertVerifier for SameKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.is(end_entity).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.signed(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for SameKey {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.is(end_entity).map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        no_tls12()
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.signed(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    /// A handshake over a pipe and one byte each way.
    async fn meet(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> std::io::Result<()> {
        let (a, b) = tokio::io::duplex(1 << 16);
        let name = ServerName::try_from("replica").unwrap();
        let connecting = async {
            let mut tls = TlsConnector::from(client).connect(name, a).await?;
            tls.write_all(&[7]).await?;
            tls.flush().await?;
            tls.read_u8().await
        };
        let accepting = async {
            let mut tls = TlsAcceptor::from(server).accept(b).await?;
            let byte = tls.read_u8().await?;
            tls.write_all(&[byte + 1]).await?;
            tls.flush().await?;
            // Until the other side is done.
            let _ = tls.read_u8().await;
            std::io::Result::Ok(())
        };
        let (got, accepted) = tokio::join!(connecting, accepting);
        accepted?;
        assert_eq!(got?, 8);
        Ok(())
    }

    /// Two replicas of one channel meet.  One with another seed does not, on
    /// either side, nor does a client without a key.
    #[tokio::test]
    async fn only_the_same_key_meets() {
        let tls = |seed: u8| ReplicaTls::new(&[seed; 32], b"t").unwrap();
        let (own, other) = (tls(1), tls(2));
        meet(Arc::clone(&own.client), Arc::clone(&tls(1).server)).await.unwrap();
        assert!(meet(Arc::clone(&other.client), Arc::clone(&own.server)).await.is_err(), "a client with another key");
        assert!(meet(Arc::clone(&own.client), Arc::clone(&other.server)).await.is_err(), "a server with another key");

        let same = SameKey {
            public: CertificateDer::from(Vec::new()),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        };
        // It takes any server key.
        #[derive(Debug)]
        struct Any(SameKey);
        impl ServerCertVerifier for Any {
            fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
                no_tls12()
            }
            fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
                self.0.signed(m, c, d)
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::ED25519]
            }
            fn requires_raw_public_keys(&self) -> bool {
                true
            }
        }
        let provider = Arc::clone(&same.provider);
        let mut keyless = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Any(same)))
            .with_no_client_auth();
        keyless.alpn_protocols = vec![b"t".to_vec()];
        assert!(meet(Arc::new(keyless), own.server).await.is_err(), "a client without a key");
    }

    /// The first group a client offers is the one of its key share.
    #[test]
    fn the_hybrid_key_exchange_comes_first() {
        super::install_provider();
        let provider = rustls::crypto::CryptoProvider::get_default().expect("installed");
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }
}
