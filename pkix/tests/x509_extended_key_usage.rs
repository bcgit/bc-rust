//! The extended key usage extension (RFC 5280 Section 4.2.1.12): a certificate OpenSSL 3.0
//! wrote with serverAuth, clientAuth and 1.2.3.4, critical, is read, and the same purposes
//! listed here encode to the same octets.

use bouncycastle_pkix::asn1::{Config, Oid, SliceReader, oid};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::oid::{
    ANY_EXTENDED_KEY_USAGE, ID_CE_EXT_KEY_USAGE, ID_KP_CLIENT_AUTH, ID_KP_CODE_SIGNING,
    ID_KP_SERVER_AUTH,
};
use bouncycastle_pkix::x509::{Certificate, ExtendedKeyUsage};

const CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIBgTCCASegAwIBAgICNFYwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLQ1JMIHRl
c3QgQ0EwHhcNMjYxMjEwMTM1MzEzWhcNMzYxMjA3MTM1MzEzWjASMRAwDgYDVQQD
DAdyZXZva2VkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAUMqbJIBVNuT+AUy
Xak3FLDd7spyta0Nb2pr7En63gYFUQEdnBfjZR0YIj50ljS+qynjl4X1vs3NuixV
aWv6rKNpMGcwJQYDVR0lAQH/BBswGQYIKwYBBQUHAwEGCCsGAQUFBwMCBgMqAwQw
HQYDVR0OBBYEFGZI0knqgho63sP65KBVbAODLLDxMB8GA1UdIwQYMBaAFHCUMDCB
nk9mzKQaNFW/EnAK1OKqMAoGCCqGSM49BAMCA0gAMEUCIQDqkOPkCSs1tH4EnsHP
IPjRihtLzPK9f9pneTiGU3H01AIgU4qBJez8+dyZ2YzFR35pf/FteVdfwn+5EKRM
qLZg75g=
-----END CERTIFICATE-----
";

const PRIVATE_PURPOSE: Oid<'static> = oid!("1.2.3.4");

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

#[test]
fn an_openssl_certificates_purposes_are_read_and_rebuilt() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let extensions = certificate.tbs().extensions.as_ref().unwrap();
    let openssl = extensions.get(&ID_CE_EXT_KEY_USAGE).unwrap().unwrap();
    assert!(openssl.critical);

    let usage = extensions.extended_key_usage().unwrap().unwrap();
    let listed: Vec<_> = usage.iter().map(|purpose| purpose.unwrap()).collect();
    assert_eq!(listed, [ID_KP_SERVER_AUTH, ID_KP_CLIENT_AUTH, PRIVATE_PURPOSE]);
    assert!(usage.has(&ID_KP_SERVER_AUTH).unwrap());
    assert!(usage.has(&PRIVATE_PURPOSE).unwrap());
    assert!(!usage.has(&ID_KP_CODE_SIGNING).unwrap());
    assert!(!usage.has(&ANY_EXTENDED_KEY_USAGE).unwrap());

    let purposes = [ID_KP_SERVER_AUTH, ID_KP_CLIENT_AUTH, PRIVATE_PURPOSE];
    let mut scratch = [0u8; 64];
    let built = ExtendedKeyUsage::from_slice(&purposes).to_extension(true, &mut scratch).unwrap();
    assert_eq!(built, openssl);
}

#[test]
fn any_extended_key_usage_is_only_itself() {
    let purposes = [ANY_EXTENDED_KEY_USAGE];
    let usage = ExtendedKeyUsage::from_slice(&purposes);
    assert!(usage.has(&ANY_EXTENDED_KEY_USAGE).unwrap());
    assert!(!usage.has(&ID_KP_SERVER_AUTH).unwrap());
}

#[test]
fn no_purposes_is_refused() {
    let empty = SliceReader::new(&[0x30, 0x00], &Config::DER).read::<ExtendedKeyUsage<'_>>();
    assert!(empty.is_err());
    let mut scratch = [0u8; 8];
    assert!(ExtendedKeyUsage::from_slice(&[]).to_extension(false, &mut scratch).is_err());
}
