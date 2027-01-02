//! A transaction as octets: it goes on as if it had never been stored, in every state of either
//! side, and what is no operation's is refused.

use super::cmp_common::{fail_info, key_pair, null_dn, rng};

use bouncycastle_pkix::asn1::{Any, ErrorKind, Null, SequenceOf};
use bouncycastle_pkix::cmp::lightweight::{
    MAX_PEER_VALUE_LEN, Transaction, error_body, implicit_confirm,
};
use bouncycastle_pkix::cmp::oid::ID_IT_KEM_CIPHERTEXT_INFO;
use bouncycastle_pkix::cmp::{
    CMPError, ErrorMsgContent, InfoTypeAndValue, PKIBody, PKIFailureInfo, PKIHeader, PKIMessage,
    PKIMessageBuilder, PKIStatus, PKIStatusInfo, Pvno,
};
use bouncycastle_pkix::operator::DeterministicKeySigner;

/// The header that `transaction` writes, in a message that nothing else is in.
fn header_of(transaction: &Transaction) -> Vec<u8> {
    let header = transaction.header(Pvno::cmp2000, null_dn(), null_dn());
    PKIMessageBuilder::new(header, PKIBody::pkiconf(Null)).encode().unwrap()
}

fn nonce_of(transaction: &Transaction) -> Vec<u8> {
    let header = transaction.header(Pvno::cmp2000, null_dn(), null_dn());
    header.sender_nonce.unwrap().as_bytes().to_vec()
}

fn message(
    id: &[u8],
    nonce: &[u8],
    recip_nonce: Option<&[u8]>,
    body: PKIBody<'_>,
    protected: bool,
) -> Vec<u8> {
    let mut header = PKIHeader::new(Pvno::cmp2000, null_dn(), null_dn())
        .with_transaction_id(id)
        .with_sender_nonce(nonce);
    if let Some(nonce) = recip_nonce {
        header = header.with_recip_nonce(nonce);
    }
    let builder = PKIMessageBuilder::new(header, body);
    if !protected {
        return builder.encode().unwrap();
    }
    builder.sign(DeterministicKeySigner::new(&key_pair().1).unwrap()).unwrap()
}

fn waiting() -> PKIBody<'static> {
    let status = PKIStatusInfo { status: PKIStatus::waiting, ..PKIStatusInfo::accepted() };
    PKIBody::error(ErrorMsgContent::new(status))
}

/// `transaction` after it has been stored, checked to write and to accept what it did before:
/// messages with every nonce of `nonces` to answer, of each kind.
fn stored(transaction: &Transaction, nonces: &[Vec<u8>]) -> Transaction {
    let id = transaction.transaction_id();
    let octets = transaction.to_stored();
    assert!(octets.len() <= Transaction::MAX_STORED_LEN);
    let restored = Transaction::from_stored(&octets, id).unwrap();
    assert_eq!(restored.to_stored(), octets);
    assert_eq!(header_of(&restored), header_of(transaction));
    let mut out = [0xEE; Transaction::MAX_STORED_LEN + 1];
    assert_eq!(transaction.to_stored_out(&mut out), Ok(octets.len()));
    assert!(out[..octets.len()] == octets && out[octets.len()..].iter().all(|o| *o == 0xEE));

    let mut bits = [0; 8];
    let failed = error_body(&CMPError::NotProtected, &mut bits).unwrap();
    let value = Any::from_der(&[5, 0]).unwrap();
    let info = InfoTypeAndValue { info_type: ID_IT_KEM_CIPHERTEXT_INFO, info_value: Some(value) };
    let ciphertext = [info];
    let other = [0x99; 16];
    let recip_nonces = nonces.iter().map(|nonce| Some(&nonce[..])).chain([Some(&other[..]), None]);
    let (mut accepted, mut refused) = (0, 0);
    for recip_nonce in recip_nonces {
        for (body, protected) in [
            (PKIBody::pkiconf(Null), true),
            (PKIBody::pkiconf(Null), false),
            (waiting(), true),
            (waiting(), false),
            (failed.clone(), true),
            (failed.clone(), false),
            (PKIBody::genp(SequenceOf::from_slice(&ciphertext)), false),
        ] {
            for id in [id, &other] {
                let message = message(id, &[0x77; 20], recip_nonce, body.clone(), protected);
                let message = PKIMessage::from_der(&message).unwrap();
                for accept in [Transaction::accept, Transaction::accept_kem_ciphertext] {
                    let (mut live, mut restored) = (transaction.clone(), restored.clone());
                    let result = accept(&mut live, &message);
                    assert_eq!(accept(&mut restored, &message), result);
                    assert_eq!(restored.to_stored(), live.to_stored());
                    assert_eq!(header_of(&restored), header_of(&live));
                    if result.is_ok() { accepted += 1 } else { refused += 1 }
                }
            }
        }
    }
    assert!(accepted > 0 && refused > 0);
    restored
}

/// The side that starts: after each step of an operation whose response is delayed twice, the
/// stored one goes on in place of the other.
#[test]
fn a_client_goes_on() {
    let mut rng = rng();
    let mut client = Transaction::start(&mut rng).unwrap();
    let id = client.transaction_id().to_vec();
    let mut nonces = vec![nonce_of(&client)];
    client = stored(&client, &nonces);
    let answer = |client: &mut Transaction, recip: &[u8], body: PKIBody<'_>, nonce: &[u8]| {
        let message = message(&id, nonce, Some(recip), body, true);
        client.accept(&PKIMessage::from_der(&message).unwrap())
    };
    for nonce in [&[1; 16][..], &[2; 64]] {
        let last = nonce_of(&client);
        answer(&mut client, &last, waiting(), nonce).unwrap();
        client = stored(&client, &nonces);
        client.renew_nonce_for_poll(&mut rng).unwrap();
        nonces.push(nonce_of(&client));
        client = stored(&client, &nonces);
    }
    assert_eq!(client.to_stored().len(), 4 + 16 + 16 + 64 + 16);
    // The final response, to the nonce of the request, which is kept across it all.
    answer(&mut client, &nonces[0], PKIBody::pkiconf(Null), &[3; 16]).unwrap();
    client = stored(&client, &nonces);
    client.renew_nonce(&mut rng).unwrap();
    nonces.push(nonce_of(&client));
    client = stored(&client, &nonces);
    answer(&mut client, &nonces[3], PKIBody::pkiconf(Null), &[4; 16]).unwrap();
    stored(&client, &nonces);
}

/// The side that answers, with identifiers and nonces of each length that it takes.
#[test]
fn a_server_goes_on() {
    let mut rng = rng();
    for (id_len, nonce_len) in [(0, 16), (1, 17), (16, 16), (MAX_PEER_VALUE_LEN, 64)] {
        let (id, nonce) = (vec![0xA5; id_len], vec![0x5A; nonce_len]);
        let info = [implicit_confirm()];
        let request =
            message(&id, &nonce, None, PKIBody::genm(SequenceOf::from_slice(&info)), true);
        let request = PKIMessage::from_der(&request).unwrap();
        let mut server = Transaction::accept_request(&request, &mut rng).unwrap();
        let mut nonces = vec![nonce_of(&server)];
        server = stored(&server, &nonces);
        let next = message(&id, &[6; 30], Some(&nonces[0]), PKIBody::pkiconf(Null), true);
        server.accept(&PKIMessage::from_der(&next).unwrap()).unwrap();
        server = stored(&server, &nonces);
        server.renew_nonce(&mut rng).unwrap();
        nonces.push(nonce_of(&server));
        server = stored(&server, &nonces);
        server.renew_nonce_for_poll(&mut rng).unwrap();
        stored(&server, &nonces);
    }
}

/// The replay that the caller has to keep from happening: a copy from before a message takes the
/// message again, and the one that replaced it does not.
#[test]
fn an_old_copy_accepts_a_message_again() {
    let mut rng = rng();
    let mut server = {
        let request = message(&[1; 16], &[2; 16], None, PKIBody::pkiconf(Null), true);
        Transaction::accept_request(&PKIMessage::from_der(&request).unwrap(), &mut rng).unwrap()
    };
    let confirmation =
        message(&[1; 16], &[3; 16], Some(&nonce_of(&server)), PKIBody::pkiconf(Null), true);
    let confirmation = PKIMessage::from_der(&confirmation).unwrap();
    let before = server.to_stored();
    server.accept(&confirmation).unwrap();
    server.renew_nonce(&mut rng).unwrap();
    let after = server.to_stored();

    let restore = |octets: &[u8]| Transaction::from_stored(octets, &[1; 16]).unwrap();
    let refused = restore(&after).accept(&confirmation);
    assert_eq!(fail_info(refused), PKIFailureInfo::badRecipientNonce);
    assert_eq!(restore(&before).accept(&confirmation), Ok(()));
    assert_eq!(restore(&before).accept(&confirmation), Ok(()));
}

/// Every octet changed to every other, and every cut: refused, or another state that an operation
/// can be in and that is written as it was read.
#[test]
fn what_is_not_as_it_was_written() {
    let mut rng = rng();
    let started = Transaction::start(&mut rng).unwrap();
    let mut polling = started.clone();
    polling.renew_nonce_for_poll(&mut rng).unwrap();
    let request = message(&[7; 9], &[2; 20], None, PKIBody::pkiconf(Null), true);
    let request = PKIMessage::from_der(&request).unwrap();
    let answering = Transaction::accept_request(&request, &mut rng).unwrap();
    let mut both = answering.clone();
    both.renew_nonce_for_poll(&mut rng).unwrap();
    for transaction in [started, polling, answering, both] {
        let id = transaction.transaction_id();
        let octets = transaction.to_stored();
        let refused = |octets: &[u8]| {
            let result = Transaction::from_stored(octets, id);
            assert!(matches!(result, Err(CMPError::StoredTransaction)), "{result:?}");
        };
        // Where the octets of a nonce are: those may be another's, and the lengths and the flag
        // only as far as what follows still fits.
        let own = 2 + id.len()..18 + id.len();
        let peer = own.end + 1..own.end + 1 + usize::from(octets[own.end]);
        let delayed = peer.end + 1..octets.len();
        let in_a_nonce = |at| own.contains(&at) || peer.contains(&at) || delayed.contains(&at);
        for at in 0..octets.len() {
            refused(&octets[..at]);
            for value in (0..=u8::MAX).filter(|value| *value != octets[at]) {
                let mut changed = octets.clone();
                changed[at] = value;
                match Transaction::from_stored(&changed, id) {
                    Ok(read) => {
                        assert_eq!(read.to_stored(), changed);
                        assert_eq!(read.transaction_id(), id);
                        assert!(at >= own.start, "{at}");
                    }
                    Err(error) => {
                        assert_eq!(error, CMPError::StoredTransaction);
                        assert!(!in_a_nonce(at), "{at}");
                    }
                }
                // Whatever the identifier is changed to, too.
                if at < 2 + id.len()
                    && let Some(other) = changed.get(2..2 + usize::from(changed[1]))
                    && let Ok(read) = Transaction::from_stored(&changed, other)
                {
                    assert_eq!(read.to_stored(), changed);
                }
            }
        }
        for more in [&[0][..], &[1], &[0; 16], &[1; 17]] {
            refused(&[&octets[..], more].concat());
        }
        refused(&[]);

        // Another operation's, and an identifier that is the start of this one's.
        for other in [&[][..], &id[..id.len() - 1], &[0x31; 16]] {
            let result = Transaction::from_stored(&octets, other);
            assert!(matches!(result, Err(CMPError::StoredTransaction)));
        }
        let mut short = vec![0xEE; octets.len() - 1];
        let result = transaction.to_stored_out(&mut short);
        let Err(CMPError::ASN1(error)) = result else { panic!("{result:?}") };
        assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: octets.len() });
        assert!(short.iter().all(|octet| *octet == 0xEE));
    }
    assert_eq!(CMPError::StoredTransaction.fail_info(), None);
}

/// The octets, one by one, and the states that the type cannot be in.
#[test]
fn the_form() {
    let form = |id: &[u8], peer: &[u8], delayed: &[u8]| {
        let len = |part: &[u8]| [u8::try_from(part.len()).unwrap()];
        [&[1], &len(id)[..], id, &[0xB0; 16], &len(peer), peer, delayed].concat()
    };
    let read = |octets: &[u8], id: &[u8]| Transaction::from_stored(octets, id);
    let delayed = [&[1][..], &[0xD0; 16]].concat();
    let longest = form(&[0xA0; 64], &[0xC0; 64], &delayed);
    assert_eq!(longest.len(), Transaction::MAX_STORED_LEN);
    for (id, peer, delayed) in [
        (&[0xA0; 64][..], &[0xC0; 64][..], &delayed[..]),
        (&[], &[0xC0; 16], &[0]),
        (&[0xA0; 16], &[], &[0]),
        (&[0xA0; 16], &[], &delayed),
    ] {
        let octets = form(id, peer, delayed);
        let transaction = read(&octets, id).unwrap();
        assert_eq!(transaction.to_stored(), octets);
        let header = transaction.header(Pvno::cmp2000, null_dn(), null_dn());
        assert_eq!(header.transaction_id.unwrap().as_bytes(), id);
        assert_eq!(header.sender_nonce.unwrap().as_bytes(), [0xB0; 16]);
        let peer = (!peer.is_empty()).then_some(peer);
        assert_eq!(header.recip_nonce.as_ref().map(|nonce| nonce.as_bytes()), peer);
    }
    for (id, peer, delayed) in [
        // Longer than is accepted from a peer, and shorter.
        (&[0xA0; 65][..], &[0xC0; 16][..], &[0][..]),
        (&[0xA0; 16], &[0xC0; 65], &[0]),
        (&[0xA0; 16], &[0xC0; 15], &[0]),
        // An operation started here has an identifier of 16 octets.
        (&[0xA0; 15], &[], &[0]),
        (&[0xA0; 17], &[], &[0]),
        (&[], &[], &[0]),
        // The delayed nonce: a flag of its own, and none or a whole one.
        (&[0xA0; 16], &[], &[]),
        (&[0xA0; 16], &[], &[1]),
        (&[0xA0; 16], &[], &[2]),
        (&[0xA0; 16], &[], &delayed[..16]),
        (&[0xA0; 16], &[], &[&[0][..], &[0xD0; 16]].concat()),
        (&[0xA0; 16], &[], &[&[2][..], &[0xD0; 16]].concat()),
    ] {
        let result = read(&form(id, peer, delayed), id);
        assert!(matches!(result, Err(CMPError::StoredTransaction)), "{result:?}");
    }
    // Another version of the form.
    for version in [0, 2, 0xFF] {
        let octets = [&[version], &form(&[0xA0; 16], &[], &[0])[1..]].concat();
        assert!(matches!(read(&octets, &[0xA0; 16]), Err(CMPError::StoredTransaction)));
    }
}
