//! `AESGCMTicketProtector`: what a ticket is made of, checked by opening it with
//! AES-256-GCM apart from the protector; that nothing but a ticket as it was sealed
//! opens; the key before; and the count of what a key seals (SP 800-38D Section 8.3).

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial,
};
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::AES256Key;
use bouncycastle_symmetric::modes::GCM;
use bouncycastle_tls::TLSError;
use bouncycastle_tls::resumption::{
    AESGCMTicketProtector, DEFAULT_SEAL_LIMIT, MAX_SEALS_PER_KEY, MAX_TICKET_LEN,
    MAX_TICKET_STATE_LEN, TICKET_KEY_ID_LEN, TICKET_OVERHEAD, TicketProtector,
};

const ID: [u8; TICKET_KEY_ID_LEN] = *b"key-0001";
const OLD_ID: [u8; TICKET_KEY_ID_LEN] = *b"key-0000";

fn key(fill: u8) -> KeyMaterial<32> {
    let bytes: Vec<u8> = (0..32).map(|i| fill ^ i).collect();
    KeyMaterial::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap()
}

fn state(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

fn seal(protector: &AESGCMTicketProtector, state: &[u8]) -> Vec<u8> {
    let mut out = [0xEEu8; MAX_TICKET_LEN + 8];
    let len = protector.seal_out(&mut DefaultRNG::default(), state, &mut out).unwrap().unwrap();
    // Nothing is written after the ticket.
    assert!(out[len..].iter().all(|octet| *octet == 0xEE));
    out[..len].to_vec()
}

/// What the protector opens `ticket` to, and that it leaves nothing where it opens none.
fn open(protector: &AESGCMTicketProtector, ticket: &[u8]) -> Option<Vec<u8>> {
    let mut out = [0u8; MAX_TICKET_STATE_LEN];
    let opened = protector.open_out(ticket, &mut out).unwrap();
    if opened.is_none() {
        assert_eq!(out, [0u8; MAX_TICKET_STATE_LEN]);
    }
    opened.map(|len| out[..len].to_vec())
}

/// An RNG that gives the octets it was made with, over and over, or fails.
struct Scripted(Option<u8>);

const SPENT: RNGError = RNGError::GenericError("spent");

impl RNG for Scripted {
    fn next_int(&mut self) -> Result<u32, RNGError> {
        Err(SPENT)
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        let first = self.0.ok_or(SPENT)?;
        for (i, octet) in out.iter_mut().enumerate() {
            *octet = first.wrapping_add(i as u8);
        }
        Ok(out.len())
    }
    fn fill_keymaterial_out(&mut self, _: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        Err(SPENT)
    }
    fn security_strength(&self) -> SecurityStrength {
        SecurityStrength::_256bit
    }
}

/// A ticket is the key's identifier, the IV the RNG gave, the state under AES-256-GCM with
/// the identifier as its additional data, and the tag: 36 octets more than the state. It
/// opens to the state, for a state of every length there is.
#[test]
fn a_ticket_is_the_identifier_the_iv_the_state_encrypted_and_the_tag() {
    assert_eq!((TICKET_KEY_ID_LEN, TICKET_OVERHEAD), (8, 36));
    assert_eq!(MAX_TICKET_LEN, MAX_TICKET_STATE_LEN + 36);
    let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap();
    let cipher = AES256Key::<GCM>::from_key_material(&key(0x40)).unwrap();
    for len in [0, 1, 16, 109, MAX_TICKET_STATE_LEN] {
        let state = state(len);
        let mut out = [0u8; MAX_TICKET_LEN];
        let written = protector.seal_out(&mut Scripted(Some(0x90)), &state, &mut out).unwrap();
        assert_eq!(written, Some(len + TICKET_OVERHEAD));
        let ticket = &out[..len + TICKET_OVERHEAD];
        assert_eq!(ticket[..8], ID);
        let iv: [u8; 12] = core::array::from_fn(|i| 0x90 + i as u8);
        assert_eq!(ticket[8..20], iv);

        // The same by the cipher alone.
        let mut body = state.clone();
        let (_, tag): (usize, [u8; 16]) =
            cipher.encrypt_detached_inplace_nonce(&iv, &ID, &mut body).unwrap();
        assert_eq!(ticket[20..20 + len], body);
        assert_eq!(ticket[20 + len..], tag);
        cipher.decrypt_detached_inplace(&iv, &ID, &mut body, &tag).unwrap();
        assert_eq!(body, state);

        assert_eq!(open(&protector, ticket), Some(state));
    }
}

/// Two tickets of one state are not the same: each has an IV of its own from the RNG.
#[test]
fn every_ticket_has_an_iv_of_its_own() {
    let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap();
    let (first, second) = (seal(&protector, &state(64)), seal(&protector, &state(64)));
    assert_ne!(first[8..20], second[8..20]);
    assert_ne!(first[20..], second[20..]);
    assert_eq!(open(&protector, &first), open(&protector, &second));
}

/// A ticket with any octet of it changed opens to nothing, and nothing is left of it:
/// the identifier, the IV, the state and the tag are each held to.
#[test]
fn a_ticket_that_is_not_as_it_was_sealed_does_not_open() {
    let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap();
    let ticket = seal(&protector, &state(109));
    for at in 0..ticket.len() {
        for bit in [0x01, 0x80] {
            let mut changed = ticket.clone();
            changed[at] ^= bit;
            assert_eq!(open(&protector, &changed), None, "octet {at}");
        }
    }
    assert_eq!(open(&protector, &ticket), Some(state(109)));
    // A ticket whose tag fails leaves nothing in the caller's buffer.
    let mut changed = ticket.clone();
    *changed.last_mut().unwrap() ^= 1;
    let mut out = [0xa5u8; 109];
    assert_eq!(protector.open_out(&changed, &mut out), Ok(None));
    assert_eq!(out, [0u8; 109]);
}

/// What is no ticket of the protector's is not an error: one of another key under the
/// same identifier, one under an identifier it has no key for, one cut short or with more
/// after it, and one shorter than a ticket of no state or longer than one of the longest.
/// No room for the state of a ticket that could be the protector's is the caller's error.
#[test]
fn a_ticket_that_is_someone_elses_does_not_open() {
    let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap();
    let ticket = seal(&protector, &state(109));

    let other_key = AESGCMTicketProtector::new(ID, &key(0x41)).unwrap();
    assert_eq!(open(&other_key, &ticket), None);
    let other_id = AESGCMTicketProtector::new(OLD_ID, &key(0x40)).unwrap();
    assert_eq!(open(&other_id, &ticket), None);

    for len in 0..ticket.len() {
        assert_eq!(open(&protector, &ticket[..len]), None, "{len} octets");
    }
    let mut longer = ticket.clone();
    longer.push(0);
    assert_eq!(open(&protector, &longer), None);

    // The longest there is opens, and one octet more is not looked at.
    let longest = seal(&protector, &state(MAX_TICKET_STATE_LEN));
    assert_eq!(longest.len(), MAX_TICKET_LEN);
    assert_eq!(open(&protector, &longest), Some(state(MAX_TICKET_STATE_LEN)));
    let cipher = AES256Key::<GCM>::from_key_material(&key(0x40)).unwrap();
    let mut body = state(MAX_TICKET_STATE_LEN + 1);
    let (_, tag): (usize, [u8; 16]) =
        cipher.encrypt_detached_inplace_nonce(&[7; 12], &ID, &mut body).unwrap();
    let over = [&ID[..], &[7; 12], &body, &tag].concat();
    let mut room = [0u8; MAX_TICKET_STATE_LEN + 1];
    assert_eq!(protector.open_out(&over, &mut room), Ok(None));
    assert_eq!(room, [0u8; MAX_TICKET_STATE_LEN + 1]);

    // Room for one octet less than the state.
    let mut short = [0u8; 108];
    assert_eq!(
        protector.open_out(&ticket, &mut short),
        Err(TLSError::OutputTooShort { required: 109 })
    );
    assert_eq!(short, [0u8; 108]);
    let mut exact = [0u8; 109];
    assert_eq!(protector.open_out(&ticket, &mut exact), Ok(Some(109)));
    assert_eq!(exact[..], state(109));
}

/// A key is replaced by a protector of the new key that has the old one as its previous:
/// it seals under the new, opens the tickets of both, and each under its own key only.
/// The protector after that one has the first key no longer, and its tickets with it.
#[test]
fn the_key_before_opens_its_tickets_and_seals_none() {
    const NEXT_ID: [u8; TICKET_KEY_ID_LEN] = *b"key-0002";
    let first = AESGCMTicketProtector::new(OLD_ID, &key(0x10)).unwrap();
    let old = seal(&first, &state(90));

    let second = AESGCMTicketProtector::new(ID, &key(0x20))
        .unwrap()
        .with_previous(OLD_ID, &key(0x10))
        .unwrap();
    assert_eq!(open(&second, &old), Some(state(90)));
    let new = seal(&second, &state(91));
    assert_eq!(new[..8], ID);
    assert_eq!(open(&second, &new), Some(state(91)));
    // The first protector knows nothing of the key after it.
    assert_eq!(open(&first, &new), None);
    // A ticket of one key under the other's identifier opens under neither.
    let mut renamed = old.clone();
    renamed[..8].copy_from_slice(&ID);
    assert_eq!(open(&second, &renamed), None);
    let mut renamed = new.clone();
    renamed[..8].copy_from_slice(&OLD_ID);
    assert_eq!(open(&second, &renamed), None);

    let third = AESGCMTicketProtector::new(NEXT_ID, &key(0x30))
        .unwrap()
        .with_previous(ID, &key(0x20))
        .unwrap();
    assert_eq!(open(&third, &old), None);
    assert_eq!(open(&third, &new), Some(state(91)));
    assert_eq!(seal(&third, &state(92))[..8], NEXT_ID);

    // Two keys of one identifier are not told apart.
    assert_eq!(
        AESGCMTicketProtector::new(ID, &key(0x20)).unwrap().with_previous(ID, &key(0x10)).err(),
        Some(TLSError::InvalidInput("two ticket keys have one identifier"))
    );
}

/// "The total number of invocations of the authenticated encryption function shall not
/// exceed 2^32, including all IV lengths and all instances of the authenticated
/// encryption function with the given key" (SP 800-38D Section 8.3): a protector seals
/// its limit of tickets and then has none to give, which is no error, while it opens as
/// before. A seal the RNG failed is counted, and one there was no room for is not.
#[test]
fn a_key_seals_its_limit_of_tickets_and_no_more() {
    assert_eq!(MAX_SEALS_PER_KEY, 1 << 32);
    assert_eq!(DEFAULT_SEAL_LIMIT, 1 << 28);
    let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap();
    assert_eq!(protector.seals_left(), DEFAULT_SEAL_LIMIT);
    let ticket = seal(&protector, &state(64));
    assert_eq!(protector.seals_left(), DEFAULT_SEAL_LIMIT - 1);

    let protector = protector.with_seal_limit(4);
    assert_eq!(protector.seals_left(), 3);
    let mut out = [0u8; MAX_TICKET_LEN];
    let mut rng = DefaultRNG::default();
    // No room: not counted.
    assert_eq!(
        protector.seal_out(&mut rng, &state(64), &mut out[..99]),
        Err(TLSError::OutputTooShort { required: 100 })
    );
    assert_eq!(protector.seals_left(), 3);
    assert_eq!(protector.seal_out(&mut rng, &state(64), &mut out[..100]), Ok(Some(100)));
    assert_eq!(protector.seals_left(), 2);
    // The RNG fails: counted, and nothing is left where the ticket was to be.
    out.fill(0xEE);
    assert_eq!(
        protector.seal_out(&mut Scripted(None), &state(64), &mut out),
        Err(TLSError::TicketProtection("the RNG failed"))
    );
    assert_eq!(out[..100], [0u8; 100]);
    assert_eq!(protector.seals_left(), 1);
    assert_eq!(protector.seal_out(&mut rng, &state(64), &mut out), Ok(Some(100)));
    assert_eq!(protector.seals_left(), 0);
    for _ in 0..3 {
        out.fill(0xEE);
        assert_eq!(protector.seal_out(&mut rng, &state(64), &mut out), Ok(None));
        assert_eq!(out, [0xEE; MAX_TICKET_LEN]);
        assert_eq!(protector.seals_left(), 0);
    }
    assert_eq!(open(&protector, &ticket), Some(state(64)));

    // A limit of none only opens.
    let opening = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap().with_seal_limit(0);
    assert_eq!(opening.seal_out(&mut rng, &state(64), &mut out), Ok(None));
    assert_eq!(open(&opening, &ticket), Some(state(64)));
}

/// The count is one count for every thread that seals.
#[test]
fn the_seals_of_every_thread_are_counted() {
    let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap().with_seal_limit(1000);
    let sealed: usize = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let mut rng = DefaultRNG::default();
                    let mut out = [0u8; MAX_TICKET_LEN];
                    (0..300)
                        .filter(|_| {
                            protector.seal_out(&mut rng, &[1; 32], &mut out).unwrap().is_some()
                        })
                        .count()
                })
            })
            .collect();
        threads.into_iter().map(|thread| thread.join().unwrap()).sum()
    });
    assert_eq!(sealed, 1000);
    assert_eq!(protector.seals_left(), 0);
}

/// A key that is not a cipher key of 256 bits of strength is refused, as the current key
/// and as the one before: one of 128 bits of strength at the same length, and one of
/// another type.
#[test]
fn a_key_that_is_not_an_aes_256_key_is_refused() {
    const REFUSED: TLSError = TLSError::TicketProtection("the key is not an AES-256 key");
    let mut weak = key(0x40);
    weak.set_security_strength(SecurityStrength::_128bit).unwrap();
    let mac: Vec<u8> = (1..=32).collect();
    let mac = KeyMaterial::<32>::from_bytes_as_type(&mac, KeyType::MACKey).unwrap();
    for refused in [&weak, &mac] {
        assert_eq!(AESGCMTicketProtector::new(ID, refused).err(), Some(REFUSED));
        let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap();
        assert_eq!(protector.with_previous(OLD_ID, refused).err(), Some(REFUSED));
    }
}

/// A state longer than a ticket's state is, is the caller's mistake.
#[test]
fn a_state_over_the_longest_is_not_sealed() {
    let protector = AESGCMTicketProtector::new(ID, &key(0x40)).unwrap();
    let mut out = [0u8; MAX_TICKET_LEN + 64];
    assert_eq!(
        protector.seal_out(&mut DefaultRNG::default(), &state(MAX_TICKET_STATE_LEN + 1), &mut out),
        Err(TLSError::InvalidInput("a ticket's state is over its longest"))
    );
    assert_eq!(protector.seals_left(), DEFAULT_SEAL_LIMIT);
}

/// What a protector prints is the identifiers of its keys and its count.
#[test]
fn a_protector_prints_no_key() {
    let protector = AESGCMTicketProtector::new(ID, &key(0x40))
        .unwrap()
        .with_previous(OLD_ID, &key(0x10))
        .unwrap();
    assert_eq!(
        format!("{protector:?}"),
        format!(
            "AESGCMTicketProtector {{ current: {ID:?}, previous: Some({OLD_ID:?}), \
             seals_left: {DEFAULT_SEAL_LIMIT} }}"
        )
    );
}
