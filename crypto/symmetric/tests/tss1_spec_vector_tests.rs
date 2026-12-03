//! The test vectors of SAM TSS v1.0 Section 2.4, six over each polynomial, which Section 3.1 makes
//! the conformance test: each split, the recombination of every subset of shares that Appendix
//! E's Cryptol properties check, and then of every other `m` of the `n` shares, in both orders.
//!
//! A vector's `random` is `n * L` bytes, of which a split uses the first `(m - 1) * L` as R
//! (Appendix E's matrices `SR` show which). It reaches the split through the ordinary `rng`
//! argument, from a [`FixedSeedRNG`], which hands its bytes back in order.

use bouncycastle_core::errors::RNGError;
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::RNG;
use bouncycastle_symmetric::tss1::{Poly011B, Poly011D, TSS1, TSS1Polynomial};
use core::num::NonZeroU8;

struct Vector {
    /// The vector's name in Section 2.4.
    name: &'static str,
    secret: &'static str,
    m: u8,
    n: u8,
    random: &'static str,
    /// `split1` to `splitn`, which the section gives without their share IDs, 1 to `n`.
    splits: &'static [&'static str],
    /// The share IDs whose recombination Appendix E's Cryptol properties check.
    subsets: &'static [&'static [u8]],
}

/// Section 2.4.1's test vectors, over polynomial 011B.
const TV011B: [Vector; 6] = [
    // Section 2.4.1.1, Test Vector TV011B_1.
    Vector {
        name: "TV011B_1",
        secret: "7465737400",
        m: 2,
        n: 2,
        random: "A87B3491B58BE31DBA42",
        splits: &["DC1E47E5B5", "3F931B4D71"],
        subsets: &[&[1, 2]],
    },
    // Section 2.4.1.2, Test Vector TV011B_2.
    Vector {
        name: "TV011B_2",
        secret: "53414D5443",
        m: 2,
        n: 4,
        random: "395D396C87CE75528C6691C7C0BF233AE7C96F8B",
        splits: &["6A1C7438C4", "21FB3F8C56", "18A606E0D1", "B72EA9FF69"],
        subsets: &[&[1, 2], &[1, 4], &[3, 4]],
    },
    // Section 2.4.1.3, Test Vector TV011B_3.
    Vector {
        name: "TV011B_3",
        secret: "53414D5443",
        m: 3,
        n: 4,
        random: "273A1A28AB9979BC06377C48595FF88195C2FB50",
        splits: &["4E737F9172", "F5D5526093", "E8E760A5A2", "429F849E06"],
        subsets: &[&[1, 2, 3], &[1, 2, 4], &[1, 3, 4]],
    },
    // Section 2.4.1.4, Test Vector TV011B_4.
    Vector {
        name: "TV011B_4",
        secret: "53414D5443",
        m: 4,
        n: 4,
        random: "1A224C1EE9760A73A09D05774434672361D9ADF5",
        splits: &["27C094BB54", "B969F9F40E", "7EC7CD3250", "ABAF81828D"],
        subsets: &[&[1, 2, 3, 4]],
    },
    // Section 2.4.1.5, Test Vector TV011B_5.
    Vector {
        name: "TV011B_5",
        secret: "546573742044617461",
        m: 2,
        n: 9,
        random: concat!(
            "7FB4E8581EB75DC9453FE7837DDC3036F50347B820B85C88059274BA279E5EF1",
            "1DF69B841F9A2636C7AA3613EED2B8C94F8C12A3C0D99603BFA9CB7B7CFDF819",
            "27B1E01B162ACF119BDE67FE7A6C9BDC7F",
        ),
        splits: &[
            "2BD19B2C3EF33CBD24", "AA16B8C41C31DBFDEB", "D5A2509C02868634AE", "B383FE0F58AE0E7D6E",
            "CC371657461953B42B", "4DF035BF64DBB4F4E4", "3244DDE77A6CE93DA1", "81B27282D08BBF667F",
            "FE069ADACE3CE2AF3A",
        ],
        subsets: &[&[1, 2], &[8, 9]],
    },
    // Section 2.4.1.6, Test Vector TV011B_6.
    Vector {
        name: "TV011B_6",
        secret: "0102030405060708090A0B0C0D0E0F",
        m: 3,
        n: 5,
        random: concat!(
            "EC96740540B3E1FC9A914F6E5F7CCA51DB723202C9B881004F66A28071974F36",
            "070E5A77DA6F79355B5A3D9CB932DE31B247766B3F30E002FBFE9B415708F981",
            "1DE4C1011F13291AFF41D4",
        ),
        splits: &[
            "7B73F0190E272493A03A7A8D242CE9",
            "ACFE7900583B52D877665415106787",
            "D68F8A1D531A7143DE562594394561",
            "3F99DDF4889BE16A29E2773E106863",
            "45E82EE983BAC2F180D206BF394A85",
        ],
        subsets: &[&[1, 2, 3], &[2, 3, 4]],
    },
];

/// Section 2.4.2's test vectors, over polynomial 011D.
const TV011D: [Vector; 6] = [
    // Section 2.4.2.1, Test Vector TV011D_1.
    Vector {
        name: "TV011D_1",
        secret: "7465737400",
        m: 2,
        n: 2,
        random: "F3C23381F59F58B39A8B",
        splits: &["87A740F5F5", "8FFC156BF7"],
        subsets: &[&[1, 2]],
    },
    // Section 2.4.2.2, Test Vector TV011D_2.
    Vector {
        name: "TV011D_2",
        secret: "53414D5443",
        m: 2,
        n: 4,
        random: "207608930C013A33DD325324F583054DD8A0C03D",
        splits: &["733745C74F", "13AD5D6F5B", "33DB55FC57", "D3846D2273"],
        subsets: &[&[1, 2], &[1, 4], &[3, 4]],
    },
    // Section 2.4.2.3, Test Vector TV011D_3.
    Vector {
        name: "TV011D_3",
        secret: "53414D5443",
        m: 3,
        n: 4,
        random: "8C1592625C4AAF5341452253A3FBD2E791EFF389",
        splits: &["CAB15BA847", "02EDC046C8", "9B1DD6BACC", "145DF48B7E"],
        subsets: &[&[1, 2, 3], &[1, 2, 4], &[1, 3, 4]],
    },
    // Section 2.4.2.4, Test Vector TV011D_4.
    Vector {
        name: "TV011D_4",
        secret: "53414D5443",
        m: 4,
        n: 4,
        random: "72B0883C96B9CBB9CBB28266F379FA4B7501A26A",
        splits: &["1952F40233", "79FA0E08C2", "2458371794", "F445A9D607"],
        subsets: &[&[1, 2, 3, 4]],
    },
    // Section 2.4.2.5, Test Vector TV011D_5.
    Vector {
        name: "TV011D_5",
        secret: "546573742044617461",
        m: 2,
        n: 9,
        random: concat!(
            "AFFD2B0BFA3433639CE8ECCEEA27F21AA5C1F562D2E090F2B7E7DFD62F0C48A8",
            "2ADC79876594E020D2499F6049A551D68ED675EF05557EC8FB0C87DFCE467329",
            "9A877269B8879F322DE8F25A9A283C9DCE",
        ),
        splits: &[
            "FB98587FDA705217FD", "17822562C92C07B244", "B87F0E69331834D1D8", "D2B6DF58EF94ADE52B",
            "7D4BF45315A09E86B7", "9151894E06FCCB230E", "3EACA245FCC8F84092", "45DE362CA3F9E44BF5",
            "EA231D2759CDD72869",
        ],
        subsets: &[&[1, 2], &[8, 9]],
    },
    // Section 2.4.2.6, Test Vector TV011D_6.
    Vector {
        name: "TV011D_6",
        secret: "0102030405060708090A0B0C0D0E0F",
        m: 3,
        n: 5,
        random: concat!(
            "024A89AC968C986577FEB024116B94F654DDDE209C3CC3E448884D31F8C8D8A8",
            "074C8B900B062AF42C857A6D4EB2BAC11F33BB92C8A74A1FE20C2F550E902F40",
            "5B43C0E8E22E4CA91B7D55",
        ),
        splits: &[
            "492719F98C927D6A80F4AB2BCD723F",
            "308738A034EB94C2F22BDE208750E5",
            "78A2225DBD7FEEA07BD57E07472CD5",
            "DD0E49409F86BDB9156FA6C15810D4",
            "952B53BD1612C7DB9C9106E6986CE4",
        ],
        subsets: &[&[1, 2, 3], &[2, 3, 4]],
    },
];

/// The RNG under a split, counting what is drawn from it.
struct CountingRNG<'a> {
    inner: FixedSeedRNG<&'a [u8]>,
    drawn: usize,
}

impl RNG for CountingRNG<'_> {
    fn add_seed_keymaterial(&mut self, seed: &dyn KeyMaterialTrait) -> Result<(), RNGError> {
        self.inner.add_seed_keymaterial(seed)
    }
    fn next_int(&mut self) -> Result<u32, RNGError> {
        self.drawn += 4;
        self.inner.next_int()
    }
    fn next_bytes_out(&mut self, out: &mut [u8]) -> Result<usize, RNGError> {
        self.drawn += out.len();
        self.inner.next_bytes_out(out)
    }
    fn fill_keymaterial_out(&mut self, out: &mut dyn KeyMaterialTrait) -> Result<usize, RNGError> {
        let n = self.inner.fill_keymaterial_out(out)?;
        self.drawn += n;
        Ok(n)
    }
    fn security_strength(&self) -> SecurityStrength {
        self.inner.security_strength()
    }
}

/// Share `id` of the vector as a split writes it: the ID, then the section's split.
fn share(v: &Vector, id: u8) -> Vec<u8> {
    let mut share = vec![id];
    share.extend(hex::decode(v.splits[usize::from(id) - 1]).unwrap());
    share
}

fn recombines_to<P: TSS1Polynomial>(v: &Vector, ids: &[u8], secret: &[u8]) {
    let shares: Vec<Vec<u8>> = ids.iter().map(|&id| share(v, id)).collect();
    let refs: Vec<&[u8]> = shares.iter().map(|s| s.as_slice()).collect();
    let mut out = vec![0u8; secret.len()];
    let len = TSS1::<P>::recombine_out(&refs, NonZeroU8::new(v.m).unwrap(), &mut out)
        .unwrap_or_else(|e| panic!("{}: recombining {ids:?}: {e}", v.name));
    assert_eq!(len, secret.len(), "{}: {ids:?}", v.name);
    assert_eq!(out, secret, "{}: recombining {ids:?}", v.name);
}

/// The `m`-element subsets of `1..=n`, in lexicographic order.
fn subsets(n: u8, m: u8) -> Vec<Vec<u8>> {
    fn extend(from: u8, n: u8, left: u8, prefix: &mut Vec<u8>, out: &mut Vec<Vec<u8>>) {
        if left == 0 {
            out.push(prefix.clone());
            return;
        }
        for id in from..=n {
            prefix.push(id);
            extend(id + 1, n, left - 1, prefix, out);
            prefix.pop();
        }
    }
    let mut out = Vec::new();
    extend(1, n, m, &mut Vec::new(), &mut out);
    out
}

fn check<P: TSS1Polynomial>(v: &Vector) {
    let secret = hex::decode(v.secret).unwrap();
    let random = hex::decode(v.random).unwrap();
    let threshold = NonZeroU8::new(v.m).unwrap();
    assert_eq!(v.splits.len(), usize::from(v.n), "{}", v.name);

    // The split: the shares are the vector's, and R is all that was drawn.
    let mut rng = CountingRNG { inner: FixedSeedRNG::new(&random), drawn: 0 };
    let mut shares = vec![vec![0u8; secret.len() + 1]; usize::from(v.n)];
    let mut buffers: Vec<&mut [u8]> = shares.iter_mut().map(|s| s.as_mut_slice()).collect();
    let len = TSS1::<P>::split_out(&secret, threshold, &mut rng, &mut buffers).unwrap();
    assert_eq!(len, secret.len() + 1, "{}", v.name);
    assert_eq!(rng.drawn, usize::from(v.m - 1) * secret.len(), "{}: bytes of R drawn", v.name);
    for id in 1..=v.n {
        assert_eq!(shares[usize::from(id) - 1], share(v, id), "{}: share {id}", v.name);
    }

    // Appendix E's recombinations.
    assert!(!v.subsets.is_empty(), "{}", v.name);
    for ids in v.subsets {
        recombines_to::<P>(v, ids, &secret);
    }
    // Every `m` of the `n`, in increasing and in decreasing order of ID.
    for mut ids in subsets(v.n, v.m) {
        recombines_to::<P>(v, &ids, &secret);
        ids.reverse();
        recombines_to::<P>(v, &ids, &secret);
    }
    // All `n` at once: the first `m` are used.
    let all: Vec<u8> = (1..=v.n).rev().collect();
    recombines_to::<P>(v, &all, &secret);
}

#[test]
fn tss1_011b_test_vectors() {
    for v in &TV011B {
        check::<Poly011B>(v);
    }
}

#[test]
fn tss1_011d_test_vectors() {
    for v in &TV011D {
        check::<Poly011D>(v);
    }
}

/// Split over the other polynomial, a vector's R gives other shares: share 1 is the sum
/// `S_j[0] + ... + S_j[m-1]` over either, and share 2 is not.
fn split_differs_over<P: TSS1Polynomial>(v: &Vector) {
    let secret = hex::decode(v.secret).unwrap();
    let random = hex::decode(v.random).unwrap();
    let mut shares = vec![vec![0u8; secret.len() + 1]; usize::from(v.n)];
    let mut buffers: Vec<&mut [u8]> = shares.iter_mut().map(|s| s.as_mut_slice()).collect();
    let threshold = NonZeroU8::new(v.m).unwrap();
    TSS1::<P>::split_out(&secret, threshold, &mut FixedSeedRNG::new(&random), &mut buffers)
        .unwrap();
    assert_eq!(shares[0], share(v, 1), "{}", v.name);
    assert_ne!(shares[1], share(v, 2), "{} over the other polynomial", v.name);
}

/// Recombined over the other polynomial, a vector's last `m` shares do not give its secret.
fn recombination_differs_over<P: TSS1Polynomial>(v: &Vector) {
    let ids: Vec<u8> = (1..=v.n).rev().take(usize::from(v.m)).collect();
    let shares: Vec<Vec<u8>> = ids.iter().map(|&id| share(v, id)).collect();
    let refs: Vec<&[u8]> = shares.iter().map(|s| s.as_slice()).collect();
    let mut out = vec![0u8; refs[0].len() - 1];
    TSS1::<P>::recombine_out(&refs, NonZeroU8::new(v.m).unwrap(), &mut out).unwrap();
    assert_ne!(out, hex::decode(v.secret).unwrap(), "{} {ids:?} over the other polynomial", v.name);
}

#[test]
fn the_vectors_do_not_hold_over_the_other_polynomial() {
    for v in &TV011B {
        split_differs_over::<Poly011D>(v);
        recombination_differs_over::<Poly011D>(v);
    }
    for v in &TV011D {
        split_differs_over::<Poly011B>(v);
        recombination_differs_over::<Poly011B>(v);
    }
}

/// Over the IDs 1, 2 and 3 every `L_(i)(U)` is 1 in either field (`2 * 3 / (3 * 2)` and so on,
/// with no product reaching `x^8`), so three shares with those IDs recombine to their sum over
/// either polynomial: the polynomial is not checked, only usually wrong.
#[test]
fn the_ids_1_2_and_3_recombine_alike_over_either_polynomial() {
    for v in TV011B.iter().chain(TV011D.iter()).filter(|v| v.m == 3) {
        let shares: Vec<Vec<u8>> = (1..=3).map(|id| share(v, id)).collect();
        let refs: Vec<&[u8]> = shares.iter().map(|s| s.as_slice()).collect();
        let threshold = NonZeroU8::new(3).unwrap();
        let secret = hex::decode(v.secret).unwrap();
        let mut out = vec![0u8; secret.len()];
        TSS1::<Poly011B>::recombine_out(&refs, threshold, &mut out).unwrap();
        assert_eq!(out, secret, "{} over 011B", v.name);
        TSS1::<Poly011D>::recombine_out(&refs, threshold, &mut out).unwrap();
        assert_eq!(out, secret, "{} over 011D", v.name);
    }
}
