use bouncycastle_asn1_derive::Asn1;

#[derive(Asn1)]
struct Field {
    #[asn1(constraint = "0 | 2 | 4 | 6 | 8 | 10 | 12 | 14 | 16 | 18 | 20 | 22 | 24 | 26 | 28 | 30 | 32 | 34 | 36 | 38 | 40 | 42 | 44 | 46 | 48 | 50 | 52 | 54 | 56 | 58 | 60 | 62 | 64")]
    value: u8,
}

fn main() {}
