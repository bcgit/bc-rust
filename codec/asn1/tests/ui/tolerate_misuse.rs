use bouncycastle_asn1_derive::Asn1;

#[derive(Asn1)]
#[asn1(tolerate(encoded_default))]
enum Choice {
    A(u8),
}

#[derive(Asn1)]
#[asn1(tolerate(none))]
struct NoneOnContainer {
    a: u8,
}

#[derive(Asn1)]
struct Mixed {
    #[asn1(default = 0u8, tolerate(none, encoded_default))]
    a: u8,
}

fn main() {}
