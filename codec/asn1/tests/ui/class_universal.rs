use bouncycastle_asn1_derive::Asn1;

#[derive(Asn1)]
struct S {
    #[asn1(implicit = 2, class = universal)]
    a: u8,
}

#[derive(Asn1)]
struct T {
    #[asn1(class = application)]
    a: u8,
}

fn main() {}
