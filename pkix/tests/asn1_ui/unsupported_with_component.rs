use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix_derive::Asn1;

#[derive(Asn1)]
struct Field<'a> {
    #[asn1(constraint = "WITH COMPONENTS { a PRESENT }")]
    value: OctetString<'a>,
}

fn main() {}
