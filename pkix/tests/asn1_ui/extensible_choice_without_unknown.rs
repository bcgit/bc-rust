use bouncycastle_pkix::asn1::{Any, Int};
use bouncycastle_pkix_derive::Asn1;

// The catch-all must be named `Unknown`; `Other` is an error rather than an accident.
#[derive(Asn1)]
#[asn1(extensible)]
enum Choice<'a> {
    A(Int<'a>),
    Other(Any<'a>),
}

fn main() {}
