#[test]
fn derive_compile_failures() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/asn1_ui/*.rs");
}
