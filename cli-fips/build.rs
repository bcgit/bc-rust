//! Sets `bc_approved_only`, which the `cli/src` modules this crate compiles in check to leave out
//! every subcommand, and every action of one, that is not an approved service of the module.

fn main() {
    // The shared `cli/src/commands.rs` names the full CLI's `fips` feature, which this crate,
    // always a FIPS build, does not have.
    println!("cargo:rustc-check-cfg=cfg(feature, values(\"fips\"))");
    println!("cargo:rustc-cfg=bc_approved_only");
}
