//! The scratch directory the tests that run another program share (`scratch_common`): it is
//! removed, with its files, when the test that made it returns and when that test panics.

use super::scratch_common;

use scratch_common::ScratchDir;

#[test]
fn a_scratch_directory_is_removed_when_dropped() {
    let dir = ScratchDir::new("bc-pkix-scratch-dir");
    let path = dir.to_path_buf();
    assert!(path.starts_with(std::env::temp_dir()));
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    std::fs::write(dir.join("file"), b"contents").unwrap();
    std::fs::create_dir(dir.join("inner")).unwrap();
    std::fs::write(dir.join("inner").join("file"), b"contents").unwrap();
    drop(dir);
    assert!(!path.exists());
}

#[test]
fn a_scratch_directory_is_removed_by_a_panic() {
    let mut path = None;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir = ScratchDir::new("bc-pkix-scratch-dir");
        std::fs::write(dir.join("file"), b"contents").unwrap();
        path = Some(dir.to_path_buf());
        panic!("a failing test");
    }));
    assert!(panicked.is_err());
    assert!(!path.unwrap().exists());
}

#[test]
fn scratch_directories_of_one_name_are_distinct() {
    let (one, other) =
        (ScratchDir::new("bc-pkix-scratch-dir"), ScratchDir::new("bc-pkix-scratch-dir"));
    assert_ne!(one.to_path_buf(), other.to_path_buf());
}
