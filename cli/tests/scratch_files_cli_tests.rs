//! The scratch files and directories the CLI tests share (`common`): each is under the system's
//! temporary directory, is distinct from every other, and is removed when the test that made
//! it returns and when that test panics.

mod common;
use common::{ScratchDir, temp_file, temp_path};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

#[test]
fn a_temp_file_is_removed_when_dropped() {
    let file = temp_file("dropped", b"contents");
    let path = PathBuf::from(&*file);
    assert!(path.starts_with(std::env::temp_dir()));
    assert_eq!(std::fs::read(&path).unwrap(), b"contents");
    assert_eq!(format!("{file}"), path.to_str().unwrap());
    drop(file);
    assert!(!path.exists());
}

#[test]
fn a_temp_file_is_removed_by_a_panic() {
    let mut path = None;
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let file = temp_file("panicked", b"contents");
        path = Some(PathBuf::from(&*file));
        assert!(path.as_ref().unwrap().exists());
        panic!("a failing test");
    }));
    assert!(panicked.is_err());
    assert!(!path.unwrap().exists());
}

/// A path has no file until something makes one, and a file made there is removed with it.
#[test]
fn a_temp_path_has_no_file_and_removes_one_made_there() {
    let missing = temp_path("missing");
    let path = PathBuf::from(&*missing);
    assert!(!path.exists());
    drop(missing);

    let made = temp_path("made");
    let path = PathBuf::from(&*made);
    std::fs::write(&path, b"written by a command").unwrap();
    drop(made);
    assert!(!path.exists());
}

#[test]
fn a_scratch_directory_is_removed_when_dropped() {
    let dir = ScratchDir::new();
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
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let dir = ScratchDir::new();
        std::fs::write(dir.join("file"), b"contents").unwrap();
        path = Some(dir.to_path_buf());
        panic!("a failing test");
    }));
    assert!(panicked.is_err());
    assert!(!path.unwrap().exists());
}

#[test]
fn scratch_paths_of_one_name_are_distinct() {
    let (one, other) = (temp_file("same", b""), temp_file("same", b""));
    assert_ne!(*one, *other);
    let (one, other) = (ScratchDir::new(), ScratchDir::new());
    assert_ne!(Path::new(&*one), Path::new(&*other));
}
