//! What the streaming examples share: a directory to work in and a file of content.

use std::error::Error;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// Runs `run` in a directory of its own under the system's temporary one, and removes
/// the directory whatever `run` returns, and if it panics.
pub fn in_temp_dir(
    name: &str,
    run: impl FnOnce(&Path) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    struct Removed(PathBuf);
    impl Drop for Removed {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = Removed(std::env::temp_dir().join(format!("{name}-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0)?;
    run(&dir.0)
}

/// Writes 64 MiB of content to `path`.
pub fn write_content(path: &Path) -> std::io::Result<()> {
    let block: Vec<u8> = (0..1 << 20).map(|i: u32| (i * 31 + i / 251) as u8).collect();
    let mut file = BufWriter::new(File::create(path)?);
    for _ in 0..64 {
        file.write_all(&block)?;
    }
    file.flush()
}
