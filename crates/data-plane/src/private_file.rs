//! Private JSON publication for users and local runtime data (INV-06, INV-08).
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};

pub(crate) fn publish(path: &Path, tmp: &Path, data: &[u8], durable: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // A previous process may have crashed with the same PID. Never open its
    // file for truncation: it may have different permissions or be a link.
    let alternate;
    let tmp = if tmp == path || tmp.is_file() || tmp.is_symlink() {
        alternate = path.with_extension(format!(
            "tmp.{}.{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        alternate.as_path()
    } else {
        tmp
    };
    let mut file = options.open(tmp)?;
    let result = (|| {
        file.write_all(data)?;
        file.write_all(b"\n")?;
        if durable {
            file.sync_all()?;
        }
        drop(file);
        fs::rename(tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
