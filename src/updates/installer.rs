use super::{MAX_EXE_SIZE, Staged, validate_pe, verify_file};
use crate::platform::{
    replace_file,
    windows::update::{self, Parent},
};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn copy_new(source: &Path, destination: &Path) -> Result<()> {
    ensure!(
        !super::is_reparse(source),
        "The update must not be a link to another file"
    );
    let mut input = fs::File::open(source)?.take(MAX_EXE_SIZE + 1);
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let written = std::io::copy(&mut input, &mut output)?;
    ensure!(written <= MAX_EXE_SIZE, "The update file is too large");
    output.sync_all()?;
    Ok(())
}

/// Prepare while the current routing session continues. Only after the helper
/// is ready does the UI exit and join its routing worker. The helper waits for
/// that process to terminate before replacing the EXE; the saved routing state
/// is preserved, so the new process restores enabled routing normally.
pub fn prepare(staged: &Staged) -> Result<()> {
    verify_file(&staged.payload(), &staged.release.sha256)?;
    validate_pe(&staged.payload())?;
    let current = std::env::current_exe()?;
    let helper = staged.directory.join("updater.exe");
    if !helper.exists() {
        copy_new(&current, &helper)?;
    }
    ensure!(
        !super::is_reparse(&helper),
        "The update helper must not be a link"
    );
    // Keep a read-only share lock on updater.exe across verification and spawn
    // so another process cannot overwrite or swap it in a TOCTOU window.
    use std::os::windows::fs::OpenOptionsExt;
    let mut helper_lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(&helper)?;
    ensure!(
        update::sha256_file(&mut helper_lock)? == update::sha256(&current)?,
        "The update helper is corrupt"
    );
    let creation = update::current_created()?;
    for name in ["ready", "error.txt"] {
        let path = staged.directory.join(name);
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    let arguments = [
        OsString::from("--apply-update"),
        std::process::id().to_string().into(),
        creation.to_string().into(),
        staged.release.sha256.clone().into(),
    ];
    let mut child = update::spawn_hidden(&helper, &arguments)?;
    drop(helper_lock);
    let started = Instant::now();
    let result = (|| {
        loop {
            if staged.directory.join("ready").is_file() {
                return Ok(());
            }
            if let Some(status) = child.try_wait()? {
                let error = read_error(&staged.directory)
                    .unwrap_or_else(|| format!("The update helper exited with status {status}"));
                anyhow::bail!(error);
            }
            ensure!(
                started.elapsed() < Duration::from_secs(20),
                "The update helper did not confirm it was ready"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    })();
    if result.is_err() {
        // Until readiness/parent exit this child can only be copying a temporary
        // sibling. Stop our own helper before a retry can reuse its marker.
        if child.try_wait()?.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ =
            fs::remove_file(current.with_extension(format!("true-proxy-new-{}.exe", child.id())));
        let _ = fs::remove_file(staged.directory.join("ready"));
    }
    result
}

fn read_error(directory: &Path) -> Option<String> {
    let mut file = fs::File::open(directory.join("error.txt")).ok()?.take(4096);
    let mut text = String::new();
    file.read_to_string(&mut text).ok()?;
    Some(text)
}

fn replace_and_launch(
    target: &Path,
    replacement: &Path,
    backup: &Path,
    expected_old: &str,
    launch: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    verify_file(target, expected_old)?;
    copy_new(target, backup)?;
    verify_file(backup, expected_old)?;
    replace_file(replacement, target)?;
    if let Err(error) = launch(target) {
        // The verified backup may be on another volume. Restore through a new
        // sibling of the target, then use the same atomic replacement operation.
        copy_new(backup, replacement)?;
        verify_file(replacement, expected_old)?;
        replace_file(replacement, target).context("Could not restore the previous executable")?;
        return Err(error)
            .context("Could not start the new version. The previous executable was restored.");
    }
    Ok(())
}

pub fn apply(pid: u32, creation: u64, digest: &str) -> Result<()> {
    let helper = std::env::current_exe()?;
    ensure!(
        helper.file_name() == Some(std::ffi::OsStr::new("updater.exe")),
        "Invalid update helper"
    );
    let directory = helper
        .parent()
        .context("Could not find the updates directory")?;
    let result = apply_inner(&helper, directory, pid, creation, digest);
    if let Err(error) = &result
        && !super::is_reparse(directory)
    {
        let error_path = directory.join("error.txt");
        if error_path.exists() && !super::is_reparse(&error_path) {
            let _ = fs::remove_file(&error_path);
        }
        if let Ok(mut file) = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&error_path)
        {
            let _ = write!(file, "{error:#}");
        }
    }
    result
}

fn apply_inner(
    helper: &Path,
    directory: &Path,
    pid: u32,
    creation: u64,
    digest: &str,
) -> Result<()> {
    super::validate_digest(digest)?;
    ensure!(!super::is_reparse(directory), "Invalid updates directory");
    let parent = Parent::open(pid, creation)?;
    // The destination is obtained from an OS process handle, never from a job
    // file or a target-path command argument. It must be this exact old binary.
    let old_hash = update::sha256(helper)?;
    ensure!(
        !super::is_reparse(&parent.image),
        "Cannot update a link to an executable"
    );
    verify_file(&parent.image, &old_hash)?;
    let payload = directory.join("payload.exe");
    verify_file(&payload, digest)?;
    validate_pe(&payload)?;
    let replacement = replacement_path(&parent.image);
    let backup = directory.join("previous.exe");
    ensure!(
        !backup.exists(),
        "A previous update attempt already created a backup"
    );
    copy_new(&payload, &replacement)?;
    let result = (|| {
        verify_file(&replacement, digest)?;
        let mut ready = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join("ready"))?;
        ready.write_all(b"ready")?;
        ready.sync_all()?;
        parent.wait()?;
        verify_file(&replacement, digest)?;
        replace_and_launch(&parent.image, &replacement, &backup, &old_hash, |target| {
            let health = update::HealthEvent::create()?;
            let mut child = update::spawn_hidden(
                target,
                &[OsString::from("--update-health"), health.name().into()],
            )?;
            if let Err(error) = health.wait(&mut child) {
                // Stop only the process we just launched before restoring its EXE.
                // Ignore a benign kill error if the child already exited in the race window.
                if child.try_wait()?.is_none() {
                    let _ = child.kill();
                }
                let _ = child.wait();
                return Err(error);
            }
            Ok(())
        })
    })();
    let _ = fs::remove_file(&replacement);
    if result.is_err() && backup.exists() {
        // On a copy/launch error after shutdown, reopen the preserved old app.
        // No routing state is changed by the helper.
        if update::sha256(&parent.image).is_ok_and(|hash| hash == old_hash) {
            let _ = update::spawn_hidden(&parent.image, &[]);
        }
    }
    result
}

fn replacement_path(target: &Path) -> PathBuf {
    target.with_extension(format!("true-proxy-new-{}.exe", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_restart_restores_old_executable_and_keeps_backup() {
        let root = std::env::temp_dir().join(format!("true-proxy-install-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let (target, replacement, backup) = (
            root.join("app.exe"),
            root.join("new.exe"),
            root.join("previous.exe"),
        );
        fs::write(&target, b"old").unwrap();
        fs::write(&replacement, b"new").unwrap();
        let old = update::sha256(&target).unwrap();
        let result = replace_and_launch(&target, &replacement, &backup, &old, |path| {
            assert_eq!(fs::read(path).unwrap(), b"new");
            anyhow::bail!("simulated launch failure")
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read(&backup).unwrap(), b"old");
        fs::remove_file(&backup).unwrap();
        fs::write(&replacement, b"new").unwrap();
        replace_and_launch(&target, &replacement, &backup, &old, |_| Ok(())).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(fs::read(&backup).unwrap(), b"old");
        fs::remove_file(target).unwrap();
        fs::remove_file(backup).unwrap();
        fs::remove_dir(root).unwrap();
    }
    #[test]
    fn changed_target_or_existing_backup_cannot_be_overwritten() {
        let root =
            std::env::temp_dir().join(format!("true-proxy-install-guard-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let (target, replacement, backup) = (
            root.join("app.exe"),
            root.join("new.exe"),
            root.join("previous.exe"),
        );
        fs::write(&target, b"old").unwrap();
        fs::write(&replacement, b"new").unwrap();
        let old = update::sha256(&target).unwrap();
        fs::write(&target, b"changed").unwrap();
        assert!(
            replace_and_launch(&target, &replacement, &backup, &old, |_| panic!(
                "must not launch"
            ))
            .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), b"changed");
        fs::write(&target, b"old").unwrap();
        fs::write(&backup, b"existing").unwrap();
        assert!(
            replace_and_launch(&target, &replacement, &backup, &old, |_| panic!(
                "must not launch"
            ))
            .is_err()
        );
        assert_eq!(fs::read(&backup).unwrap(), b"existing");
        assert_eq!(fs::read(&target).unwrap(), b"old");
        for path in [target, replacement, backup] {
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir(root).unwrap();
    }
}
