use anyhow::{Result, ensure};
use windows_sys::Win32::UI::{Controls::Dialogs::*, Input::KeyboardAndMouse::GetActiveWindow};

/// Native modal picker on the UI thread. No shell, CWD change or recent-file entry.
pub fn choose_executable() -> Result<Option<String>> {
    // OFN_NOCHANGEDIR is ignored by GetOpenFileNameW on Windows; save and restore CWD explicitly.
    struct RestoreCwd(Option<std::path::PathBuf>);
    impl Drop for RestoreCwd {
        fn drop(&mut self) {
            if let Some(dir) = &self.0 {
                let _ = std::env::set_current_dir(dir);
            }
        }
    }
    let _restore_cwd = RestoreCwd(std::env::current_dir().ok());
    let mut buffer = vec![0u16; 32768];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: unsafe { GetActiveWindow() },
        lpstrFilter: windows_sys::core::w!("Executable files (*.exe)\0*.exe\0\0"),
        lpstrFile: buffer.as_mut_ptr(),
        nMaxFile: buffer.len() as u32,
        lpstrTitle: windows_sys::core::w!("Choose an application"),
        Flags: OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT,
        ..Default::default()
    };
    // The buffer/filter and owner window remain live for the modal call.
    if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
        let error = unsafe { CommDlgExtendedError() };
        ensure!(error == 0, "Could not select the file ({error})");
        return Ok(None);
    }
    let end = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
    let path = String::from_utf16(&buffer[..end])?;
    ensure!(
        std::path::Path::new(&path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe")),
        "Select an .exe file"
    );
    Ok(Some(path))
}
