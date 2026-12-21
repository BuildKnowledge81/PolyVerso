//! Paths, external tools and other small helpers.

use std::path::PathBuf;
use std::process::Command;

/// The folder PolyVerso keeps its files in: next to the .exe, so the app is
/// portable (pairings, captures and screenshots live beside it). Falls back to
/// the current folder when the executable's location is unknown.
pub fn app_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn app_file(name: &str) -> PathBuf {
    app_dir().join(name)
}

/// Find ffmpeg / ffplay: next to the .exe first, then on PATH.
pub fn which_tool(name: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let local = app_dir().join(&exe);
    if local.is_file() {
        return Some(local);
    }
    which::which(name).ok()
}

/// Stop helper programs (ffmpeg) from flashing a console window on Windows.
pub fn hidden_command(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// `20261207_094512PM`: 12-hour clock with AM/PM, as the Python build named files.
pub fn stamp_now() -> String {
    chrono::Local::now().format("%Y%m%d_%I%M%S%p").to_string()
}

/// Format an fps value the way the Python build passed it to ffmpeg (`30.0`).
pub fn fps_arg(fps: f64) -> String {
    if fps.fract() == 0.0 {
        format!("{fps:.1}")
    } else {
        format!("{fps}")
    }
}

/// Open a file with its default app (Windows: Explorer hands it to the player).
pub fn open_with_default_app(path: &std::path::Path) {
    #[cfg(windows)]
    {
        let _ = Command::new("explorer").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
}
