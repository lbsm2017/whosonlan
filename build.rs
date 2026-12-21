//! Embeds the icon and version information into the Windows executable.
//!
//! Uses `rc.exe` from the Windows SDK that the MSVC toolchain already requires, so there is no
//! build dependency and no network access. If `rc.exe` cannot be found the build still succeeds,
//! just without an icon. Set `RC` to point at a specific resource compiler.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RC");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    if let Err(e) = embed() {
        println!("cargo:warning=building without an icon: {e}");
    }
}

fn embed() -> Result<(), String> {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?);
    let out = PathBuf::from(env::var("OUT_DIR").map_err(|e| e.to_string())?);
    let rc = find_rc().ok_or("rc.exe not found (install the Windows SDK or set RC)")?;

    let icon = manifest.join("assets").join("icon.ico");
    let script = out.join("app.rc");
    let res = out.join("app.res");
    fs::write(&script, resource_script(&icon)?).map_err(|e| e.to_string())?;

    let status = Command::new(&rc)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res)
        .arg(&script)
        .status()
        .map_err(|e| format!("cannot run {}: {e}", rc.display()))?;
    if !status.success() {
        return Err(format!("{} failed with {status}", rc.display()));
    }
    // link.exe accepts compiled resources as ordinary inputs.
    println!("cargo:rustc-link-arg-bins={}", res.display());
    Ok(())
}

/// Version numbers and strings come from Cargo, so the file properties always match the release.
fn resource_script(icon: &Path) -> Result<String, String> {
    let get = |k: &str| env::var(k).map_err(|e| format!("{k}: {e}"));
    let (name, version, description) = (get("CARGO_PKG_NAME")?, get("CARGO_PKG_VERSION")?, get("CARGO_PKG_DESCRIPTION")?);
    let num = |k: &str| get(k).ok().and_then(|v| v.parse::<u16>().ok()).unwrap_or(0);
    let (major, minor, patch) = (num("CARGO_PKG_VERSION_MAJOR"), num("CARGO_PKG_VERSION_MINOR"), num("CARGO_PKG_VERSION_PATCH"));
    let quoted = |s: &str| s.replace('"', "\"\"");
    let icon_path = icon.display().to_string().replace('\\', "\\\\");

    let mut rc = String::new();
    let _ = writeln!(rc, "1 ICON \"{icon_path}\"");
    let _ = writeln!(rc, "1 VERSIONINFO");
    let _ = writeln!(rc, "FILEVERSION {major},{minor},{patch},0");
    let _ = writeln!(rc, "PRODUCTVERSION {major},{minor},{patch},0");
    let _ = writeln!(rc, "FILEOS 0x40004\nFILETYPE 0x1\nBEGIN");
    let _ = writeln!(rc, " BLOCK \"StringFileInfo\"\n BEGIN\n  BLOCK \"040904B0\"\n  BEGIN");
    for (key, value) in [
        ("FileDescription", description.as_str()),
        ("ProductName", name.as_str()),
        ("InternalName", name.as_str()),
        ("OriginalFilename", &format!("{name}.exe")),
        ("FileVersion", version.as_str()),
        ("ProductVersion", version.as_str()),
    ] {
        let _ = writeln!(rc, "   VALUE \"{key}\", \"{}\"", quoted(value));
    }
    let _ = writeln!(rc, "  END\n END\n BLOCK \"VarFileInfo\"\n BEGIN\n  VALUE \"Translation\", 0x409, 1200\n END\nEND");
    Ok(rc)
}

/// `RC` if set, otherwise the newest `rc.exe` of the installed Windows 10/11 SDK for this host.
fn find_rc() -> Option<PathBuf> {
    if let Some(rc) = env::var_os("RC") {
        return Some(PathBuf::from(rc));
    }
    let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
    let base = env::var_os("ProgramFiles(x86)").map(PathBuf::from)?.join("Windows Kits").join("10").join("bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(&base)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("10.")))
        .collect();
    versions.sort();
    versions.into_iter().rev().map(|v| v.join(arch).join("rc.exe")).find(|p| p.is_file())
}
