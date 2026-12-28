//! Raccourci cliquable qui ouvre Aplomb Watch (`aplomb watch`), pour une personne qui
//! n'ouvre jamais de terminal. Un double-clic suffit ; la preuve de présence (Touch ID,
//! fenêtre polkit, ou la phrase de passe) reste demandée comme pour la commande elle-même —
//! ce raccourci ne contourne rien, il évite seulement d'avoir à taper la commande.

use std::path::PathBuf;

fn arguments(compte: Option<&str>, url: &str) -> Vec<String> {
    let mut args = vec!["watch".to_string()];
    if let Some(c) = compte {
        args.push("--compte".into());
        args.push(c.into());
    }
    if url != "http://127.0.0.1:7701" {
        args.push("--url".into());
        args.push(url.into());
    }
    args
}

fn chemin_aplomb() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("binaire aplomb introuvable : {e}"))
}

pub fn installer(compte: Option<&str>, url: &str) -> Result<(), String> {
    let aplomb = chemin_aplomb()?;
    let args = arguments(compte, url);
    #[cfg(target_os = "macos")]
    {
        installer_macos(&aplomb, &args)
    }
    #[cfg(target_os = "linux")]
    {
        installer_linux(&aplomb, &args)
    }
    #[cfg(target_os = "windows")]
    {
        installer_windows(&aplomb, &args)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (aplomb, args);
        Err("pas de raccourci cliquable prévu sur ce système : utiliser `aplomb watch` directement".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_par_defaut() {
        assert_eq!(arguments(None, "http://127.0.0.1:7701"), vec!["watch".to_string()]);
    }

    #[test]
    fn arguments_compte_et_url_non_defaut() {
        assert_eq!(
            arguments(Some("brice"), "http://127.0.0.1:9000"),
            vec!["watch", "--compte", "brice", "--url", "http://127.0.0.1:9000"]
        );
    }
}

#[cfg(target_os = "macos")]
fn installer_macos(aplomb: &std::path::Path, args: &[String]) -> Result<(), String> {
    let maison = std::env::var("HOME").map_err(|_| "HOME non défini".to_string())?;
    let app = PathBuf::from(&maison).join("Applications").join("Aplomb Watch.app");
    let macos = app.join("Contents/MacOS");
    std::fs::create_dir_all(&macos).map_err(|e| e.to_string())?;
    let ligne = args.iter().map(|a| format!("'{}'", a.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" ");
    let script = format!("#!/bin/sh\nexec '{}' {}\n", aplomb.display().to_string().replace('\'', "'\\''"), ligne);
    std::fs::write(macos.join("lanceur"), script).map_err(|e| e.to_string())?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(macos.join("lanceur"), std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    let plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
  <key>CFBundleExecutable</key><string>lanceur</string>\n\
  <key>CFBundleName</key><string>Aplomb Watch</string>\n\
  <key>CFBundleIdentifier</key><string>com.aplomb.watch</string>\n\
  <key>CFBundlePackageType</key><string>APPL</string>\n\
  <key>LSUIElement</key><true/>\n\
</dict></plist>\n";
    std::fs::write(app.join("Contents/Info.plist"), plist).map_err(|e| e.to_string())?;
    println!("raccourci installé : {}", app.display());
    Ok(())
}

#[cfg(target_os = "linux")]
fn installer_linux(aplomb: &std::path::Path, args: &[String]) -> Result<(), String> {
    let maison = std::env::var("HOME").map_err(|_| "HOME non défini".to_string())?;
    let dossier = PathBuf::from(&maison).join(".local/share/applications");
    std::fs::create_dir_all(&dossier).map_err(|e| e.to_string())?;
    let echapper = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut exec = format!("\"{}\"", echapper(&aplomb.display().to_string()));
    for a in args {
        exec.push_str(&format!(" \"{}\"", echapper(a)));
    }
    let entree = format!(
        "[Desktop Entry]\nType=Application\nName=Aplomb Watch\nComment=Ouvre le tableau de bord d'Aplomb (Aplomb Watch)\nExec={exec}\nTerminal=false\nCategories=Utility;Security;\n"
    );
    let chemin = dossier.join("aplomb-watch.desktop");
    std::fs::write(&chemin, entree).map_err(|e| e.to_string())?;
    // Apparaît dans le menu des applications sans le geste « Autoriser le lancement » qu'exige
    // un .desktop posé sur le Bureau : ~/.local/share/applications est un dossier de confiance.
    let _ = std::process::Command::new("update-desktop-database").arg(&dossier).status();
    println!("raccourci installé : {} (menu des applications)", chemin.display());
    Ok(())
}

#[cfg(target_os = "windows")]
fn installer_windows(aplomb: &std::path::Path, args: &[String]) -> Result<(), String> {
    let echapper = |s: &str| s.replace('\'', "''");
    let cible = echapper(&aplomb.display().to_string());
    let arguments = args.iter().map(|a| echapper(a)).collect::<Vec<_>>().join(" ");
    let commande = format!(
        "$d=[Environment]::GetFolderPath('Desktop'); \
         $s=(New-Object -ComObject WScript.Shell).CreateShortcut(\"$d\\Aplomb Watch.lnk\"); \
         $s.TargetPath='{cible}'; $s.Arguments='{arguments}'; $s.WindowStyle=7; $s.Save()"
    );
    let statut = std::process::Command::new("powershell").args(["-NoProfile", "-Command", &commande]).status().map_err(|e| e.to_string())?;
    if !statut.success() {
        return Err("powershell a refusé de créer le raccourci".into());
    }
    println!("raccourci installé : Aplomb Watch.lnk (Bureau). La console s'affiche brièvement à l'ouverture : limite connue, sans gravité.");
    Ok(())
}
