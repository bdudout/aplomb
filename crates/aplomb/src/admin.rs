//! Outils d'administration en ligne de commande :
//! - `aplomb compte nouveau` — crée un compte (clé ed25519) et l'ajoute au fichier de comptes ;
//! - `aplomb admin <operation>` — envoie une requête signée par la clé du compte.
//!
//! Les clés privées des comptes vivent par défaut dans `~/.config/aplomb/comptes/`, hors de
//! tout dépôt, **enveloppées** par la clé maîtresse (phrase de passe) : les lire ne donne que
//! du chiffré (le profil C refuse en outre à l'agent de les lire).
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aplomb_core::autorite::{requete_complete, Compte, FichierComptes, Operation, Role};
use serde_json::Value;

/// Dossier par défaut des clés privées des comptes.
pub fn dossier_cles() -> PathBuf {
    crate::cle_maitresse::dossier_config().join("comptes")
}

pub fn nouveau_compte(id: &str, roles: &[Role], dossier: &Path, fichier: &Path) -> Result<(), String> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("identifiant : lettres, chiffres, - et _ seulement".into());
    }
    if roles.is_empty() {
        return Err("au moins un --role (lecteur, operateur, approbateur)".into());
    }
    let mut comptes = match std::fs::read_to_string(fichier) {
        Ok(t) => serde_yaml::from_str::<FichierComptes>(&t).map_err(|e| e.to_string())?,
        Err(_) => FichierComptes { comptes: Vec::new(), signatures: Vec::new(), identite: Default::default() },
    };
    if comptes.comptes.iter().any(|c| c.id == id) {
        return Err(format!("le compte {id} existe déjà"));
    }
    std::fs::create_dir_all(dossier).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dossier, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let mut graine = [0u8; 32];
    getrandom::getrandom(&mut graine).map_err(|e| e.to_string())?;
    let cle = ed25519_dalek::SigningKey::from_bytes(&graine);
    let chemin = dossier.join(format!("{id}.cle"));
    crate::cle_maitresse::ecrire_cle_privee(&chemin, &format!("compte:{id}"), &cle)?;
    // La liste change : les signatures de la gouvernance ne la couvrent plus.
    let etaient_signes = !comptes.signatures.is_empty();
    comptes.signatures.clear();
    comptes.comptes.push(Compte {
        id: id.into(),
        roles: roles.to_vec(),
        cle_publique: hex::encode(cle.verifying_key().to_bytes()),
    });
    std::fs::write(fichier, serde_yaml::to_string(&comptes).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    println!("compte {id} ajouté à {} ; clé privée : {} (enveloppée, 0600)", fichier.display(), chemin.display());
    if etaient_signes {
        println!("la liste des comptes a changé : la faire recosigner par la gouvernance (aplomb cosigner {} --compte <id>, autant de comptes que le seuil)", fichier.display());
    }
    println!("redémarrer `aplomb serve` pour le prendre en compte");
    Ok(())
}

pub fn envoyer(
    compte: &str,
    cle: Option<&Path>,
    url: &str,
    operation: Operation,
    session: Option<String>,
    code: Option<String>,
    cible: Option<String>,
) -> Result<(), String> {
    let chemin = cle.map(Path::to_path_buf).unwrap_or_else(|| dossier_cles().join(format!("{compte}.cle")));
    let privee = crate::cle_maitresse::lire_cle_privee(&chemin, &format!("compte:{compte}"))?;
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let r = requete_complete(compte, &privee, operation, session, code, cible, t);
    let reponse: Value = match ureq::post(&format!("{url}/admin/requete")).send_json(&r) {
        Ok(rep) => rep.into_json().map_err(|e| e.to_string())?,
        Err(ureq::Error::Status(_, rep)) => {
            let v: Value = rep.into_json().unwrap_or_default();
            return Err(format!("refusé : {}", v.get("erreur").and_then(Value::as_str).unwrap_or("?")));
        }
        Err(e) => return Err(format!("superviseur injoignable sur {url} : {e} — aplomb serve est-il lancé ? (--url pour une autre adresse)")),
    };
    match reponse.get("issue").and_then(Value::as_str) {
        Some("ticket") => {
            let ticket = reponse.get("ticket").and_then(Value::as_str).unwrap_or("");
            println!("ouvrir dans les 2 minutes (lien à usage unique) :\n{url}/connexion?ticket={ticket}");
        }
        Some("gel") => println!("gel appliqué"),
        Some("degel-en-attente") => println!("dégel demandé par {compte} : un second compte doit l'approuver dans les 10 minutes avec la même commande (aplomb admin --compte <autre id> degel …)"),
        Some("degel") => println!("dégel appliqué"),
        Some("reactivation-en-attente") => println!("réactivation demandée par {compte} : un autre compte doit l'approuver dans les 10 minutes avec la même commande"),
        Some("reactivation") => println!("compte réactivé"),
        Some("changement-mandat-en-attente") => println!(
            "bascule demandée par {compte} : un second compte doit l'approuver dans les 10 minutes avec la même commande (aplomb admin --compte <autre id> changer-mandat --fichier <même chemin>)"
        ),
        Some("changement-mandat") => {
            let d = reponse.get("detail").cloned().unwrap_or_default();
            println!(
                "mandat changé : {} → {}",
                d.get("ancien_mandat").and_then(Value::as_str).unwrap_or("?"),
                d.get("nouveau_mandat").and_then(Value::as_str).unwrap_or("?")
            );
        }
        _ => println!("{reponse}"),
    }
    Ok(())
}

/// Compte par défaut d'`aplomb watch` : le seul compte dont la clé privée vit sur ce poste.
fn compte_par_defaut(dossier: &Path) -> Result<String, String> {
    let mut trouves: Vec<String> = std::fs::read_dir(dossier)
        .map_err(|_| "--compte <id> manquant : aucun compte local trouvé".to_string())?
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "cle"))
        .filter_map(|e| e.path().file_stem().map(|s| s.to_string_lossy().into_owned()))
        .collect();
    trouves.sort();
    match trouves.len() {
        0 => Err("--compte <id> manquant : aucun compte local dans ~/.config/aplomb/comptes/".into()),
        1 => Ok(trouves.remove(0)),
        _ => Err(format!("--compte <id> manquant : plusieurs comptes locaux ({})", trouves.join(", "))),
    }
}

/// Ouvre Aplomb Watch déjà connecté : demande un ticket (même preuve de présence
/// qu'`admin … connexion`, via la clé maîtresse) et l'échange dans le navigateur sans jamais
/// le passer en argument d'un processus — visible, sinon, de tout `ps` sur la machine,
/// l'agent supervisé compris, tant qu'il tourne sous le même utilisateur (niveau 1).
pub fn ouvrir_navigateur(compte: Option<&str>, cle: Option<&Path>, url: &str) -> Result<(), String> {
    let dossier = dossier_cles();
    let compte = match compte {
        Some(c) => c.to_string(),
        None => compte_par_defaut(&dossier)?,
    };
    let chemin = cle.map(Path::to_path_buf).unwrap_or_else(|| dossier.join(format!("{compte}.cle")));
    let privee = crate::cle_maitresse::lire_cle_privee(&chemin, &format!("compte:{compte}"))?;
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let r = requete_complete(&compte, &privee, Operation::Connexion, None, None, None, t);
    let reponse: Value = match ureq::post(&format!("{url}/admin/requete")).send_json(&r) {
        Ok(rep) => rep.into_json().map_err(|e| e.to_string())?,
        Err(ureq::Error::Status(_, rep)) => {
            let v: Value = rep.into_json().unwrap_or_default();
            return Err(format!("refusé : {}", v.get("erreur").and_then(Value::as_str).unwrap_or("?")));
        }
        Err(e) => return Err(format!("superviseur injoignable sur {url} : {e} — aplomb serve est-il lancé ? (--url pour une autre adresse)")),
    };
    let ticket = reponse.get("ticket").and_then(Value::as_str).ok_or_else(|| format!("réponse inattendue : {reponse}"))?;
    ouvrir_lien(&format!("{url}/connexion?ticket={ticket}"))
}

/// Ouvre un lien dans le navigateur par défaut sans jamais le donner en argument de
/// processus : il est écrit dans une page de redirection locale (dossier 0700, fichier 0600,
/// nom imprévisible), que `open`/`xdg-open` ouvre par son chemin, sans secret dans `ps`. La
/// page est effacée juste après — le temps qu'il faut au navigateur pour la lire.
fn ouvrir_lien(lien: &str) -> Result<(), String> {
    let dossier = crate::cle_maitresse::dossier_config().join("tmp");
    std::fs::create_dir_all(&dossier).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    nettoyer_redirections(&dossier);
    let mut graine = [0u8; 8];
    getrandom::getrandom(&mut graine).map_err(|e| e.to_string())?;
    let chemin = dossier.join(format!("ouvrir-{}.html", hex::encode(graine)));
    let page = format!("<!doctype html><meta http-equiv=\"refresh\" content=\"0; url='{lien}'\">");
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&chemin).map_err(|e| e.to_string())?;
        f.write_all(page.as_bytes()).map_err(|e| e.to_string())?;
    }
    let resultat = ouvrir_fichier(&chemin);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let _ = std::fs::remove_file(&chemin);
    resultat.map_err(|e| format!("impossible d'ouvrir le navigateur : {e} — lien à usage unique, déjà effacé : relancer `aplomb watch`"))
}

#[cfg(target_os = "macos")]
fn ouvrir_fichier(chemin: &Path) -> std::io::Result<()> {
    std::process::Command::new("open").arg(chemin).status().map(|_| ())
}

#[cfg(target_os = "windows")]
fn ouvrir_fichier(chemin: &Path) -> std::io::Result<()> {
    std::process::Command::new("cmd").args(["/C", "start", "", &chemin.display().to_string()]).status().map(|_| ())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn ouvrir_fichier(chemin: &Path) -> std::io::Result<()> {
    std::process::Command::new("xdg-open").arg(chemin).status().map(|_| ())
}

/// Les redirections oubliées (navigateur jamais ouvert, process interrompu) : effacées au
/// bout de 5 minutes, à la prochaine connexion.
fn nettoyer_redirections(dossier: &Path) {
    let Ok(lecture) = std::fs::read_dir(dossier) else { return };
    let seuil = SystemTime::now() - std::time::Duration::from_secs(300);
    for e in lecture.flatten() {
        let trop_vieux = e.metadata().and_then(|m| m.modified()).is_ok_and(|m| m < seuil);
        let notre_fichier = e.path().file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("ouvrir-"));
        if trop_vieux && notre_fichier {
            let _ = std::fs::remove_file(e.path());
        }
    }
}
