//! **Preuve de présence** : la personne devant le poste confirme une opération sensible,
//! d'un geste que l'agent ne peut pas faire à sa place, même sous le même utilisateur.
//!
//! - macOS : Touch ID (ou le mot de passe de session, dans la fenêtre du système) ;
//! - Linux : le mot de passe de session, dans la fenêtre native de l'agent polkit du bureau
//!   (GNOME, KDE…) — pas de dépendance à installer, c'est le système qui vérifie ;
//! - Windows, ou Linux sans agent polkit (poste sans bureau graphique, session SSH) : pas
//!   encore (Windows Hello est prévu) ; l'appelant retombe sur la phrase de passe.

/// Issue d'une demande de présence.
#[derive(Debug, PartialEq)]
pub enum Presence {
    Confirmee,
    Refusee(String),
    /// Aucun moyen sur ce poste : l'appelant demande la phrase de passe.
    Indisponible,
}

#[cfg(target_os = "macos")]
pub fn confirmer(raison: &str) -> Presence {
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};

    let politique = LAPolicy::DeviceOwnerAuthentication;
    // SAFETY : appels documentés de LocalAuthentication ; le bloc ne capture qu'un canal.
    unsafe {
        let contexte = LAContext::new();
        if contexte.canEvaluatePolicy_error(politique).is_err() {
            return Presence::Indisponible;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let reponse = RcBlock::new(move |ok: Bool, erreur: *mut NSError| {
            let motif = if erreur.is_null() { String::new() } else { (*erreur).localizedDescription().to_string() };
            let _ = tx.send((ok.as_bool(), motif));
        });
        contexte.evaluatePolicy_localizedReason_reply(politique, &NSString::from_str(raison), &reponse);
        match rx.recv_timeout(std::time::Duration::from_secs(120)) {
            Ok((true, _)) => Presence::Confirmee,
            Ok((false, motif)) => Presence::Refusee(motif),
            Err(_) => Presence::Refusee("délai dépassé".into()),
        }
    }
}

/// Fenêtre d'authentification native de l'agent polkit (celui du bureau GNOME, KDE…) : le
/// mot de passe de session y est vérifié par le système, jamais lu par nous. `pkexec true`
/// ne fait rien d'autre qu'exécuter `true` : aucun privilège supplémentaire n'est demandé,
/// seule l'authentification compte. Sans agent polkit lancé (poste sans bureau graphique,
/// session SSH) : indisponible, comme avant la bascule vers la phrase de passe.
#[cfg(target_os = "linux")]
pub fn confirmer(_raison: &str) -> Presence {
    match std::process::Command::new("pkexec").arg("true").status() {
        Ok(s) if s.success() => Presence::Confirmee,
        // 126 : authentification refusée ou annulée (voir pkexec(1)). Tout le reste (agent
        // ou pkexec absent, 127/125, ou l'appel n'a pas pu se lancer) : indisponible.
        Ok(s) if s.code() == Some(126) => Presence::Refusee("authentification refusée ou annulée".into()),
        _ => Presence::Indisponible,
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn confirmer(_raison: &str) -> Presence {
    Presence::Indisponible
}
