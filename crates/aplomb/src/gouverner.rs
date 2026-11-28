//! Gouvernance en deux commandes, pour rester simple :
//! - `aplomb init` — parcours guidé : comptes, fichier de confiance, cosignature des comptes
//!   et des mandats, en une fois ;
//! - `aplomb cosigner <fichier>` — ajoute sa signature à un mandat ou au fichier de comptes,
//!   et dit qui doit encore signer.
use std::path::{Path, PathBuf};

use aplomb_core::autorite::{FichierComptes, Role};
use aplomb_core::gouvernance::{signer, Confiance, FichierConfiance, Membre, SignatureNommee};
use aplomb_core::mandat::{actualiser_empreintes, Mandat};

use crate::admin;

/// Fichier de confiance par défaut.
pub const CONFIANCE: &str = "cles/confiance.yaml";

fn lire(chemin: &Path) -> Result<String, String> {
    std::fs::read_to_string(chemin).map_err(|e| format!("{} : {e}", chemin.display()))
}

fn ecrire_yaml<T: serde::Serialize>(chemin: &Path, valeur: &T) -> Result<(), String> {
    std::fs::write(chemin, serde_yaml::to_string(valeur).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// Ajoute ou remplace la signature d'un membre.
fn poser(signatures: &mut Vec<SignatureNommee>, s: SignatureNommee) {
    signatures.retain(|x| x.id != s.id);
    signatures.push(s);
}

/// Dit où en est un artefact : qui a signé, combien il en manque, et qui peut encore signer.
fn etat(confiance: Option<&Confiance>, membres: &[String], octets: &[u8], signatures: &[SignatureNommee]) -> String {
    let Some(c) = confiance else { return format!("{} signature(s)", signatures.len()) };
    let valides = c.signataires_valides(octets, signatures);
    if valides.len() >= c.seuil() {
        return format!("prêt : {} ({}/{})", valides.join(", "), valides.len(), c.seuil());
    }
    let restants: Vec<&String> = membres.iter().filter(|m| !valides.contains(m)).collect();
    format!(
        "{}/{} : encore {} signature(s), parmi : {}",
        valides.len(),
        c.seuil(),
        c.seuil() - valides.len(),
        restants.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
    )
}

fn charger_confiance(chemin: &Path) -> Result<Option<(Confiance, Vec<String>)>, String> {
    if !chemin.exists() {
        return Ok(None);
    }
    let texte = lire(chemin)?;
    let f: FichierConfiance = serde_yaml::from_str(&texte).map_err(|e| e.to_string())?;
    let membres = f.membres.iter().map(|m| m.id.clone()).collect();
    Ok(Some((Confiance::nouvelle(f)?, membres)))
}

/// Ajoute la signature du compte à un mandat ou au fichier de comptes.
pub fn cosigner(fichier: &Path, compte: &str, cle: Option<&Path>, confiance: &Path, accepter_regression: bool) -> Result<(), String> {
    let chemin_cle = cle.map(Path::to_path_buf).unwrap_or_else(|| admin::dossier_cles().join(format!("{compte}.cle")));
    let privee = crate::cle_maitresse::lire_cle_privee(&chemin_cle, &format!("compte:{compte}"))?;
    let conf = charger_confiance(confiance)?;
    let (c, membres) = match &conf {
        Some((c, m)) => (Some(c), m.clone()),
        None => (None, Vec::new()),
    };
    if !membres.is_empty() && !membres.iter().any(|m| m == compte) {
        return Err(format!("{compte} n'est pas membre de la gouvernance ({})", membres.join(", ")));
    }
    let texte = lire(fichier)?;
    let valeur: serde_yaml::Value = serde_yaml::from_str(&texte).map_err(|e| e.to_string())?;
    let statut = if valeur.get("campagne").is_some() {
        let mut c: CampagneRevue = serde_yaml::from_value(valeur).map_err(|e| e.to_string())?;
        let o = c.octets_signes();
        poser(&mut c.signatures, signer(compte, &privee, &o));
        ecrire_yaml(fichier, &c)?;
        format!("campagne de revue des comptes cosignée par {compte} — {}", etat(c_conf(&conf), &membres, &o, &c.signatures))
    } else if valeur.get("comptes").is_some() {
        let mut f: FichierComptes = serde_yaml::from_value(valeur).map_err(|e| e.to_string())?;
        let o = f.octets_signes();
        poser(&mut f.signatures, signer(compte, &privee, &o));
        ecrire_yaml(fichier, &f)?;
        format!("comptes cosignés par {compte} — {}", etat(c, &membres, &o, &f.signatures))
    } else {
        let mut m: Mandat = serde_yaml::from_value(valeur).map_err(|e| e.to_string())?;
        // Non-régression avant de signer (EF-H4) : le jeu du profil, sans juge.
        let evaluation = crate::evaluer::controler_avant_cosignature(fichier, accepter_regression)?;
        let journalises = aplomb_core::evaluation::points_en_journalisation(&m);
        if !journalises.is_empty() {
            println!(
                "attention : point(s) de collecte en journalisation, leurs actions passent même refusées, seul le gel les arrête : {}",
                journalises.join(", ")
            );
        }
        let dossier = fichier.parent().unwrap_or(Path::new("."));
        if actualiser_empreintes(&mut m, dossier)? {
            println!("règles modifiées depuis la dernière signature : les signatures précédentes sont retirées");
        }
        m.signature = None;
        let o = m.octets_signes();
        poser(&mut m.signatures, signer(compte, &privee, &o));
        ecrire_yaml(fichier, &m)?;
        if let Some(r) = &evaluation {
            crate::evaluer::enregistrer_reference(fichier, r)?;
        }
        format!("mandat {} v{} cosigné par {compte} — {}", m.id, m.version, etat(c, &membres, &o, &m.signatures))
    };
    println!("{statut}");
    Ok(())
}

/// Identifiant proposé quand `init` n'en reçoit pas : l'utilisateur du poste.
pub fn membre_par_defaut() -> String {
    let u: String = std::env::var("USER").unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if u.is_empty() { "admin".into() } else { u }
}

/// Parcours guidé : tout ce qu'il faut pour un premier `aplomb serve`, en une commande.
///
/// Une personne (défaut) : **mode seul**, seuil 1 ; elle opère et approuve. Deux personnes
/// ou plus : quatre yeux, seuil 2 ; la première opère, les autres approuvent.
pub fn init(membres: &[String], comptes: &Path, mandats: &[PathBuf], confiance: &Path) -> Result<(), String> {
    let membres: Vec<String> = if membres.is_empty() { vec![membre_par_defaut()] } else { membres.to_vec() };
    let mut vus = std::collections::HashSet::new();
    if let Some(d) = membres.iter().find(|m| !vus.insert(*m)) {
        return Err(format!("membre {d} indiqué deux fois : les membres doivent être distincts"));
    }
    let seul = membres.len() == 1;
    let seuil = if seul { 1 } else { aplomb_core::gouvernance::SEUIL_QUATRE_YEUX };
    // 0. Phrase de passe : à la première installation, elle protège la clé maîtresse.
    if !crate::cle_maitresse::chemin().exists() {
        crate::cle_maitresse::initialiser()?;
    }
    // 1. Comptes : créés s'ils n'existent pas (seul : opère et approuve ; sinon le premier
    // opère, les autres approuvent).
    let existants: FichierComptes = match std::fs::read_to_string(comptes) {
        Ok(t) => serde_yaml::from_str(&t).map_err(|e| e.to_string())?,
        Err(_) => FichierComptes { comptes: Vec::new(), signatures: Vec::new(), identite: Default::default() },
    };
    for (i, id) in membres.iter().enumerate() {
        if !existants.comptes.iter().any(|c| &c.id == id) {
            let roles: &[Role] = if seul { &[Role::Operateur, Role::Approbateur] } else if i == 0 { &[Role::Operateur] } else { &[Role::Approbateur] };
            admin::nouveau_compte(id, roles, &admin::dossier_cles(), comptes)?;
        }
    }
    // 2. Fichier de confiance : les membres et le seuil.
    let f: FichierComptes = serde_yaml::from_str(&lire(comptes)?).map_err(|e| e.to_string())?;
    if confiance.exists() {
        println!("{} existe déjà : conservé", confiance.display());
    } else {
        let membres_conf = membres
            .iter()
            .map(|id| {
                let c = f.comptes.iter().find(|c| &c.id == id).ok_or(format!("compte {id} introuvable"))?;
                Ok(Membre { id: id.clone(), cle_publique: c.cle_publique.clone() })
            })
            .collect::<Result<Vec<_>, String>>()?;
        if let Some(d) = confiance.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        ecrire_yaml(confiance, &FichierConfiance { seuil, membres: membres_conf })?;
        println!("fichier de confiance créé : {} (seuil {seuil}{})", confiance.display(), if seul { ", mode seul" } else { ", quatre yeux" });
    }
    // 3. Cosignatures : comptes et mandats, par autant de membres que le seuil.
    for id in membres.iter().take(seuil) {
        cosigner(comptes, id, None, confiance, false)?;
        for m in mandats {
            cosigner(m, id, None, confiance, false)?;
        }
    }
    println!();
    let binaire = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "aplomb".into());
    match mandats.first() {
        Some(m) => {
            println!("Prêt. Lancer : {binaire} serve --mandat {}", m.display());
            println!("Puis brancher l'agent (hook) : voir README, étape « brancher l'agent » ; clé publique du superviseur : cles/reponses.pub (créée au premier serve).");
            println!("Aplomb Watch : {binaire} admin --compte {} connexion", membres[0]);
        }
        None => println!(
            "Prêt, mais aucun mandat dans mandats/ : copier un exemple (cp <clone>/exemples/mandat.yaml mandats/mon-projet.yaml), \
             mettre dans perimetre.racine le chemin absolu du dépôt, puis {binaire} cosigner mandats/mon-projet.yaml --compte {}",
            membres[0]
        ),
    }
    if seul {
        println!(
            "Mode seul : {} signe, gèle et dégèle sans second regard. Pour durcir ensuite : Aplomb Watch, onglet « Configuration », \
             ou {binaire} gouvernance quatre-yeux --membre <id>.",
            membres[0]
        );
    } else {
        println!("Les clés de {} sont sur ce poste. Pour de vrais quatre yeux, chacun garde la sienne sur son propre poste.", membres.join(", "));
    }
    Ok(())
}

/// Durcit une gouvernance seule en quatre yeux, en une commande : compte de la seconde
/// personne (approbateur), fichier de confiance au seuil 2, comptes et mandats recosignés
/// par les deux. Durcir ne demande qu'une personne : celle qui gouverne déjà.
pub fn passer_quatre_yeux(nouveau: &str, comptes: &Path, mandats: &[PathBuf], confiance: &Path) -> Result<(), String> {
    let mut conf: FichierConfiance = serde_yaml::from_str(&lire(confiance)?).map_err(|e| format!("{} : {e}", confiance.display()))?;
    if conf.seuil >= aplomb_core::gouvernance::SEUIL_QUATRE_YEUX {
        return Err(format!("quatre yeux déjà actifs (seuil {}, membres : {})", conf.seuil,
            conf.membres.iter().map(|m| m.id.as_str()).collect::<Vec<_>>().join(", ")));
    }
    let actuel = conf.membres.first().map(|m| m.id.clone()).ok_or("fichier de confiance sans membre")?;
    if conf.membres.iter().any(|m| m.id == nouveau) {
        return Err(format!("{nouveau} est déjà membre : indiquer une seconde personne"));
    }
    let f: FichierComptes = serde_yaml::from_str(&lire(comptes)?).map_err(|e| e.to_string())?;
    if !f.comptes.iter().any(|c| c.id == nouveau) {
        admin::nouveau_compte(nouveau, &[Role::Approbateur], &admin::dossier_cles(), comptes)?;
    }
    let f: FichierComptes = serde_yaml::from_str(&lire(comptes)?).map_err(|e| e.to_string())?;
    let c = f.comptes.iter().find(|c| c.id == nouveau).ok_or(format!("compte {nouveau} introuvable"))?;
    conf.membres.push(Membre { id: nouveau.to_string(), cle_publique: c.cle_publique.clone() });
    conf.seuil = aplomb_core::gouvernance::SEUIL_QUATRE_YEUX;
    ecrire_yaml(confiance, &conf)?;
    println!("fichier de confiance : seuil 2, membres {actuel} et {nouveau}");
    for id in [actuel.as_str(), nouveau] {
        cosigner(comptes, id, None, confiance, false)?;
        for m in mandats {
            cosigner(m, id, None, confiance, false)?;
        }
    }
    println!();
    println!("Quatre yeux actifs : cosigner, dégeler et réactiver demandent maintenant deux comptes distincts.");
    println!("Redémarrer serve pour l'appliquer. La clé de {nouveau} est sur ce poste ({}) :", admin::dossier_cles().join(format!("{nouveau}.cle")).display());
    println!("la déplacer sur le poste de {nouveau} pour un vrai double regard.");
    Ok(())
}

/// Campagne de revue des comptes (EF-N5) : constat des réviseurs, cosigné, versé au dossier
/// de preuves.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CampagneRevue {
    pub campagne: serde_json::Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<aplomb_core::gouvernance::SignatureNommee>,
}

impl CampagneRevue {
    pub fn octets_signes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.campagne).expect("JSON")
    }
}

fn c_conf(conf: &Option<(aplomb_core::gouvernance::Confiance, Vec<String>)>) -> Option<&aplomb_core::gouvernance::Confiance> {
    conf.as_ref().map(|(c, _)| c)
}
