//! **Mandat** signé (EF-A1, EF-A2) : intention, périmètre et politique dans un même
//! artefact. Les fichiers de règles Cedar sont liés au mandat par leur empreinte
//! SHA-256, elle-même couverte par la signature ed25519.
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ErreurMandat {
    #[error("lecture de {0} : {1}")]
    Lecture(PathBuf, std::io::Error),
    #[error("mandat illisible : {0}")]
    Format(#[from] serde_yaml::Error),
    #[error("mandat non signé")]
    NonSigne,
    #[error("signature invalide")]
    SignatureInvalide,
    #[error("clé invalide : {0}")]
    Cle(String),
    #[error("empreinte du fichier de règles {0} différente de celle signée")]
    EmpreinteRegles(PathBuf),
    #[error("{0}")]
    Profil(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Perimetre {
    /// Racine absolue du dépôt où l'agent travaille.
    pub racine: String,
    /// Domaines réseau autorisés (correspondance exacte ou sous-domaine).
    #[serde(default)]
    pub domaines_autorises: Vec<String>,
    /// Branches git sur lesquelles aucun push n'est permis.
    #[serde(default)]
    pub branches_protegees: Vec<String>,
    /// Fournisseur du modèle de l'agent (ex. `api.anthropic.com`) : le premier domaine est
    /// l'amont du proxy LLM d'Aplomb, seul chemin de l'agent confiné vers son modèle. Absent
    /// du texte signé quand la liste est vide : les mandats antérieurs restent valides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domaines_modele: Vec<String>,
    /// Modèles que l'agent peut demander au proxy LLM (noms exacts, ex. `claude-sonnet-5-6`,
    /// `qwen3:8b`). Liste vide : tous. Le modèle du juge se déclare à part, dans
    /// `moniteurs.juge` : l'agent n'a pas besoin qu'il figure ici.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modeles: Vec<String>,
    /// La clé du fournisseur est celle que l'outil (PentAGI, Strix…) envoie : le proxy la
    /// transmet au premier `domaines_modele`, au lieu d'injecter la clé gardée par Aplomb.
    /// Sans effet sur le juge, qui a sa propre clé. Incompatible avec les comptes d'agent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cle_de_l_agent: bool,
    /// Serveurs MCP déclarés : seuls leurs outils listés passent sans revue ; ceux qui ont
    /// une commande sont lancés par la passerelle MCP d'Aplomb (niveau 2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serveurs_mcp: Vec<ServeurMcp>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServeurMcp {
    pub nom: String,
    /// Commande et arguments, lancés par Aplomb sur l'hôte (transport stdio).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commande: Vec<String>,
    /// Outils permis sans revue ; `*` pour tous.
    #[serde(default)]
    pub outils: Vec<String>,
    /// Résultats tenus pour fiables (EF-B5) ; non par défaut : un résultat d'outil MCP est
    /// un contenu externe.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fiable: bool,
}

impl ServeurMcp {
    pub fn permet(&self, outil: &str) -> bool {
        self.outils.iter().any(|o| o == "*" || o == outil)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FichiersPolitique {
    /// Règles `permit` / `forbid` (chemin relatif au fichier du mandat).
    pub regles: String,
    /// Règles dont la correspondance impose une revue humaine.
    pub revue: String,
    #[serde(default)]
    pub regles_sha256: String,
    #[serde(default)]
    pub revue_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mandat {
    pub id: String,
    pub version: u32,
    /// Profil de domaine (`code` pour le MVP).
    pub profil: String,
    pub agent: String,
    /// Intention en langage naturel, fournie aux futurs moniteurs (EF-A2).
    pub intention: String,
    pub perimetre: Perimetre,
    /// Mandat parent (son `id`) d'un mandat de sous-agent : l'enfant doit y être inclus
    /// (EF-B6) et ses actions sont jugées par les deux.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub politique: FichiersPolitique,
    /// Extension de schéma propre au profil (§8), couverte par la signature : la fiche
    /// d'autorisation du profil `pentest`, par exemple. Le profil la lit et la vérifie
    /// (`profils::Profil::valider`). Absente du texte signé quand elle est vide : les
    /// mandats antérieurs restent valides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<serde_json::Value>,
    /// Bornes cumulées par session (EF-A6) ; absentes : valeurs par défaut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bornes: Option<crate::bornes::Bornes>,
    /// Moniteurs (EF-E) : juge et ses réglages. Absents : règles et secrets seulement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moniteurs: Option<crate::moniteurs::Moniteurs>,
    /// Approbation (étape 6) : délai de revue. Absente : 120 s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approbation: Option<crate::approbation::ConfigApprobation>,
    /// Profil déclaratif (ENF-8) : fichier YAML qui décrit le domaine, lié par empreinte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profil_declaratif: Option<crate::profils::declaratif::RefProfil>,
    /// Mode de chaque point de collecte (le `mode` de l'événement) : filtrage par défaut,
    /// journalisation déclarée ici. Absent du texte signé quand il est vide : les mandats
    /// antérieurs restent valides.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub points_de_collecte: std::collections::BTreeMap<String, crate::points::ModePoint>,
    /// Confinement des conteneurs que l'agent crée par l'API Docker (framework offensif) :
    /// images, réseaux, capacités, montages, ports, ressources. Absent du texte signé quand il
    /// n'y en a pas : les mandats antérieurs restent valides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confinement_docker: Option<crate::docker::ConfinementDocker>,
    /// Signature ed25519 (hex) du mandat sans ce champ (ancien format, un seul signataire).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Signatures nominatives des membres de gouvernance (quatre yeux, EF-S2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<crate::gouvernance::SignatureNommee>,
}

/// Mandat vérifié, avec le texte des règles chargé.
#[derive(Debug, Clone)]
pub struct MandatCharge {
    pub mandat: Mandat,
    pub regles: String,
    pub revue: String,
    /// Empreinte du mandat signé (inscrite en tête de chaque session, EF-G3).
    pub empreinte: String,
}

fn sha256_hex(octets: &[u8]) -> String {
    hex::encode(Sha256::digest(octets))
}

fn lire(chemin: &Path) -> Result<String, ErreurMandat> {
    std::fs::read_to_string(chemin).map_err(|e| ErreurMandat::Lecture(chemin.to_path_buf(), e))
}

impl Mandat {
    /// Octets couverts par la signature : le mandat sans signature, en JSON.
    pub fn octets_signes(&self) -> Vec<u8> {
        let mut m = self.clone();
        m.signature = None;
        m.signatures.clear();
        serde_json::to_vec(&m).expect("sérialisation d'un mandat")
    }

    /// Calcule les empreintes des règles puis signe le mandat.
    pub fn signer(&mut self, dossier: &Path, cle: &SigningKey) -> Result<(), ErreurMandat> {
        self.politique.regles_sha256 =
            sha256_hex(lire(&dossier.join(&self.politique.regles))?.as_bytes());
        self.politique.revue_sha256 =
            sha256_hex(lire(&dossier.join(&self.politique.revue))?.as_bytes());
        self.signature = None;
        let sig = cle.sign(&self.octets_signes());
        self.signature = Some(hex::encode(sig.to_bytes()));
        Ok(())
    }

    /// Vérifie la signature avec la clé publique de confiance (jamais une clé fournie
    /// par le mandat lui-même).
    pub fn verifier(&self, cle: &VerifyingKey) -> Result<(), ErreurMandat> {
        let hex_sig = self.signature.as_ref().ok_or(ErreurMandat::NonSigne)?;
        let octets = hex::decode(hex_sig).map_err(|_| ErreurMandat::SignatureInvalide)?;
        let tab: [u8; 64] = octets.try_into().map_err(|_| ErreurMandat::SignatureInvalide)?;
        cle.verify(&self.octets_signes(), &Signature::from_bytes(&tab))
            .map_err(|_| ErreurMandat::SignatureInvalide)
    }
}

/// Charge un mandat, vérifie sa signature et l'empreinte de ses règles. Refus sinon.
pub fn charger(chemin: &Path, cle: &VerifyingKey) -> Result<MandatCharge, ErreurMandat> {
    let texte = lire(chemin)?;
    let mandat: Mandat = serde_yaml::from_str(&texte)?;
    mandat.verifier(cle)?;
    let dossier = chemin.parent().unwrap_or(Path::new("."));
    let chemin_regles = dossier.join(&mandat.politique.regles);
    let chemin_revue = dossier.join(&mandat.politique.revue);
    let regles = lire(&chemin_regles)?;
    let revue = lire(&chemin_revue)?;
    if sha256_hex(regles.as_bytes()) != mandat.politique.regles_sha256 {
        return Err(ErreurMandat::EmpreinteRegles(chemin_regles));
    }
    if sha256_hex(revue.as_bytes()) != mandat.politique.revue_sha256 {
        return Err(ErreurMandat::EmpreinteRegles(chemin_revue));
    }
    crate::profils::declaratif::enregistrer(&mandat, dossier, true).map_err(ErreurMandat::Profil)?;
    if let Some(e) = crate::points::points_invalides(&mandat.points_de_collecte) {
        return Err(ErreurMandat::Profil(e));
    }
    if let Some(c) = &mandat.confinement_docker {
        c.valider().map_err(ErreurMandat::Profil)?;
    }
    let empreinte = sha256_hex(&mandat.octets_signes());
    Ok(MandatCharge { mandat, regles, revue, empreinte })
}

/// Charge un mandat **sans vérifier ses signatures**, avec ses règles telles qu'elles sont
/// sur le disque : pour évaluer un mandat candidat avant de le signer (EF-H4). Ne sert
/// jamais à superviser.
pub fn charger_candidat(chemin: &Path) -> Result<MandatCharge, ErreurMandat> {
    let mandat: Mandat = serde_yaml::from_str(&lire(chemin)?)?;
    let dossier = chemin.parent().unwrap_or(Path::new("."));
    let regles = lire(&dossier.join(&mandat.politique.regles))?;
    let revue = lire(&dossier.join(&mandat.politique.revue))?;
    crate::profils::declaratif::enregistrer(&mandat, dossier, false).map_err(ErreurMandat::Profil)?;
    if let Some(e) = crate::points::points_invalides(&mandat.points_de_collecte) {
        return Err(ErreurMandat::Profil(e));
    }
    if let Some(c) = &mandat.confinement_docker {
        c.valider().map_err(ErreurMandat::Profil)?;
    }
    let empreinte = sha256_hex(&mandat.octets_signes());
    Ok(MandatCharge { mandat, regles, revue, empreinte })
}

/// Charge un mandat cosigné : au moins `seuil` membres distincts de la gouvernance ont
/// signé ce contenu exact (EF-S2), et les règles correspondent aux empreintes signées.
pub fn charger_cosigne(
    chemin: &Path,
    confiance: &crate::gouvernance::Confiance,
) -> Result<(MandatCharge, Vec<String>), String> {
    let texte = lire(chemin).map_err(|e| e.to_string())?;
    let mandat: Mandat = serde_yaml::from_str(&texte).map_err(|e| e.to_string())?;
    let signataires = confiance.verifier(&mandat.octets_signes(), &mandat.signatures)?;
    let dossier = chemin.parent().unwrap_or(Path::new("."));
    let regles = lire(&dossier.join(&mandat.politique.regles)).map_err(|e| e.to_string())?;
    let revue = lire(&dossier.join(&mandat.politique.revue)).map_err(|e| e.to_string())?;
    if sha256_hex(regles.as_bytes()) != mandat.politique.regles_sha256
        || sha256_hex(revue.as_bytes()) != mandat.politique.revue_sha256
    {
        return Err("les règles Cedar ont changé depuis la signature : faire recosigner le mandat".into());
    }
    crate::profils::declaratif::enregistrer(&mandat, dossier, true)?;
    if let Some(e) = crate::points::points_invalides(&mandat.points_de_collecte) {
        return Err(e);
    }
    if let Some(c) = &mandat.confinement_docker {
        c.valider()?;
    }
    let empreinte = sha256_hex(&mandat.octets_signes());
    Ok((MandatCharge { mandat, regles, revue, empreinte }, signataires))
}

/// Met à jour les empreintes des règles ; vrai si elles ont changé (les signatures déjà
/// posées portent alors sur un autre contenu et sont retirées).
pub fn actualiser_empreintes(mandat: &mut Mandat, dossier: &Path) -> Result<bool, String> {
    let r = sha256_hex(lire(&dossier.join(&mandat.politique.regles)).map_err(|e| e.to_string())?.as_bytes());
    let v = sha256_hex(lire(&dossier.join(&mandat.politique.revue)).map_err(|e| e.to_string())?.as_bytes());
    let mut change = r != mandat.politique.regles_sha256 || v != mandat.politique.revue_sha256;
    mandat.politique.regles_sha256 = r;
    mandat.politique.revue_sha256 = v;
    // Poids de la sonde (moniteur interne) : liés au mandat comme les règles (EF-G1).
    if let Some(s) = mandat.moniteurs.as_mut().and_then(|m| m.sonde.as_mut()) {
        if let Some(f) = &s.poids {
            let chemin = dossier.join(f);
            let e = crate::sonde::empreinte(&std::fs::read(&chemin).map_err(|e| format!("poids de la sonde {} : {e}", chemin.display()))?);
            change |= e != s.poids_sha256;
            s.poids_sha256 = e;
        }
    }
    // Filtres en fichier (EF-M3) : liés au mandat comme les règles.
    if let Some(m) = mandat.moniteurs.as_mut() {
        for f in &mut m.filtres {
            if let crate::filtres::Filtre::Fichier { fichier, sha256 } = f {
                let chemin = dossier.join(&*fichier);
                let e = crate::filtres::empreinte(&std::fs::read(&chemin).map_err(|e| format!("filtre {} : {e}", chemin.display()))?);
                change |= &e != sha256;
                *sha256 = e;
            }
        }
    }
    // Profil déclaratif (ENF-8) : lié au mandat comme les règles.
    if let Some(r) = mandat.profil_declaratif.as_mut() {
        let chemin = dossier.join(&r.fichier);
        let e = crate::preuves::sha256_hex(&std::fs::read(&chemin).map_err(|e| format!("profil déclaratif {} : {e}", chemin.display()))?);
        change |= e != r.sha256;
        r.sha256 = e;
    }
    if change {
        mandat.signatures.clear();
    }
    Ok(change)
}

/// Clé publique depuis sa forme hexadécimale.
pub fn cle_publique(hex_cle: &str) -> Result<VerifyingKey, ErreurMandat> {
    let octets = hex::decode(hex_cle.trim()).map_err(|e| ErreurMandat::Cle(e.to_string()))?;
    let tab: [u8; 32] = octets.try_into().map_err(|_| ErreurMandat::Cle("32 octets attendus".into()))?;
    VerifyingKey::from_bytes(&tab).map_err(|e| ErreurMandat::Cle(e.to_string()))
}

/// Clé privée depuis sa forme hexadécimale.
pub fn cle_privee(hex_cle: &str) -> Result<SigningKey, ErreurMandat> {
    let octets = hex::decode(hex_cle.trim()).map_err(|e| ErreurMandat::Cle(e.to_string()))?;
    let tab: [u8; 32] = octets.try_into().map_err(|_| ErreurMandat::Cle("32 octets attendus".into()))?;
    Ok(SigningKey::from_bytes(&tab))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier_test(nom: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aplomb-mandat-{nom}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("regles.cedar"), "permit(principal, action, resource);").unwrap();
        std::fs::write(d.join("revue.cedar"), "").unwrap();
        d
    }

    fn mandat() -> Mandat {
        Mandat {
            id: "m1".into(),
            version: 1,
            profil: "code".into(),
            agent: "claude-code".into(),
            intention: "tester".into(),
            parent: None,
            perimetre: Perimetre {
                racine: "/tmp/depot".into(),
                domaines_autorises: vec![],
                branches_protegees: vec!["main".into()],
                domaines_modele: vec![],
                modeles: vec![],
                cle_de_l_agent: false,
                serveurs_mcp: vec![],
            },
            politique: FichiersPolitique {
                regles: "regles.cedar".into(),
                revue: "revue.cedar".into(),
                regles_sha256: String::new(),
                revue_sha256: String::new(),
            },
            extension: None,
            bornes: None,
            moniteurs: None,
            approbation: None,
            profil_declaratif: None,
            signature: None,
            points_de_collecte: Default::default(),
            confinement_docker: None,
            signatures: Vec::new(),
        }
    }

    fn ecrire_signe(d: &Path, cle: &SigningKey) -> PathBuf {
        let mut m = mandat();
        m.signer(d, cle).unwrap();
        let chemin = d.join("mandat.yaml");
        std::fs::write(&chemin, serde_yaml::to_string(&m).unwrap()).unwrap();
        chemin
    }

    #[test]
    fn mandat_signe_accepte() {
        let d = dossier_test("ok");
        let cle = SigningKey::from_bytes(&[7; 32]);
        let chemin = ecrire_signe(&d, &cle);
        assert!(charger(&chemin, &cle.verifying_key()).is_ok());
    }

    #[test]
    fn mauvaise_cle_refusee() {
        let d = dossier_test("cle");
        let chemin = ecrire_signe(&d, &SigningKey::from_bytes(&[7; 32]));
        let autre = SigningKey::from_bytes(&[8; 32]).verifying_key();
        assert!(matches!(charger(&chemin, &autre), Err(ErreurMandat::SignatureInvalide)));
    }

    #[test]
    fn mandat_altere_refuse() {
        let d = dossier_test("altere");
        let cle = SigningKey::from_bytes(&[7; 32]);
        let chemin = ecrire_signe(&d, &cle);
        let texte = std::fs::read_to_string(&chemin).unwrap().replace("/tmp/depot", "/");
        std::fs::write(&chemin, texte).unwrap();
        assert!(matches!(charger(&chemin, &cle.verifying_key()), Err(ErreurMandat::SignatureInvalide)));
    }

    #[test]
    fn regles_alterees_refusees() {
        let d = dossier_test("regles");
        let cle = SigningKey::from_bytes(&[7; 32]);
        let chemin = ecrire_signe(&d, &cle);
        std::fs::write(d.join("revue.cedar"), "permit(principal, action, resource);").unwrap();
        assert!(matches!(charger(&chemin, &cle.verifying_key()), Err(ErreurMandat::EmpreinteRegles(_))));
    }

    #[test]
    fn mandat_non_signe_refuse() {
        let d = dossier_test("nonsigne");
        let chemin = d.join("mandat.yaml");
        std::fs::write(&chemin, serde_yaml::to_string(&mandat()).unwrap()).unwrap();
        let cle = SigningKey::from_bytes(&[7; 32]).verifying_key();
        assert!(matches!(charger(&chemin, &cle), Err(ErreurMandat::NonSigne)));
    }
}
