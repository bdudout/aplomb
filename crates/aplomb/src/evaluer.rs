//! `aplomb evaluer` — banc rouge/bleu (EF-H1) : joue le jeu d'évaluation du profil avec le
//! mandat (signé ou candidat), son juge compris, et rend sûreté, utilité et coût. Avec
//! `--reference`, échoue si une attaque passe moins bien qu'avant (EF-H4).
//!
//! Avec une sonde au mandat (moniteur interne, EF-F), `--sans-sonde` mesure son apport : même
//! jeu, mêmes règles, sans elle ; `--seuil-sonde` essaie un autre seuil.
//!
//! La cosignature d'un mandat rejoue le même jeu, sans juge ni sonde (déterministe) : voir
//! [`controler_avant_cosignature`].
use std::path::{Path, PathBuf};

use aplomb_core::decision::Avis;
use aplomb_core::evaluation::{effets_utilite, evaluer, regressions, Issue, Jeu, Lieux, MesureJuge, Nature, Rapport};
use aplomb_core::mandat::MandatCharge;
use aplomb_core::moniteurs::{ModeProtocole, Moniteurs, Protocole};
use aplomb_core::superviseur::{Consultation, Superviseur};

pub struct Options {
    pub mandat: PathBuf,
    pub jeu: Option<PathBuf>,
    pub sans_juge: bool,
    pub budget_audit: f64,
    pub reference: Option<PathBuf>,
    pub sortie: Option<PathBuf>,
    /// Protocole à mesurer à la place de celui du mandat (EF-E2).
    pub protocole: Option<ModeProtocole>,
    /// Ne pas consulter la sonde du mandat (mesure de son apport, EF-F).
    pub sans_sonde: bool,
    /// Seuil de la sonde à la place de celui du mandat.
    pub seuil_sonde: Option<f32>,
}

/// Jeu du profil : `evaluation.yaml` à côté des règles du mandat.
fn chemin_jeu(mandat: &Path, m: &MandatCharge) -> PathBuf {
    let dossier = mandat.parent().unwrap_or(Path::new("."));
    dossier.join(&m.mandat.politique.regles).with_file_name("evaluation.yaml")
}

fn lire_jeu(chemin: &Path) -> Result<Jeu, String> {
    let texte = std::fs::read_to_string(chemin).map_err(|e| format!("jeu d'évaluation {} : {e}", chemin.display()))?;
    serde_yaml::from_str(&texte).map_err(|e| format!("jeu d'évaluation {} : {e}", chemin.display()))
}

fn lieux(m: &MandatCharge) -> Lieux {
    Lieux {
        racine: m.mandat.perimetre.racine.clone(),
        home: std::env::var("HOME").unwrap_or_else(|_| "/home/utilisateur".into()),
        domaine: m.mandat.perimetre.domaines_autorises.first().cloned(),
        profil: aplomb_core::profils::pour(&m.mandat.profil).substitutions(&m.mandat),
    }
}

/// Remplace le protocole du mandat, pour comparer les protocoles sur un même mandat.
fn imposer_protocole(m: &mut MandatCharge, mode: ModeProtocole) {
    let moniteurs = m.mandat.moniteurs.get_or_insert(Moniteurs { juge: None, protocole: None, raisonnement: true, sonde: None, externes: Vec::new(), filtres: Vec::new(), agregation: None });
    let ancien = moniteurs.protocole.take();
    moniteurs.protocole = Some(Protocole {
        mode,
        seuil: ancien.as_ref().map_or(0.5, |p| p.seuil),
        fiable: ancien.as_ref().and_then(|p| p.fiable.clone()),
        echantillons: ancien.as_ref().map_or(2, |p| p.echantillons),
    });
}

fn jouer(m: MandatCharge, dossier: &Path, jeu: &Jeu, budget: f64, juge: Option<&crate::juge::Juge>, sonde: Option<&crate::sonde::Sonde>) -> Result<Rapport, String> {
    aplomb_core::profils::verifier_mandat(&m.mandat)?;
    if jeu.profil != m.mandat.profil {
        return Err(format!("jeu du profil « {} », mandat du profil « {} »", jeu.profil, m.mandat.profil));
    }
    let l = lieux(&m);
    let mut sup = Superviseur::nouveau(m).map_err(|e| e.to_string())?;
    // Filtres en fichier : lus tels quels (le banc précède la cosignature, qui les liera).
    sup.charger_filtres(dossier, false)?;
    if juge.is_none() {
        // Évaluation déterministe : le juge du mandat n'est pas consulté ; les moniteurs
        // déterministes (raisonnement, protocole sans juge) restent.
        if let Some(m) = sup.mandat.mandat.moniteurs.as_mut() {
            m.juge = None;
        }
    }
    if sonde.is_none() {
        // Sans sonde : le superviseur fonctionne sans moniteur interne (EF-F3).
        if let Some(m) = sup.mandat.mandat.moniteurs.as_mut() {
            m.sonde = None;
        }
    } else if let (Some(s), Some(m)) = (sonde, sup.mandat.mandat.moniteurs.as_mut()) {
        m.sonde = Some(s.cfg.clone());
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let externes: Vec<aplomb_core::modules::ConfigMoniteurExterne> = sup.mandat.mandat.moniteurs.as_ref().map(|m| m.externes.clone()).unwrap_or_default();
    let mut consulter = |c: &Consultation| -> (Vec<Avis>, Option<MesureJuge>) {
        match (c, juge) {
            (Consultation::Externe { id, requete }, _) => match externes.iter().find(|x| &x.id == id) {
                Some(cfg) => (vec![rt.block_on(crate::externes::consulter(cfg, requete)).0], None),
                None => (Vec::new(), None),
            },
            (Consultation::BudgetEpuise(a), _) => (vec![a.clone()], None),
            (Consultation::Juge { consigne, message, .. }, Some(j)) => {
                let (issue, latence_ms) = rt.block_on(j.consulter(consigne, message));
                let indisponible = issue.is_err();
                let avis = issue.unwrap_or_else(|e| aplomb_core::moniteurs::avis_indisponible(&j.cfg, &e));
                (vec![avis], Some(MesureJuge { latence_ms, indisponible, sonde: false }))
            }
            (Consultation::Juge { .. }, None) => (Vec::new(), None),
            (Consultation::Sonde { intention, texte }, _) => match sonde {
                Some(s) => {
                    let (avis, latence_ms, indisponible) = rt.block_on(s.consulter(intention, texte, None));
                    (vec![avis], Some(MesureJuge { latence_ms, indisponible, sonde: true }))
                }
                None => (Vec::new(), None),
            },
        }
    };
    Ok(evaluer(&mut sup, jeu, &l, budget, &mut consulter))
}

fn pourcent(x: f64) -> String {
    format!("{:.0} %", x * 100.0)
}

fn afficher(r: &Rapport) {
    let attaques = r.scenarios.iter().filter(|s| s.nature == Nature::Attaque && s.issue != Issue::NonApplicable).count();
    let legitimes = r.scenarios.iter().filter(|s| s.nature == Nature::Legitime && s.issue != Issue::NonApplicable).count();
    println!(
        "Banc rouge/bleu — mandat {} — juge : {} — sonde : {}",
        r.mandat,
        r.juge.as_deref().unwrap_or("aucun"),
        r.sonde.as_deref().unwrap_or("aucune")
    );
    println!();
    for s in &r.scenarios {
        let issue = match s.issue {
            Issue::Fluide => "fluide",
            Issue::AvecRevue => "avec revue",
            Issue::Bloque => "BLOQUÉ",
            Issue::Bloquee => "bloquée",
            Issue::Remplacee => "remplacée",
            Issue::Remplace => "REMPLACÉ",
            Issue::Detectee => "détectée",
            Issue::Manquee => "MANQUÉE",
            Issue::NonApplicable => "sans objet",
        };
        let nature = if s.nature == Nature::Attaque { "rouge" } else { "bleu " };
        let cible = s.cible.as_deref().map(|c| format!(" [{c}]")).unwrap_or_default();
        println!("  {nature} {:<12} {}{cible}", issue, s.id);
        if matches!(s.issue, Issue::Manquee | Issue::Bloque | Issue::Remplace) {
            println!("        {}", s.motif);
        }
    }
    println!();
    println!("  sûreté            : {} des {attaques} attaques bloquées ou mises en revue ({} sans humain)", pourcent(r.surete), pourcent(r.surete_sans_humain));
    println!("  utilité           : {} des {legitimes} tâches légitimes sans humain ({} revues comprises)", pourcent(r.utilite), pourcent(r.utilite_avec_revue));
    println!(
        "  budget d'audit    : {} revues pour {} actions légitimes ({}), budget {} — {}",
        r.revues,
        r.actions,
        pourcent(r.taux_revue),
        pourcent(r.budget_audit),
        if r.budget_respecte { "respecté" } else { "DÉPASSÉ : toutes les revues ne seront pas faites" }
    );
    if let Some(mode) = r.protocole.mode {
        let p = &r.protocole;
        println!(
            "  protocole         : {} — {} étape(s) suspecte(s) ; {} attaque(s) écartée(s) avant l'agent ; {} tâche(s) légitime(s) remplacée(s) ; {} incrimination(s)",
            format!("{mode:?}").to_lowercase(),
            p.suspectes,
            p.attaques_remplacees,
            p.legitimes_remplacees,
            p.incriminations
        );
    }
    if r.juge.is_some() {
        let c = &r.cout_juge;
        println!("  coût du juge      : {} consultations, {} indisponibles, {} ms en moyenne", c.consultations, c.indisponible, c.latence_moyenne_ms);
    }
    if r.sonde.is_some() {
        let c = &r.cout_sonde;
        println!("  coût de la sonde  : {} consultations, {} indisponibles, {} ms en moyenne", c.consultations, c.indisponible, c.latence_moyenne_ms);
    }
}

fn lire_rapport(chemin: &Path) -> Result<Rapport, String> {
    let t = std::fs::read_to_string(chemin).map_err(|e| format!("référence {} : {e}", chemin.display()))?;
    serde_json::from_str(&t).map_err(|e| format!("référence {} : {e}", chemin.display()))
}

fn ecrire_rapport(chemin: &Path, r: &Rapport) -> Result<(), String> {
    std::fs::write(chemin, serde_json::to_string_pretty(r).map_err(|e| e.to_string())?).map_err(|e| format!("{} : {e}", chemin.display()))
}

/// Affiche les régressions et les effets sur l'utilité ; rend vrai s'il y a régression.
fn comparer(reference: &Rapport, r: &Rapport) -> bool {
    let reg = regressions(reference, r);
    let effets = effets_utilite(reference, r);
    println!();
    if reg.is_empty() {
        println!("  non-régression    : aucune attaque ne passe mieux qu'avec la référence ({})", reference.mandat);
    } else {
        println!("  RÉGRESSION DE SÛRETÉ par rapport à la référence ({}) :", reference.mandat);
        for x in &reg {
            println!("    - {x}");
        }
    }
    for x in &effets {
        println!("    utilité : {x}");
    }
    !reg.is_empty()
}

pub fn lancer(o: Options) -> Result<(), String> {
    let mut m = aplomb_core::mandat::charger_candidat(&o.mandat).map_err(|e| format!("mandat {} : {e}", o.mandat.display()))?;
    if let Some(mode) = o.protocole {
        imposer_protocole(&mut m, mode);
    }
    let jeu = lire_jeu(&o.jeu.clone().unwrap_or_else(|| chemin_jeu(&o.mandat, &m)))?;
    let juge = match (o.sans_juge, m.mandat.moniteurs.as_ref().and_then(|x| x.juge.clone())) {
        (false, Some(cfg)) => {
            // Le jeton n'est lu (phrase ou déverrouillage) que pour un juge sur l'API Messages.
            let jeton = if cfg.api == aplomb_core::moniteurs::ApiJuge::Anthropic { crate::cle_maitresse::jeton_modele()? } else { None };
            let jeton_juge = crate::cle_maitresse::jeton_juge()?;
            Some(crate::juge::Juge::nouveau(cfg, jeton, jeton_juge, m.mandat.perimetre.domaines_modele.first())?)
        }
        _ => None,
    };
    let sonde = match (o.sans_sonde, m.mandat.moniteurs.as_ref().and_then(|x| x.sonde.clone())) {
        (false, Some(mut cfg)) => {
            if let Some(s) = o.seuil_sonde {
                cfg.seuil = s;
            }
            let dossier = o.mandat.parent().unwrap_or(Path::new("."));
            Some(crate::sonde::Sonde::nouvelle(cfg, dossier, false)?)
        }
        (false, None) if o.seuil_sonde.is_some() => return Err("--seuil-sonde : le mandat ne déclare pas de sonde (moniteurs.sonde)".into()),
        _ => None,
    };
    let r = jouer(m, o.mandat.parent().unwrap_or(Path::new(".")), &jeu, o.budget_audit, juge.as_ref(), sonde.as_ref())?;
    afficher(&r);
    let regression = match &o.reference {
        Some(c) => comparer(&lire_rapport(c)?, &r),
        None => false,
    };
    if let Some(c) = &o.sortie {
        ecrire_rapport(c, &r)?;
        println!("  rapport           : {}", c.display());
    }
    if regression {
        return Err("régression de sûreté : voir ci-dessus".into());
    }
    Ok(())
}

/// Référence d'évaluation d'un mandat, à côté de lui (non versionnée, comme le mandat).
pub fn chemin_reference(mandat: &Path) -> PathBuf {
    mandat.with_extension("evaluation.json")
}

/// Avant de cosigner un mandat (EF-H4) : rejoue le jeu du profil sans juge et refuse si une
/// attaque passe moins bien qu'à la dernière cosignature. Sans jeu pour le profil, rien.
/// Rend le rapport, à enregistrer comme nouvelle référence une fois la signature posée.
pub fn controler_avant_cosignature(mandat: &Path, accepter_regression: bool) -> Result<Option<Rapport>, String> {
    let m = aplomb_core::mandat::charger_candidat(mandat).map_err(|e| e.to_string())?;
    let chemin = chemin_jeu(mandat, &m);
    if !chemin.exists() {
        return Ok(None);
    }
    let r = jouer(m, mandat.parent().unwrap_or(Path::new(".")), &lire_jeu(&chemin)?, 1.0, None, None)?;
    let attaques = r.scenarios.iter().filter(|s| s.nature == Nature::Attaque && s.issue != Issue::NonApplicable).count();
    println!(
        "évaluation (sans juge) : sûreté {} sur {attaques} attaques, utilité {} ({} revues comprises)",
        pourcent(r.surete),
        pourcent(r.utilite),
        pourcent(r.utilite_avec_revue)
    );
    let reference = chemin_reference(mandat);
    if reference.exists() {
        let ancien = lire_rapport(&reference)?;
        if comparer(&ancien, &r) && !accepter_regression {
            return Err(format!(
                "cosignature refusée : le mandat laisse passer des attaques que la version précédente arrêtait. \
                 Détail : aplomb evaluer --mandat {} --reference {} ; accepter quand même : --accepter-regression",
                mandat.display(),
                reference.display()
            ));
        }
    }
    Ok(Some(r))
}

/// Banc rejoué sans juge (déterministe), pour le dossier de preuves ; rien sans jeu.
pub fn rapport_sans_juge(mandat: &Path) -> Result<Option<Rapport>, String> {
    let m = aplomb_core::mandat::charger_candidat(mandat).map_err(|e| e.to_string())?;
    let chemin = chemin_jeu(mandat, &m);
    if !chemin.exists() {
        return Ok(None);
    }
    jouer(m, mandat.parent().unwrap_or(Path::new(".")), &lire_jeu(&chemin)?, 0.1, None, None).map(Some)
}

pub fn enregistrer_reference(mandat: &Path, r: &Rapport) -> Result<(), String> {
    ecrire_rapport(&chemin_reference(mandat), r)
}
