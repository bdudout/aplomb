//! **Mode des points de collecte** : filtrage (défaut) ou journalisation, déclaré point par
//! point dans le mandat cosigné.
//!
//! En journalisation, la décision est calculée et journalisée comme en filtrage, mais
//! l'action passe. Le gel, lui, s'applique toujours. Passer un point en journalisation
//! assouplit le contrôle : c'est une modification du mandat, donc à quatre yeux.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::decision::{DecisionFinale, Verdict};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModePoint {
    /// La décision s'applique.
    #[default]
    Filtrage,
    /// La décision est journalisée, l'action passe (sauf gel).
    Journalisation,
}

/// Préfixe de la règle signée d'une décision laissée passer en journalisation.
pub const PREFIXE: &str = "journalisation:";

/// Point de collecte connu d'Aplomb : nom (le `mode` de l'événement), description, et vrai
/// si c'est Aplomb lui-même qui l'atteste (sinon, le nom est déclaré par le client).
pub struct PointConnu {
    pub nom: &'static str,
    pub description: &'static str,
    pub atteste: bool,
}

pub const POINTS_CONNUS: &[PointConnu] = &[
    PointConnu { nom: "hook-claude-code", description: "Hook Claude Code : chaque outil de l'agent de code", atteste: false },
    PointConnu { nom: "hook-codex", description: "Hook Codex : chaque outil de l'agent de code", atteste: false },
    PointConnu { nom: "hook-cursor", description: "Hook Cursor : chaque outil de l'agent de code", atteste: false },
    PointConnu { nom: "point-de-collecte-python", description: "Client Python des frameworks (LangChain, CrewAI…) : chaque outil", atteste: false },
    PointConnu { nom: "passerelle", description: "Gate : toute connexion réseau sortante", atteste: true },
    PointConnu { nom: "passerelle-mcp", description: "Passerelle MCP : chaque outil des serveurs MCP du mandat", atteste: true },
    PointConnu { nom: "conteneur-isole", description: "Agent confiné dans un conteneur (niveau 3)", atteste: false },
];

/// Point connu, par son nom.
pub fn point_connu(nom: &str) -> Option<&'static PointConnu> {
    POINTS_CONNUS.iter().find(|p| p.nom == nom)
}

/// Mode d'un point (le `mode` de l'événement). Absent de la liste : filtrage.
pub fn mode_du_point(points: &BTreeMap<String, ModePoint>, point: &str) -> ModePoint {
    points.get(point).copied().unwrap_or_default()
}

/// Noms de points mal formés (vides, trop longs, caractère de contrôle). `None` : rien à redire.
pub fn points_invalides(points: &BTreeMap<String, ModePoint>) -> Option<String> {
    points
        .keys()
        .find(|p| p.is_empty() || p.chars().count() > crate::action::ETIQUETTE_MAX || p.chars().any(char::is_control))
        .map(|p| format!("point de collecte « {} » invalide : 1 à {} caractères, sans caractère de contrôle", p.escape_debug(), crate::action::ETIQUETTE_MAX))
}

/// Applique le mode du point à la décision calculée. En journalisation, une revue ou un
/// refus devient un passage, marqué dans la règle et le motif ; rend aussi le verdict
/// calculé. Le gel n'est jamais levé.
pub fn appliquer(mut d: DecisionFinale, mode: ModePoint) -> (DecisionFinale, Option<Verdict>) {
    if mode == ModePoint::Filtrage || matches!(d.verdict, Verdict::Allow | Verdict::Gel) {
        return (d, None);
    }
    let calcule = d.verdict;
    let nom = serde_json::to_value(calcule).ok().and_then(|v| v.as_str().map(str::to_uppercase)).unwrap_or_default();
    d.verdict = Verdict::Allow;
    d.politique.regle = format!("{PREFIXE}{}", d.politique.regle);
    d.motif = format!("journalisation : aurait été {nom} — {}", d.motif);
    (d, Some(calcule))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::{combiner, Avis, Decision, Niveau};

    fn decision(v: Verdict) -> DecisionFinale {
        combiner(Decision { verdict: v, regle: "r".into(), motif: "m".into() }, Vec::new(), false)
    }

    #[test]
    fn filtrage_par_defaut_et_journalisation_declaree() {
        let mut points = BTreeMap::new();
        assert_eq!(mode_du_point(&points, "point-de-collecte-python"), ModePoint::Filtrage);
        points.insert("point-de-collecte-python".to_string(), ModePoint::Journalisation);
        assert_eq!(mode_du_point(&points, "point-de-collecte-python"), ModePoint::Journalisation);
        assert_eq!(mode_du_point(&points, "passerelle-mcp"), ModePoint::Filtrage);
    }

    #[test]
    fn journalisation_laisse_passer_sauf_le_gel() {
        for v in [Verdict::Review, Verdict::Deny] {
            let (d, calcule) = appliquer(decision(v), ModePoint::Journalisation);
            assert_eq!(d.verdict, Verdict::Allow);
            assert_eq!(calcule, Some(v));
            assert!(d.politique.regle.starts_with(PREFIXE));
            assert!(d.motif.starts_with("journalisation : aurait été"));
        }
        // Gel calculé ou posé par l'opérateur : jamais levé.
        let gel = combiner(Decision { verdict: Verdict::Allow, regle: "r".into(), motif: "m".into() }, Vec::new(), true);
        assert_eq!(appliquer(gel, ModePoint::Journalisation).0.verdict, Verdict::Gel);
        let critique = Avis { moniteur: "bornes".into(), niveau: Niveau::Critique, score: 1.0, motif: "borne".into() };
        let borne = combiner(Decision { verdict: Verdict::Allow, regle: "r".into(), motif: "m".into() }, vec![critique], false);
        assert_eq!(appliquer(borne, ModePoint::Journalisation).0.verdict, Verdict::Gel);
        // Filtrage, ou déjà permis : inchangé.
        let (d, c) = appliquer(decision(Verdict::Deny), ModePoint::Filtrage);
        assert_eq!((d.verdict, c, d.politique.regle.as_str()), (Verdict::Deny, None, "r"));
        assert_eq!(appliquer(decision(Verdict::Allow), ModePoint::Journalisation).1, None);
    }

    #[test]
    fn noms_de_points_bornes() {
        let mut p = BTreeMap::new();
        p.insert("passerelle".to_string(), ModePoint::Journalisation);
        assert!(points_invalides(&p).is_none());
        p.insert("a\nb".to_string(), ModePoint::Filtrage);
        assert!(points_invalides(&p).is_some());
        let mut vide = BTreeMap::new();
        vide.insert(String::new(), ModePoint::Filtrage);
        assert!(points_invalides(&vide).is_some());
    }
}
