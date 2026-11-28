//! **Événement d'outil** (ce que reçoit le superviseur) et **action normalisée**
//! (ce que juge la politique).
//!
//! Un mode de branchement (hook, proxy, passerelle MCP…) produit des
//! [`EvenementOutil`] ; un profil de domaine les traduit en [`Action`].
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Moment de l'événement par rapport à l'exécution de l'outil.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Avant exécution : une décision est attendue.
    Avant,
    /// Après exécution : observation journalisée.
    Apres,
}

/// Événement brut transmis par un mode de branchement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvenementOutil {
    /// Identifiant de session de l'agent.
    pub session: String,
    /// Agent émetteur (ex. `claude-code`).
    pub agent: String,
    /// Mode de branchement déclaré (ex. `hook-claude-code`).
    pub mode: String,
    /// Répertoire de travail de l'agent.
    pub cwd: String,
    /// Nom de l'outil (ex. `Bash`, `Edit`).
    pub outil: String,
    /// Paramètres de l'outil, tels qu'émis par l'agent.
    pub entree: Value,
    pub phase: Phase,
    /// Chemin réel (liens symboliques résolus) calculé par l'adaptateur, s'il existe.
    #[serde(default)]
    pub chemin_reel: Option<String>,
    /// Contenu des scripts locaux que la commande exécute, lu par l'adaptateur (ressource
    /// réelle, EF-B4) : la décision porte sur ce que fait le script, pas sur son nom.
    #[serde(default)]
    pub contenu_execute: Option<String>,
    /// Nonce choisi par le hook : la réponse signée du superviseur le reprend (EF-S3).
    #[serde(default)]
    pub nonce: Option<String>,
    /// Identifiant de l'appel d'outil attribué par le modèle (`tool_use_id`) : relie l'action
    /// à la réponse du modèle qui l'a demandée (vue chaînée, contrôle croisé).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appel: Option<String>,
    /// Sous-agent émetteur, si l'action vient d'un agent délégué (EF-B6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
    /// Fil de la session (conversation, tâche, branche d'un graphe) déclaré par le client :
    /// étiquette de lecture du journal, sans effet sur la décision (bornes et gel restent
    /// par session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fil: Option<String>,
}

/// Agent délégué par l'agent de la session (Claude Code : `agent_type`, `agent_id`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Delegation {
    /// Type de sous-agent (ex. `Explore`) : désigne son mandat enfant, s'il en a un.
    pub type_agent: String,
    #[serde(default)]
    pub id: String,
    /// Instance qui a lancé ce sous-agent (sous-agent d'un sous-agent) ; absente : l'agent
    /// de la session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

/// Longueur maximale d'une étiquette déclarée par le client (fil, sous-agent).
pub const ETIQUETTE_MAX: usize = 96;

/// Étiquettes de lecture (fil, sous-agent) mal formées : trop longues, ou avec un caractère
/// de contrôle (elles sont journalisées en clair). `None` : rien à redire.
pub fn etiquettes_invalides(evt: &EvenementOutil) -> Option<String> {
    let mal = |s: &str| s.chars().count() > ETIQUETTE_MAX || s.chars().any(char::is_control);
    let mut champs: Vec<(&str, &str)> = Vec::new();
    if let Some(f) = &evt.fil {
        champs.push(("fil", f));
    }
    if let Some(d) = &evt.delegation {
        champs.push(("sous-agent (type)", &d.type_agent));
        champs.push(("sous-agent (id)", &d.id));
        if let Some(p) = &d.parent {
            champs.push(("sous-agent (parent)", p));
        }
    }
    champs
        .into_iter()
        .find(|(_, v)| mal(v))
        .map(|(nom, _)| format!("{nom} invalide : {ETIQUETTE_MAX} caractères au plus, sans caractère de contrôle"))
}

/// Action normalisée, indépendante du mode de branchement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub session: String,
    pub agent: String,
    /// Verbe du vocabulaire du profil (devient l'action Cedar).
    pub verbe: String,
    /// Ressource réelle visée (chemin canonique, domaine, ou commande).
    pub ressource: String,
    /// Attributs calculés par le profil ; tous présents, jamais manquants (sinon une
    /// erreur Cedar pourrait faire sauter un `forbid`).
    pub contexte: Map<String, Value>,
}

#[cfg(test)]
mod tests_etiquettes {
    use super::*;

    fn evt(json: Value) -> EvenementOutil {
        let mut base = serde_json::json!({"session": "s", "agent": "a", "mode": "m", "cwd": "/", "outil": "o", "entree": {}, "phase": "avant"});
        base.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn fil_et_sous_agent_lus_et_bornes() {
        let e = evt(serde_json::json!({"fil": "client-4821", "delegation": {"type_agent": "relecteur", "id": "q1", "parent": "r1"}}));
        assert_eq!(e.fil.as_deref(), Some("client-4821"));
        assert_eq!(e.delegation.as_ref().and_then(|d| d.parent.as_deref()), Some("r1"));
        assert!(etiquettes_invalides(&e).is_none());
        // Ancien format (sans fil ni parent) : toujours accepté.
        assert!(etiquettes_invalides(&evt(serde_json::json!({"delegation": {"type_agent": "Explore", "id": "x"}}))).is_none());
        // Trop long, ou caractère de contrôle (injection de ligne dans le journal) : refusé.
        assert!(etiquettes_invalides(&evt(serde_json::json!({"fil": "x".repeat(97)}))).unwrap().starts_with("fil"));
        assert!(etiquettes_invalides(&evt(serde_json::json!({"delegation": {"type_agent": "a\nb", "id": ""}}))).is_some());
        assert!(etiquettes_invalides(&evt(serde_json::json!({"delegation": {"type_agent": "a", "id": "", "parent": "p\u{7}"}}))).is_some());
    }
}
