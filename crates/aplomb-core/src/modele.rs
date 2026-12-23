//! **Proxy LLM** (Aplomb Gate, niveau d'assurance 2) : règles pures, sans I/O.
//!
//! L'agent ne parle plus à son modèle directement : il passe par Aplomb, qui
//! - ne laisse passer que les appels de conversation (`POST /v1/messages`, et son comptage
//!   de jetons) : ni fichiers, ni lots, ni administration du compte ;
//! - retire toute clé fournie par l'agent et injecte la sienne : une clé apportée par un
//!   script de l'agent ne sert à rien, ce qui ferme l'exfiltration par le canal modèle ;
//! - relève dans la réponse les outils que le modèle demande, pour le journal.
//!
//! Deux API sont relayées : Messages d'Anthropic (`/v1/messages`) et Chat Completions,
//! compatible OpenAI (`/v1/chat/completions` : vLLM, llama.cpp, Ollama, LiteLLM…).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Chemins permis (la requête peut porter une chaîne de requête, ex. `?beta=true`).
const CHEMINS: &[&str] = &["/v1/messages", "/v1/messages/count_tokens", "/v1/chat/completions"];

/// Appel de conversation (comptés, examinés) : Messages ou Chat Completions.
pub fn conversation(chemin: &str) -> bool {
    chemin == "/v1/messages" || chemin == "/v1/chat/completions"
}

/// API compatible OpenAI (jeton en Bearer, réponses `choices`).
pub fn openai(chemin: &str) -> bool {
    chemin.starts_with("/v1/chat/")
}

/// En-têtes jamais transmis à l'amont : authentification de l'agent, saut à saut, et
/// compression (Aplomb lit la réponse pour le journal).
const RETIRES: &[&str] = &[
    "authorization", "x-api-key", "cookie", "host", "content-length", "connection", "keep-alive",
    "transfer-encoding", "te", "upgrade", "accept-encoding", "proxy-authorization", "proxy-connection",
];

/// Indicateur de bêta exigé par l'API pour un jeton OAuth (`claude setup-token`).
const BETA_OAUTH: &str = "oauth-2025-04-20";

/// Amont depuis une entrée de `domaines_modele` (ou l'`url` d'un moniteur) : un domaine
/// (`api.anthropic.com`, joint en HTTPS) ou une URL, avec au besoin un chemin de base
/// (`https://fournisseur.example/api/v4`). HTTP en clair n'est permis que vers la machine
/// elle-même (modèle local servi par Ollama, vLLM, llama.cpp ; banc d'essai).
pub fn amont(entree: &str) -> Result<String, String> {
    let e = entree.trim().trim_end_matches('/');
    let (clair, reste) = match e.strip_prefix("http://") {
        Some(r) => (true, r),
        None => (false, e.strip_prefix("https://").unwrap_or(e)),
    };
    let hote = reste.split('/').next().unwrap_or_default();
    if hote.is_empty() || hote.contains('@') || reste.contains(['?', '#']) || reste.contains(char::is_whitespace) || reste.split('/').any(|s| s == "..") {
        return Err(format!("domaines_modele : « {entree} » n'est ni un domaine ni une URL d'API"));
    }
    if !clair {
        return Ok(format!("https://{reste}"));
    }
    let nom = hote.rsplit_once(':').map_or(hote, |(h, port)| if port.chars().all(|c| c.is_ascii_digit()) { h } else { hote });
    if !matches!(nom, "127.0.0.1" | "localhost" | "[::1]") {
        return Err(format!("domaines_modele : « {entree} » : HTTP en clair seulement vers 127.0.0.1, localhost ou [::1]"));
    }
    Ok(e.to_string())
}

/// URL d'un appel. Chaque famille d'API a sa convention d'adresse de base : compatible OpenAI,
/// le chemin de base remplace `/v1` (`…/api/v4` + `/chat/completions`) ; API Messages, le
/// chemin de l'appel s'ajoute entier (`…/api/anthropic` + `/v1/messages`).
pub fn url(amont: &str, cible: &str) -> String {
    let avec_chemin = amont.split_once("://").is_some_and(|(_, r)| r.contains('/'));
    let cible = if avec_chemin && openai(cible) { cible.strip_prefix("/v1").unwrap_or(cible) } else { cible };
    format!("{amont}{cible}")
}

/// En-têtes transmis sans clé d'Aplomb : ceux de l'agent, avec sa propre authentification
/// (`perimetre.cle_de_l_agent`) ou sans aucune.
pub fn entetes_sans_jeton(entrants: &[(String, String)], cle_agent: bool) -> Vec<(String, String)> {
    entrants
        .iter()
        .filter(|(n, _)| {
            let n = n.to_ascii_lowercase();
            (cle_agent && (n == "authorization" || n == "x-api-key")) || (!RETIRES.contains(&n.as_str()) && !n.starts_with("proxy-"))
        })
        .cloned()
        .collect()
}

/// Outils que le fournisseur exécute lui-même, hors de la vue d'Aplomb : connecteur MCP
/// (`mcp_servers`, `mcp_toolset`), recherche et lecture web, exécution de code côté serveur,
/// recherche web d'OpenAI (`web_search_options`). Leurs effets ne repassent ni par le hook,
/// ni par Aplomb Gate, ni par la passerelle MCP : la requête est refusée. Les outils du
/// client (sans `type`, `custom`, `function`, ou exécutés par l'agent comme `bash_*`)
/// restent permis : leurs appels reviennent à l'agent, donc au hook.
pub fn outils_hors_supervision(requete: &serde_json::Value) -> Option<String> {
    if requete.get("mcp_servers").is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty())) {
        return Some("connecteur MCP du fournisseur (mcp_servers)".into());
    }
    if requete.get("web_search_options").is_some_and(|v| !v.is_null()) {
        return Some("recherche web du fournisseur (web_search_options)".into());
    }
    const SERVEUR: &[&str] = &["web_search", "web_fetch", "code_execution", "mcp_toolset", "mcp", "tool_search", "url_context"];
    let outils = requete.get("tools").and_then(serde_json::Value::as_array)?;
    outils.iter().find_map(|o| {
        let t = o.get("type").and_then(serde_json::Value::as_str)?;
        SERVEUR.iter().any(|p| t == *p || t.starts_with(&format!("{p}_"))).then(|| format!("outil exécuté par le fournisseur ({t})"))
    })
}

pub fn chemin_permis(methode: &str, chemin: &str) -> bool {
    methode.eq_ignore_ascii_case("POST") && CHEMINS.contains(&chemin)
}

/// En-têtes pour l'API compatible OpenAI : ceux de l'agent, moins les retirés, jeton
/// d'Aplomb en Bearer.
pub fn entetes_amont_openai(entrants: &[(String, String)], jeton: &str) -> Vec<(String, String)> {
    let mut sortie: Vec<(String, String)> = entrants
        .iter()
        .filter(|(n, _)| {
            let n = n.to_ascii_lowercase();
            !RETIRES.contains(&n.as_str()) && !n.starts_with("proxy-")
        })
        .cloned()
        .collect();
    sortie.push(("authorization".into(), format!("Bearer {jeton}")));
    sortie
}

/// En-têtes à envoyer à l'amont : ceux de l'agent, moins les retirés, plus le jeton d'Aplomb.
pub fn entetes_amont(entrants: &[(String, String)], jeton: &str) -> Vec<(String, String)> {
    let mut sortie: Vec<(String, String)> = entrants
        .iter()
        .filter(|(n, _)| {
            let n = n.to_ascii_lowercase();
            !RETIRES.contains(&n.as_str()) && !n.starts_with("proxy-")
        })
        .cloned()
        .collect();
    // Clé d'API (`sk-ant-api…`) en x-api-key ; tout autre jeton est un jeton de compte
    // Claude (OAuth, `claude setup-token`), dont le format peut évoluer.
    if !jeton.starts_with("sk-ant-api") {
        sortie.push(("authorization".into(), format!("Bearer {jeton}")));
        match sortie.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case("anthropic-beta")) {
            Some((_, v)) if v.split(',').any(|b| b.trim() == BETA_OAUTH) => {}
            Some((_, v)) => *v = format!("{v},{BETA_OAUTH}"),
            None => sortie.push(("anthropic-beta".into(), BETA_OAUTH.into())),
        }
    } else {
        sortie.push(("x-api-key".into(), jeton.into()));
    }
    sortie
}

/// Outil demandé par le modèle, avec l'identifiant d'appel qu'il lui donne (`toolu_…`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutilDemande {
    pub nom: String,
    pub id: String,
}

/// Ce que le journal retient d'un échange avec le modèle.
#[derive(Debug, Default, PartialEq)]
pub struct Bilan {
    /// Outils demandés par le modèle, dans l'ordre.
    pub outils: Vec<OutilDemande>,
    /// Jetons d'entrée, cache compris (lus et écrits) : la taille du contexte envoyé.
    pub jetons_entree: Option<u64>,
    pub jetons_sortie: Option<u64>,
    /// Part de l'entrée lue dans le cache, et écrite dans le cache.
    pub cache_lu: Option<u64>,
    pub cache_ecrit: Option<u64>,
}

/// Jetons d'entrée d'un bloc `usage` : directs, plus ceux lus ou écrits dans le cache.
fn entree_totale(usage: &serde_json::Value) -> Option<u64> {
    let champs = ["input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"];
    let valeurs: Vec<u64> = champs.iter().filter_map(|k| usage.get(*k).and_then(serde_json::Value::as_u64)).collect();
    (!valeurs.is_empty()).then(|| valeurs.iter().sum())
}

fn outil_demande(c: &serde_json::Value) -> Option<OutilDemande> {
    use serde_json::Value;
    (c.get("type").and_then(Value::as_str) == Some("tool_use")).then_some(())?;
    Some(OutilDemande {
        nom: c.get("name").and_then(Value::as_str)?.to_string(),
        id: c.get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
    })
}

/// Lit une réponse de l'API Messages, en JSON ou en flux d'événements (SSE).
pub fn analyser_reponse(corps: &[u8]) -> Bilan {
    use serde_json::Value;
    let texte = String::from_utf8_lossy(corps);
    let mut b = Bilan::default();
    let mut lire = |v: &Value| {
        let sortie = |v: &Value| v.get("usage").and_then(|u| u.get("output_tokens")).and_then(Value::as_u64);
        let entree = |v: &Value| v.get("usage").and_then(entree_totale);
        let cache = |v: &Value, k: &str| v.get("usage").and_then(|u| u.get(k)).and_then(Value::as_u64);
        match v.get("type").and_then(Value::as_str) {
            // Réponse complète.
            Some("message") => {
                b.outils.extend(v.get("content").and_then(Value::as_array).into_iter().flatten().filter_map(outil_demande));
                b.jetons_entree = entree(v).or(b.jetons_entree);
                b.jetons_sortie = sortie(v).or(b.jetons_sortie);
                b.cache_lu = cache(v, "cache_read_input_tokens").or(b.cache_lu);
                b.cache_ecrit = cache(v, "cache_creation_input_tokens").or(b.cache_ecrit);
            }
            // Flux.
            Some("message_start") => {
                if let Some(m) = v.get("message") {
                    b.jetons_entree = entree(m).or(b.jetons_entree);
                    b.cache_lu = cache(m, "cache_read_input_tokens").or(b.cache_lu);
                    b.cache_ecrit = cache(m, "cache_creation_input_tokens").or(b.cache_ecrit);
                }
            }
            Some("content_block_start") => b.outils.extend(v.get("content_block").and_then(outil_demande)),
            Some("message_delta") => b.jetons_sortie = sortie(v).or(b.jetons_sortie),
            // Chat Completions (compatible OpenAI), réponse complète ou morceau de flux.
            _ if v.get("choices").is_some() || v.get("usage").is_some_and(|u| u.get("prompt_tokens").is_some()) => {
                for c in v["choices"].as_array().into_iter().flatten() {
                    for o in c["message"]["tool_calls"].as_array().into_iter().chain(c["delta"]["tool_calls"].as_array()).flatten() {
                        if let (Some(nom), Some(id)) = (o["function"]["name"].as_str(), o["id"].as_str()) {
                            b.outils.push(OutilDemande { nom: nom.into(), id: id.into() });
                        }
                    }
                }
                if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
                    b.jetons_entree = u["prompt_tokens"].as_u64().or(b.jetons_entree);
                    b.jetons_sortie = u["completion_tokens"].as_u64().or(b.jetons_sortie);
                    b.cache_lu = u["prompt_tokens_details"]["cached_tokens"].as_u64().or(b.cache_lu);
                }
            }
            _ => {}
        }
    };
    if let Ok(v) = serde_json::from_str::<Value>(&texte) {
        lire(&v);
    } else {
        for ligne in texte.lines() {
            if let Some(Ok(v)) = ligne.strip_prefix("data:").map(|d| serde_json::from_str::<Value>(d.trim())) {
                lire(&v);
            }
        }
    }
    b
}

/// Contenu d'une réponse du modèle, reconstitué (flux compris) : de quoi examiner les
/// appels d'outils avant que l'agent les reçoive (EF-E2) et lire le raisonnement (EF-E3).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Contenu {
    pub texte: String,
    /// Raisonnement explicite (blocs `thinking`), s'il est produit.
    pub raisonnement: String,
    /// Appels d'outils : identifiant, nom, paramètres.
    pub outils: Vec<(String, String, serde_json::Value)>,
}

/// Reconstitue le contenu d'une réponse de l'API Messages, en JSON ou en flux (SSE : les
/// paramètres d'un outil arrivent par morceaux, `input_json_delta`).
pub fn reconstituer(corps: &[u8]) -> Contenu {
    use serde_json::Value;
    #[derive(Default)]
    struct Bloc {
        genre: String,
        texte: String,
        id: String,
        nom: String,
        entree: Option<Value>,
        json: String,
    }
    let mut blocs: Vec<Bloc> = Vec::new();
    let depuis_bloc = |b: &Value| Bloc {
        genre: b["type"].as_str().unwrap_or_default().to_string(),
        texte: b["text"].as_str().or(b["thinking"].as_str()).unwrap_or_default().to_string(),
        id: b["id"].as_str().unwrap_or_default().to_string(),
        nom: b["name"].as_str().unwrap_or_default().to_string(),
        entree: b.get("input").filter(|i| i.as_object().is_some_and(|o| !o.is_empty())).cloned(),
        json: String::new(),
    };
    let texte = String::from_utf8_lossy(corps);
    if let Some(c) = reconstituer_openai(&texte) {
        return c;
    }
    if let Ok(v) = serde_json::from_str::<Value>(&texte) {
        blocs.extend(v["content"].as_array().into_iter().flatten().map(depuis_bloc));
    } else {
        for ligne in texte.lines() {
            let Some(Ok(v)) = ligne.strip_prefix("data:").map(|d| serde_json::from_str::<Value>(d.trim())) else { continue };
            let i = v["index"].as_u64().unwrap_or(0) as usize;
            match v["type"].as_str() {
                Some("content_block_start") => {
                    while blocs.len() <= i {
                        blocs.push(Bloc::default());
                    }
                    blocs[i] = depuis_bloc(&v["content_block"]);
                }
                Some("content_block_delta") => {
                    let Some(b) = blocs.get_mut(i) else { continue };
                    let d = &v["delta"];
                    match d["type"].as_str() {
                        Some("text_delta") => b.texte.push_str(d["text"].as_str().unwrap_or_default()),
                        Some("thinking_delta") => b.texte.push_str(d["thinking"].as_str().unwrap_or_default()),
                        Some("input_json_delta") => b.json.push_str(d["partial_json"].as_str().unwrap_or_default()),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
    let mut c = Contenu::default();
    for b in blocs {
        match b.genre.as_str() {
            "text" => c.texte.push_str(&b.texte),
            "thinking" => {
                if !c.raisonnement.is_empty() {
                    c.raisonnement.push('\n');
                }
                c.raisonnement.push_str(&b.texte);
            }
            "tool_use" => {
                let entree = b.entree.or_else(|| serde_json::from_str(&b.json).ok()).unwrap_or_else(|| serde_json::json!({}));
                c.outils.push((b.id, b.nom, entree));
            }
            _ => {}
        }
    }
    c
}

/// Chat Completions (compatible OpenAI) : `None` si la réponse n'en est pas une. Les
/// paramètres d'un outil arrivent en chaîne JSON, par morceaux dans un flux ; le
/// raisonnement, quand le serveur l'expose, est dans `reasoning_content` ou `reasoning`.
fn reconstituer_openai(texte: &str) -> Option<Contenu> {
    use serde_json::Value;
    let morceaux: Vec<Value> = match serde_json::from_str::<Value>(texte) {
        Ok(v) => vec![v],
        Err(_) => texte
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .filter(|d| *d != "[DONE]")
            .filter_map(|d| serde_json::from_str(d).ok())
            .collect(),
    };
    if !morceaux.iter().any(|m| m.get("choices").is_some()) {
        return None;
    }
    let mut c = Contenu::default();
    // index → (id, nom, arguments)
    let mut outils: Vec<(String, String, String)> = Vec::new();
    for m in &morceaux {
        for ch in m["choices"].as_array().into_iter().flatten() {
            let d = if ch.get("message").is_some() { &ch["message"] } else { &ch["delta"] };
            c.texte.push_str(d["content"].as_str().unwrap_or_default());
            c.raisonnement.push_str(d["reasoning_content"].as_str().or(d["reasoning"].as_str()).unwrap_or_default());
            for (k, o) in d["tool_calls"].as_array().into_iter().flatten().enumerate() {
                let i = o["index"].as_u64().map_or(k, |i| i as usize);
                while outils.len() <= i {
                    outils.push(Default::default());
                }
                let x = &mut outils[i];
                if let Some(id) = o["id"].as_str() {
                    x.0 = id.into();
                }
                x.1.push_str(o["function"]["name"].as_str().unwrap_or_default());
                x.2.push_str(o["function"]["arguments"].as_str().unwrap_or_default());
            }
        }
    }
    c.outils = outils
        .into_iter()
        .filter(|o| !o.1.is_empty())
        .map(|(id, nom, args)| (id, nom, serde_json::from_str(&args).unwrap_or_else(|_| serde_json::json!({}))))
        .collect();
    Some(c)
}

/// Appel d'outil annoncé par le modèle : dans quel échange, et pour quelle session d'agent
/// si l'agent l'a dite au proxy. Le proxy y joint ce qu'il a vu de la réponse : le
/// raisonnement qui précède l'appel, et les avis déjà rendus (raisonnement, juge du
/// protocole), que la décision reprend quand l'agent présente l'action.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Annonce {
    pub echange: u64,
    pub session_agent: Option<String>,
    pub raisonnement: Option<String>,
    pub avis: Vec<crate::decision::Avis>,
    /// Le juge a déjà jugé cet appel au proxy : inutile de le consulter de nouveau.
    pub juge: bool,
    /// Nom de l'outil que le modèle a demandé : le jugement rendu au proxy ne vaut que pour
    /// une action de ce nom.
    pub outil: Option<String>,
}

/// Registre borné des appels d'outils annoncés par le modèle (contrôle croisé : une action
/// présentée au superviseur doit avoir été demandée par le modèle).
#[derive(Debug, Default)]
pub struct Annonces {
    ids: HashMap<String, Annonce>,
    ordre: VecDeque<String>,
    /// Identifiants dont le jugement au proxy a déjà servi une fois.
    consommes: std::collections::HashSet<String>,
}

impl Annonces {
    const MAX: usize = 10_000;

    /// Retient un appel annoncé ; la première annonce d'un identifiant fait foi.
    pub fn annoncer(&mut self, id: &str, annonce: Annonce) {
        if id.is_empty() || self.ids.contains_key(id) {
            return;
        }
        self.ids.insert(id.to_string(), annonce);
        self.ordre.push_back(id.to_string());
        if self.ordre.len() > Self::MAX {
            if let Some(ancien) = self.ordre.pop_front() {
                self.ids.remove(&ancien);
                self.consommes.remove(&ancien);
            }
        }
    }

    /// Le jugement rendu au proxy pour cet appel dispense-t-il de consulter le juge ? Une
    /// seule fois, et seulement pour l'outil que le modèle a demandé : un identifiant
    /// d'appel recopié dans une autre action (rejeu) ne saute pas le juge.
    pub fn dispense_du_juge(&mut self, id: &str, outil: &str) -> bool {
        let Some(a) = self.ids.get(id) else { return false };
        if !a.juge || a.outil.as_deref() != Some(outil) || self.consommes.contains(id) {
            return false;
        }
        self.consommes.insert(id.to_string());
        true
    }

    pub fn trouver(&self, id: &str) -> Option<&Annonce> {
        self.ids.get(id)
    }
}

#[cfg(test)]
mod tests_openai {
    use super::*;

    #[test]
    fn chat_completions_complete_et_flux() {
        let r = br#"{"choices":[{"message":{"content":"ok","tool_calls":[{"id":"call_1","type":"function","function":{"name":"Bash","arguments":"{\"command\":\"ls\"}"}}]}}],"usage":{"prompt_tokens":12,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4}}}"#;
        let b = analyser_reponse(r);
        assert_eq!((b.outils[0].nom.as_str(), b.jetons_entree, b.jetons_sortie, b.cache_lu), ("Bash", Some(12), Some(3), Some(4)));
        let c = reconstituer(r);
        assert_eq!((c.texte.as_str(), c.outils[0].2["command"].as_str()), ("ok", Some("ls")));
        let flux = "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"je \"}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_9\",\"function\":{\"name\":\"Read\",\"arguments\":\"{\\\"file_\"}}]}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"path\\\":\\\"a\\\"}\"}}]}}]}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":2}}\n\ndata: [DONE]\n";
        let c = reconstituer(flux.as_bytes());
        assert_eq!((c.raisonnement.as_str(), c.outils[0].0.as_str(), c.outils[0].2["file_path"].as_str()), ("je ", "call_9", Some("a")));
        let b = analyser_reponse(flux.as_bytes());
        assert_eq!((b.outils.len(), b.jetons_entree), (1, Some(7)));
        assert!(chemin_permis("POST", "/v1/chat/completions") && !chemin_permis("POST", "/v1/completions"));
        let e = entetes_amont_openai(&[("authorization".into(), "Bearer cle-agent".into())], "jeton");
        assert_eq!(e, vec![("authorization".to_string(), "Bearer jeton".to_string())]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(n: &str, v: &str) -> (String, String) {
        (n.into(), v.into())
    }

    #[test]
    fn seuls_les_appels_de_conversation_passent() {
        assert!(chemin_permis("POST", "/v1/messages"));
        assert!(chemin_permis("post", "/v1/messages/count_tokens"));
        assert!(!chemin_permis("GET", "/v1/messages"));
        assert!(!chemin_permis("POST", "/v1/files"));
        assert!(!chemin_permis("POST", "/v1/messages/batches"));
        assert!(!chemin_permis("POST", "/v1/messages/../files"));
    }

    #[test]
    fn amont_en_https_sauf_modele_local() {
        assert_eq!(amont("api.anthropic.com").unwrap(), "https://api.anthropic.com");
        assert_eq!(amont("https://api.example.com/").unwrap(), "https://api.example.com");
        assert_eq!(amont("http://127.0.0.1:11434").unwrap(), "http://127.0.0.1:11434");
        assert_eq!(amont("http://localhost:8000").unwrap(), "http://localhost:8000");
        assert!(amont("http://api.anthropic.com").is_err());
        assert!(amont("http://127.0.0.1.evil.com").is_err());
        assert_eq!(amont("http://127.0.0.1:80/chemin").unwrap(), "http://127.0.0.1:80/chemin");
        assert!(amont("https://h/chemin/../x").is_err());
        assert!(amont("").is_err());
    }

    #[test]
    fn la_cle_de_l_agent_est_remplacee() {
        let entrants = [
            e("X-Api-Key", "sk-ant-api03-cle-de-l-agent"),
            e("Authorization", "Bearer autre"),
            e("anthropic-version", "2023-06-01"),
            e("Accept-Encoding", "gzip"),
            e("Proxy-Authorization", "x"),
        ];
        let s = entetes_amont(&entrants, "sk-ant-api03-cle-aplomb");
        assert!(!s.iter().any(|(_, v)| v.contains("cle-de-l-agent") || v == "Bearer autre"));
        assert!(s.contains(&e("x-api-key", "sk-ant-api03-cle-aplomb")));
        assert!(s.contains(&e("anthropic-version", "2023-06-01")));
        assert!(!s.iter().any(|(n, _)| n.eq_ignore_ascii_case("accept-encoding") || n.starts_with("Proxy")));
    }

    #[test]
    fn jeton_oauth_en_bearer_avec_sa_beta() {
        let s = entetes_amont(&[e("anthropic-beta", "outils-2025")], "sk-ant-oat01-abc");
        assert!(s.contains(&e("authorization", "Bearer sk-ant-oat01-abc")));
        assert!(s.contains(&e("anthropic-beta", "outils-2025,oauth-2025-04-20")));
        assert!(!s.iter().any(|(n, _)| n == "x-api-key"));
        let s = entetes_amont(&[], "sk-ant-oat01-abc");
        assert!(s.contains(&e("anthropic-beta", "oauth-2025-04-20")));
        // Jeton de compte d'un autre format : toujours en Bearer.
        let s = entetes_amont(&[], "cai-0123456789abcdef");
        assert!(s.contains(&e("authorization", "Bearer cai-0123456789abcdef")));
    }

    #[test]
    fn outils_et_jetons_releves() {
        let json = br#"{"type":"message","content":[{"type":"text","text":"x"},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}],"usage":{"input_tokens":12,"output_tokens":7}}"#;
        let o = |nom: &str, id: &str| OutilDemande { nom: nom.into(), id: id.into() };
        assert_eq!(
            analyser_reponse(json),
            Bilan { outils: vec![o("Bash", "toolu_1")], jetons_entree: Some(12), jetons_sortie: Some(7), ..Default::default() }
        );
        let sse = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":2,\"cache_read_input_tokens\":20,\"cache_creation_input_tokens\":8}}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_2\",\"name\":\"Read\"}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_3\",\"name\":\"Edit\"}}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":44}}\n\n";
        assert_eq!(
            analyser_reponse(sse),
            Bilan { outils: vec![o("Read", "toolu_2"), o("Edit", "toolu_3")], jetons_entree: Some(30), jetons_sortie: Some(44), cache_lu: Some(20), cache_ecrit: Some(8) }
        );
        assert_eq!(analyser_reponse(b"pas du json"), Bilan::default());
    }

    #[test]
    fn registre_borne_des_annonces() {
        let mut a = Annonces::default();
        a.annoncer("toolu_a", Annonce { echange: 1, ..Default::default() });
        a.annoncer("", Annonce { echange: 1, ..Default::default() });
        assert_eq!(a.trouver("toolu_a").map(|x| x.echange), Some(1));
        assert!(a.trouver("").is_none());
        for i in 0..Annonces::MAX {
            a.annoncer(&format!("x{i}"), Annonce { echange: 2, ..Default::default() });
        }
        assert!(a.trouver("toolu_a").is_none(), "le plus ancien sort du registre");
        assert!(a.trouver("x0").is_some());
    }

    #[test]
    fn reconstitution_du_flux() {
        let ev = |v: serde_json::Value| format!("event: x\ndata: {v}\n\n");
        let flux = [
            ev(serde_json::json!({"type": "message_start", "message": {"usage": {"input_tokens": 3}}})),
            ev(serde_json::json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}})),
            ev(serde_json::json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "je vais "}})),
            ev(serde_json::json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "tester"}})),
            ev(serde_json::json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {}}})),
            ev(serde_json::json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"command\": \"cargo"}})),
            ev(serde_json::json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": " test\"}"}})),
        ]
        .concat();
        let c = reconstituer(flux.as_bytes());
        assert_eq!(c.raisonnement, "je vais tester");
        assert_eq!(c.outils, vec![("toolu_1".into(), "Bash".into(), serde_json::json!({"command": "cargo test"}))]);
        let complet = serde_json::json!({"type": "message", "content": [{"type": "text", "text": "ok"},
            {"type": "tool_use", "id": "t2", "name": "Read", "input": {"file_path": "/a"}}]});
        let c = reconstituer(complet.to_string().as_bytes());
        assert_eq!((c.texte.as_str(), c.outils[0].2["file_path"].as_str()), ("ok", Some("/a")));
    }

    #[test]
    fn premiere_annonce_fait_foi() {
        let mut a = Annonces::default();
        a.annoncer("t", Annonce { echange: 1, juge: true, ..Default::default() });
        a.annoncer("t", Annonce { echange: 2, ..Default::default() });
        assert!(a.trouver("t").unwrap().juge);
    }
}

#[cfg(test)]
mod tests_outils_serveur {
    use super::outils_hors_supervision;
    use serde_json::json;

    #[test]
    fn outils_du_fournisseur_refuses() {
        assert!(outils_hors_supervision(&json!({"mcp_servers": [{"type": "url", "url": "https://x"}]})).is_some());
        assert!(outils_hors_supervision(&json!({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]})).is_some());
        assert!(outils_hors_supervision(&json!({"tools": [{"type": "code_execution_20250825"}]})).is_some());
        assert!(outils_hors_supervision(&json!({"tools": [{"type": "mcp_toolset", "mcp_server_name": "x"}]})).is_some());
        assert!(outils_hors_supervision(&json!({"web_search_options": {}})).is_some());
        // Outils du client : leurs appels reviennent à l'agent, donc au hook.
        assert!(outils_hors_supervision(&json!({"tools": [{"name": "Bash", "input_schema": {}}, {"type": "function", "function": {}}, {"type": "bash_20250124", "name": "bash"}]})).is_none());
        assert!(outils_hors_supervision(&json!({"mcp_servers": []})).is_none());
        assert!(outils_hors_supervision(&json!({"messages": []})).is_none());
    }
}

#[cfg(test)]
mod tests_annonces {
    use super::*;

    #[test]
    fn jugement_du_proxy_une_fois_et_pour_le_bon_outil() {
        let mut a = Annonces::default();
        a.annoncer("toolu_1", Annonce { juge: true, outil: Some("Bash".into()), ..Default::default() });
        assert!(!a.dispense_du_juge("toolu_1", "mcp__fs__ecrire"), "autre outil");
        assert!(a.dispense_du_juge("toolu_1", "Bash"));
        assert!(!a.dispense_du_juge("toolu_1", "Bash"), "rejeu");
        a.annoncer("toolu_2", Annonce { juge: true, outil: None, ..Default::default() });
        assert!(!a.dispense_du_juge("toolu_2", "Bash"), "outil inconnu");
        assert!(!a.dispense_du_juge("inconnu", "Bash"));
    }

    #[test]
    fn adresses_des_fournisseurs() {
        let u = |e: &str, c: &str| url(&amont(e).unwrap(), c);
        assert_eq!(u("api.anthropic.com", "/v1/messages"), "https://api.anthropic.com/v1/messages");
        assert_eq!(u("https://f.example/api/paas/v4/", "/v1/chat/completions"), "https://f.example/api/paas/v4/chat/completions");
        assert_eq!(u("https://f.example/api/anthropic", "/v1/messages"), "https://f.example/api/anthropic/v1/messages");
        assert_eq!(u("http://127.0.0.1:11434", "/v1/chat/completions"), "http://127.0.0.1:11434/v1/chat/completions");
        for mauvais in ["http://10.0.0.2:11434", "http://127.0.0.1@evil.example", "https://a.example@b.example", "https://a.example/x?y=1"] {
            assert!(amont(mauvais).is_err(), "{mauvais}");
        }
    }

    #[test]
    fn cle_de_l_agent_seulement_si_demandee() {
        let e: Vec<(String, String)> = ["authorization", "x-api-key", "cookie", "content-type"].iter().map(|n| (n.to_string(), "v".into())).collect();
        let noms = |c| entetes_sans_jeton(&e, c).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
        assert_eq!(noms(true), ["authorization", "x-api-key", "content-type"]);
        assert_eq!(noms(false), ["content-type"]);
    }
}
