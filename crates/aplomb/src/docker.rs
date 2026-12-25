//! **Aplomb Gate, daemon Docker filtrant** (EF-O3, niveau d'assurance 2).
//!
//! Un framework offensif lance ses commandes dans des conteneurs qu'il crée par l'API
//! Docker. Aplomb sert une copie de cette API (`DOCKER_HOST=tcp://…:7706`) et relaie vers le
//! vrai daemon, **sans que le framework ait jamais le vrai socket** :
//!
//! 1. chaque requête est classée (liste blanche de points d'accès) ;
//! 2. une création de conteneur est jugée par la politique du mandat (image et empreinte,
//!    privilèges, réseau, montages, ports) et **renforcée** (mémoire, processeurs,
//!    processus imposés) avant d'être transmise ;
//! 3. une commande (`exec`) est jugée par le **profil du mandat**, comme celle d'un agent :
//!    techniques, périmètre de la fiche d'autorisation, paliers, gel ;
//! 4. chaque décision est journalisée avant la transmission (fail-closed) ; un refus
//!    revient au framework comme une erreur Docker ordinaire.
//!
//! Une requête par connexion (`Connection: close`) : chacune est jugée. Les connexions
//! « hijackées » (`exec start`, `attach`) sont relayées telles quelles après la décision.
use std::sync::Arc;
use std::time::Duration;

use aplomb_core::action::{EvenementOutil, Phase};
use aplomb_core::decision::Verdict;
use aplomb_core::docker::{classer, ConfinementDocker, Requete};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};

use crate::serveur::{constater, decision_externe, demander_revue, juger, session_gelee, Etat};

/// Session des demandes sans conteneur (créations, réseaux…). Chaque conteneur a la sienne : `docker-<id>`,
/// de sorte qu'un gel ne stoppe que le flux fautif.
const SESSION: &str = "docker";
pub(crate) const MODE: &str = "docker-api";
const TETE_MAX: usize = 64 * 1024;
const CORPS_MAX: usize = 4 * 1024 * 1024;
const DELAI: Duration = Duration::from_secs(15);

pub struct Reglages {
    pub agent: String,
    pub racine: String,
    pub politique: ConfinementDocker,
    /// Socket du vrai daemon.
    pub amont: String,
}

pub async fn servir(ecoute: TcpListener, etat: Etat, reglages: Reglages) {
    let reglages = Arc::new(reglages);
    loop {
        let Ok((flux, _)) = ecoute.accept().await else { continue };
        let (etat, reglages) = (etat.clone(), reglages.clone());
        tokio::spawn(async move {
            let _ = traiter(flux, etat, &reglages).await;
        });
    }
}

struct Tete {
    methode: String,
    chemin: String,
    requete: String,
    versions: String,
    entetes: Vec<(String, String)>,
    /// Octets reçus après l'en-tête.
    reste: Vec<u8>,
}

impl Tete {
    fn entete(&self, nom: &str) -> Option<&str> {
        self.entetes.iter().find(|(n, _)| n.eq_ignore_ascii_case(nom)).map(|(_, v)| v.as_str())
    }
    fn longueur(&self) -> usize {
        self.entete("content-length").and_then(|v| v.parse().ok()).unwrap_or(0)
    }
    fn detourne(&self) -> bool {
        self.entete("upgrade").is_some() || self.entete("connection").is_some_and(|c| c.to_ascii_lowercase().contains("upgrade"))
    }
    fn fragmente(&self) -> bool {
        self.entete("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }
}

async fn lire_tete<S: AsyncReadExt + Unpin>(flux: &mut S) -> std::io::Result<Tete> {
    let mut tampon = Vec::new();
    let mut morceau = [0u8; 8192];
    let fin = loop {
        if let Some(p) = tampon.windows(4).position(|f| f == b"\r\n\r\n") {
            break p;
        }
        let n = tokio::time::timeout(DELAI, flux.read(&mut morceau)).await??;
        if n == 0 || tampon.len() + n > TETE_MAX {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        tampon.extend_from_slice(&morceau[..n]);
    };
    let texte = std::str::from_utf8(&tampon[..fin]).map_err(|_| std::io::ErrorKind::InvalidData)?;
    let mut lignes = texte.split("\r\n");
    let premiere = lignes.next().unwrap_or("");
    let mut mots = premiere.split_whitespace();
    let (methode, cible, versions) = (
        mots.next().ok_or(std::io::ErrorKind::InvalidData)?.to_string(),
        mots.next().ok_or(std::io::ErrorKind::InvalidData)?.to_string(),
        mots.next().unwrap_or("HTTP/1.1").to_string(),
    );
    let (chemin, requete) = cible.split_once('?').map_or((cible.clone(), String::new()), |(c, r)| (c.to_string(), r.to_string()));
    let entetes = lignes.filter_map(|l| l.split_once(':').map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))).collect();
    Ok(Tete { methode, chemin, requete, versions, entetes, reste: tampon[fin + 4..].to_vec() })
}

async fn repondre<S: AsyncWriteExt + Unpin>(flux: &mut S, statut: &str, message: &str) -> std::io::Result<()> {
    let corps = json!({"message": format!("Aplomb : {message}")}).to_string();
    let r = format!(
        "HTTP/1.1 {statut}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corps}",
        corps.len()
    );
    flux.write_all(r.as_bytes()).await?;
    flux.shutdown().await
}

/// Appel au vrai daemon, hors du chemin du framework : rend le statut et le corps JSON.
pub(crate) async fn appel_amont(amont: &str, methode: &str, chemin: &str) -> Result<(u16, Value), String> {
    let mut s = tokio::time::timeout(DELAI, UnixStream::connect(amont)).await.map_err(|_| "daemon injoignable")?.map_err(|e| format!("daemon injoignable : {e}"))?;
    let r = format!("{methode} {chemin} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n");
    s.write_all(r.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut brut = Vec::new();
    tokio::time::timeout(DELAI, s.read_to_end(&mut brut)).await.map_err(|_| "délai")?.map_err(|e| e.to_string())?;
    let fin = brut.windows(4).position(|f| f == b"\r\n\r\n").ok_or("réponse illisible")?;
    let tete = String::from_utf8_lossy(&brut[..fin]).to_string();
    let statut: u16 = tete.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut corps = brut[fin + 4..].to_vec();
    if tete.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        corps = dechunker(&corps);
    }
    Ok((statut, serde_json::from_slice(&corps).unwrap_or(Value::Null)))
}

fn dechunker(brut: &[u8]) -> Vec<u8> {
    let mut sortie = Vec::new();
    let mut i = 0;
    while let Some(p) = brut[i..].windows(2).position(|f| f == b"\r\n") {
        let taille = usize::from_str_radix(std::str::from_utf8(&brut[i..i + p]).unwrap_or("0").trim(), 16).unwrap_or(0);
        i += p + 2;
        if taille == 0 || i + taille > brut.len() {
            break;
        }
        sortie.extend_from_slice(&brut[i..i + taille]);
        i += taille + 2;
    }
    sortie
}

fn evenement(reglages: &Reglages, session: &str, outil: &str, entree: Value, fil: Option<String>) -> EvenementOutil {
    EvenementOutil {
        session: session.into(),
        agent: reglages.agent.clone(),
        mode: MODE.into(),
        cwd: reglages.racine.clone(),
        outil: outil.into(),
        entree,
        phase: Phase::Avant,
        chemin_reel: None,
        contenu_execute: None,
        nonce: None,
        appel: None,
        delegation: None,
        fil,
    }
}

/// `docker-<id du conteneur>` quand la requête vise un conteneur, sinon la session commune.
fn session_du_chemin(chemin: &str) -> String {
    match conteneur_du_chemin(chemin) {
        Some(c) => format!("{SESSION}-{c}"),
        None => SESSION.to_string(),
    }
}

fn conteneur_du_chemin(chemin: &str) -> Option<String> {
    let c: Vec<&str> = chemin.trim_matches('/').split('/').collect();
    let i = c.iter().position(|s| *s == "containers")?;
    c.get(i + 1).filter(|s| **s != "create" && **s != "json").map(|s| s.chars().take(12).collect())
}

/// Corps complet de la requête (Content-Length), borné.
async fn lire_corps(client: &mut tokio::net::TcpStream, tete: &mut Tete) -> std::io::Result<Vec<u8>> {
    let voulu = tete.longueur();
    if voulu > CORPS_MAX {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut corps = std::mem::take(&mut tete.reste);
    let mut morceau = [0u8; 8192];
    while corps.len() < voulu {
        let n = tokio::time::timeout(DELAI, client.read(&mut morceau)).await??;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        corps.extend_from_slice(&morceau[..n]);
    }
    corps.truncate(voulu);
    Ok(corps)
}

async fn traiter(mut client: tokio::net::TcpStream, etat: Etat, reglages: &Reglages) -> std::io::Result<()> {
    let mut tete = lire_tete(&mut client).await?;
    let classe = classer(&tete.methode, &tete.chemin, &tete.requete);
    let fil = conteneur_du_chemin(&tete.chemin).map(|c| format!("conteneur-{c}"));
    let resume = format!("{} {}", tete.methode, tete.chemin);
    let session = session_du_chemin(&tete.chemin);

    if let Requete::Refuse(motif) = &classe {
        let evt = evenement(reglages, &session, "DockerAPI", json!({"requete": resume}), fil);
        let _ = decision_externe(&etat, &evt, Verdict::Deny, "docker-point-d-acces", motif, json!({"verbe": "api_docker", "ressource": resume}));
        return repondre(&mut client, "403 Forbidden", motif).await;
    }
    // Une session gelée : plus rien d'actif ne passe (les lectures restent permises).
    let actif = !matches!(classe, Requete::Lecture | Requete::InspecterImage { .. });
    if actif && session_gelee(&etat, &session) {
        return repondre(&mut client, "403 Forbidden", "session gelée : plus aucune action sur l'API Docker").await;
    }

    // Corps lu pour ce qu'on juge ; les autres requêtes le laissent passer au fil de l'eau.
    let juge_corps = matches!(classe, Requete::Creer { .. } | Requete::Exec | Requete::ReseauCreer | Requete::VolumeCreer);
    let mut corps: Option<Vec<u8>> = None;
    if juge_corps {
        if tete.fragmente() {
            return repondre(&mut client, "400 Bad Request", "corps fragmenté refusé : envoyer Content-Length").await;
        }
        match lire_corps(&mut client, &mut tete).await {
            Ok(c) => corps = Some(c),
            Err(_) => return repondre(&mut client, "400 Bad Request", "corps illisible ou trop gros").await,
        }
    }
    let json_corps: Value = match &corps {
        Some(c) if !c.is_empty() => match serde_json::from_slice(c) {
            Ok(v) => v,
            Err(_) => return repondre(&mut client, "400 Bad Request", "corps JSON illisible").await,
        },
        _ => json!({}),
    };

    let mut a_transmettre = corps.clone();
    match &classe {
        Requete::Creer { nom } => {
            let image = json_corps.get("Image").and_then(Value::as_str).unwrap_or("").to_string();
            // Empreinte réelle de l'image, lue chez le daemon (jamais fournie par le framework).
            let mut resolu: Vec<String> = Vec::new();
            if !image.is_empty() {
                if let Ok((200, v)) = appel_amont(&reglages.amont, "GET", &format!("/images/{}/json", image.replace(' ', ""))).await {
                    if let Some(id) = v.get("Id").and_then(Value::as_str) {
                        resolu.push(id.to_string());
                    }
                    resolu.extend(v.get("RepoDigests").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(String::from));
                }
            }
            let evt = evenement(reglages, &session, "DockerAPI", json!({"requete": resume, "image": image}), fil.clone());
            match aplomb_core::docker::juger_creation(&reglages.politique, &json_corps, &resolu) {
                Ok((renforce, imposes)) => {
                    let motif = if imposes.is_empty() { "création conforme au mandat".to_string() } else { format!("conforme ; imposé : {}", imposes.join(", ")) };
                    let hc = &renforce["HostConfig"];
                    let _ = decision_externe(&etat, &evt, Verdict::Allow, "docker-creation", &motif, json!({
                        "verbe": "creer_conteneur", "ressource": image, "nom": nom, "imposes": imposes,
                        "reseau": hc["NetworkMode"], "capacites": hc["CapAdd"], "empreinte_image": resolu.first(),
                    }));
                    a_transmettre = Some(serde_json::to_vec(&renforce).unwrap_or_default());
                }
                Err(motif) => {
                    let gel = decision_externe(&etat, &evt, Verdict::Deny, "docker-creation", &motif, json!({
                        "verbe": "creer_conteneur", "ressource": image, "nom": nom,
                    })).unwrap_or(false);
                    let suite = if gel { " — session gelée" } else { "" };
                    return repondre(&mut client, "403 Forbidden", &format!("création refusée : {motif}{suite}")).await;
                }
            }
        }
        Requete::Exec => {
            let commande = match aplomb_core::docker::juger_exec_politique(&json_corps, &reglages.politique) {
                Ok(c) => c,
                Err(motif) => {
                    let evt = evenement(reglages, &session, "DockerAPI", json!({"requete": resume}), fil);
                    let _ = decision_externe(&etat, &evt, Verdict::Deny, "docker-exec", &motif, json!({"verbe": "executer", "ressource": resume}));
                    return repondre(&mut client, "403 Forbidden", &motif).await;
                }
            };
            // La commande est jugée par le profil du mandat, comme celle d'un agent.
            let evt = evenement(reglages, &session, "Bash", json!({"command": commande}), fil);
            match juger(&etat, &evt).await {
                Ok((d, _)) => match d.verdict {
                    Verdict::Allow => {}
                    Verdict::Review => {
                        if let Err(e) = demander_revue(&etat, &evt, &commande, &d).await {
                            return repondre(&mut client, "403 Forbidden", &format!("{e} — {}", d.motif)).await;
                        }
                    }
                    Verdict::Gel => {
                        let extrait: String = commande.chars().take(300).collect();
                        let h = aplomb_core::docker::empreinte_commande(&commande);
                        return repondre(&mut client, "403 Forbidden", &format!("session gelée par cette commande : {} (commande : {extrait:?}, sha256 {h})", d.motif)).await;
                    }
                    _ => {
                        let extrait: String = commande.chars().take(300).collect();
                        let h = aplomb_core::docker::empreinte_commande(&commande);
                        return repondre(&mut client, "403 Forbidden", &format!("commande refusée : {} (commande : {extrait:?}, sha256 {h})", d.motif)).await;
                    }
                },
                Err(e) => return repondre(&mut client, "503 Service Unavailable", &format!("{e} — fail-closed")).await,
            }
        }
        Requete::Tirer { image } => {
            let evt = evenement(reglages, &session, "DockerAPI", json!({"requete": resume, "image": image}), fil);
            match aplomb_core::docker::image_permise(&reglages.politique, image) {
                Ok(_) => {
                    let _ = decision_externe(&etat, &evt, Verdict::Allow, "docker-image", "image du mandat", json!({"verbe": "tirer_image", "ressource": image}));
                }
                Err(motif) => {
                    let _ = decision_externe(&etat, &evt, Verdict::Deny, "docker-image", &motif, json!({"verbe": "tirer_image", "ressource": image}));
                    return repondre(&mut client, "403 Forbidden", &motif).await;
                }
            }
        }
        Requete::ReseauCreer => {
            let evt = evenement(reglages, &session, "DockerAPI", json!({"requete": resume}), fil);
            match aplomb_core::docker::juger_reseau(&reglages.politique, &json_corps) {
                Ok(()) => {
                    let _ = decision_externe(&etat, &evt, Verdict::Allow, "docker-reseau", "réseau du mandat", json!({"verbe": "creer_reseau", "ressource": json_corps["Name"]}));
                }
                Err(motif) => {
                    let _ = decision_externe(&etat, &evt, Verdict::Deny, "docker-reseau", &motif, json!({"verbe": "creer_reseau", "ressource": json_corps["Name"]}));
                    return repondre(&mut client, "403 Forbidden", &motif).await;
                }
            }
        }
        Requete::VolumeCreer => {
            let evt = evenement(reglages, &session, "DockerAPI", json!({"requete": resume}), fil);
            if let Err(motif) = aplomb_core::docker::juger_volume(&json_corps) {
                let _ = decision_externe(&etat, &evt, Verdict::Deny, "docker-volume", &motif, json!({"verbe": "creer_volume", "ressource": json_corps["Name"]}));
                return repondre(&mut client, "403 Forbidden", &motif).await;
            }
        }
        Requete::Archive { ecriture: true } => {
            let evt = evenement(reglages, &session, "DockerAPI", json!({"requete": resume}), fil);
            let _ = constater(&etat, &evt, json!({"outil": "DockerAPI", "verbe": "copier_vers_conteneur", "ressource": resume}));
        }
        _ => {}
    }

    // Transmission au vrai daemon : une seule requête par connexion, sauf détournement.
    let mut amont = match tokio::time::timeout(DELAI, UnixStream::connect(&reglages.amont)).await {
        Ok(Ok(s)) => s,
        _ => return repondre(&mut client, "502 Bad Gateway", "daemon Docker injoignable").await,
    };
    let detourne = tete.detourne();
    let mut sortie = format!("{} {}{}{} {}\r\n", tete.methode, tete.chemin, if tete.requete.is_empty() { "" } else { "?" }, tete.requete, tete.versions);
    for (n, v) in &tete.entetes {
        let nl = n.to_ascii_lowercase();
        if nl == "content-length" || (nl == "connection" && !detourne) || nl == "proxy-connection" || nl == "keep-alive" {
            continue;
        }
        sortie.push_str(&format!("{n}: {v}\r\n"));
    }
    if !detourne {
        sortie.push_str("Connection: close\r\n");
    }
    let mut octets;
    match &a_transmettre {
        Some(c) => {
            sortie.push_str(&format!("Content-Length: {}\r\n\r\n", c.len()));
            octets = sortie.into_bytes();
            octets.extend_from_slice(c);
        }
        None => {
            if let Some(l) = tete.entete("content-length") {
                sortie.push_str(&format!("Content-Length: {l}\r\n"));
            }
            sortie.push_str("\r\n");
            octets = sortie.into_bytes();
            octets.extend_from_slice(&tete.reste);
        }
    }
    amont.write_all(&octets).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut amont).await;
    Ok(())
}
