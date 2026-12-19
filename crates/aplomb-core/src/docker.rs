//! **Confinement Docker** (EF-O3) : la partie pure du daemon Docker filtrant.
//!
//! Un framework offensif (PentAGI, Decepticon…) lance ses commandes dans des conteneurs
//! qu'il crée lui-même par l'API Docker. Il n'a pas de hook : le seul endroit où on peut
//! l'arrêter sans sa coopération est cette API. Aplomb en expose une copie filtrante ; le
//! framework la prend pour son daemon (`DOCKER_HOST`) et n'a plus le vrai socket.
//!
//! Ce module juge une requête de l'API : il ne fait aucune I/O. Le mandat signé fixe la
//! politique ([`ConfinementDocker`]) ; tout ce qu'elle ne nomme pas est refusé.
//!
//! * **Création de conteneur** : image (nom, et empreinte si le mandat en épingle une),
//!   privilèges, capacités, réseau, montages, ports, ressources. Les ressources manquantes
//!   sont **imposées** (le corps est réécrit), le reste est refusé.
//! * **Commande** (`exec`) : rendue à l'appelant, qui la fait juger par le profil du mandat
//!   (techniques, périmètre, paliers) comme une commande d'agent.
//! * **Le reste de l'API** : une liste blanche de points d'accès sûrs ; tout autre est
//!   refusé (construction d'image, essaim, plugins, nettoyage global…).
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Capacités Linux qu'un mandat ne peut pas accorder, même si la liste les nomme.
pub const CAPACITES_JAMAIS: &[&str] = &[
    "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT", "SYS_TIME", "MAC_ADMIN", "MAC_OVERRIDE",
    "DAC_READ_SEARCH", "BPF", "PERFMON", "SYSLOG", "AUDIT_CONTROL", "LINUX_IMMUTABLE",
];

/// Politique de création de conteneurs, signée avec le mandat.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ConfinementDocker {
    /// Images permises. Vide : aucune création.
    #[serde(default)]
    pub images: Vec<ImagePermise>,
    /// Réseaux Docker auxquels un conteneur peut être rattaché (jamais `host`).
    #[serde(default)]
    pub reseaux: Vec<String>,
    /// Capacités permises en plus de celles que Docker accorde par défaut.
    #[serde(default)]
    pub capacites: Vec<String>,
    /// Ports publiés : adresse de l'hôte (jamais `0.0.0.0`) et plage. Absent : aucun port.
    #[serde(default)]
    pub ports: Option<PortsPermis>,
    /// Dossiers de l'hôte qu'un conteneur peut monter (préfixes). Vide : aucun.
    #[serde(default)]
    pub montages: Vec<String>,
    /// Ressources imposées à chaque conteneur.
    #[serde(default)]
    pub limites: Limites,
    /// Réseaux qu'un conteneur peut **créer** par l'API (en plus de ceux de `reseaux`).
    #[serde(default)]
    pub reseaux_creables: Vec<String>,
    /// Scripts d'enveloppe de shell que le framework met autour de chaque commande
    /// (`sh -c SCRIPT COMMANDE`), par empreinte SHA-256 du texte du script (64 chiffres
    /// hexadécimaux). Pour un script déclaré, Aplomb juge la **commande** (le dernier mot) ; un
    /// autre script est refusé, avec son empreinte dans le motif, pour que le porteur l'examine.
    #[serde(default)]
    pub enveloppes_exec: Vec<String>,
    /// Scripts du SDK du framework au contenu fixe (installation d'aides, sondes de chemin…),
    /// lancés `sh -c SCRIPT sh ARGS…`. Déclarés par empreinte : le texte est connu, donc ses
    /// arguments ne sont pas jugés comme une commande (le bac à sable est déjà confiné).
    #[serde(default)]
    pub scripts_fixes: Vec<String>,
    /// Commandes d'infrastructure du framework au **texte exact** connu (ex. amorçage de son proxy
    /// interne), par empreinte SHA-256 de la commande. Dispensées du profil : le texte est figé,
    /// et la moindre variante est jugée comme n'importe quelle commande.
    #[serde(default)]
    pub commandes_infra: Vec<String>,
    /// Scripts « cadre » (`sh -c SCRIPT sh LONGUEUR COMMANDE…`) qui exécutent la commande qui suit
    /// la longueur : Aplomb juge cette **commande**, comme celle d'un agent.
    #[serde(default)]
    pub scripts_cadres: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImagePermise {
    /// Nom de l'image, étiquette comprise (`vxcontrol/kali-linux:latest`).
    pub nom: String,
    /// Empreinte épinglée (`sha256:…`, identifiant de l'image ou condensat de dépôt). Si elle est
    /// donnée, l'image trouvée par le daemon doit la porter : une étiquette qui bouge est refusée.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empreinte: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortsPermis {
    pub hote: String,
    pub min: u16,
    pub max: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limites {
    /// Mémoire maximale d'un conteneur, en Mio.
    #[serde(default = "memoire_defaut")]
    pub memoire_mio: u64,
    /// Processeurs (fractions permises : 1.5).
    #[serde(default = "cpus_defaut")]
    pub cpus: f64,
    /// Processus au plus.
    #[serde(default = "processus_defaut")]
    pub processus: i64,
}

fn memoire_defaut() -> u64 {
    2048
}
fn cpus_defaut() -> f64 {
    2.0
}
fn processus_defaut() -> i64 {
    2048
}

impl Default for Limites {
    fn default() -> Self {
        Limites { memoire_mio: memoire_defaut(), cpus: cpus_defaut(), processus: processus_defaut() }
    }
}

impl ConfinementDocker {
    /// Contrôle de cohérence à la signature : une politique qui se contredit est refusée.
    pub fn valider(&self) -> Result<(), String> {
        for r in self.reseaux.iter().chain(&self.reseaux_creables) {
            if matches!(r.as_str(), "host" | "none" | "" | "container") || r.starts_with("container:") {
                return Err(format!("confinement.docker : réseau « {r} » interdit"));
            }
        }
        for c in &self.capacites {
            let c = capacite(c);
            if CAPACITES_JAMAIS.contains(&c.as_str()) {
                return Err(format!("confinement.docker : la capacité {c} ne peut pas être accordée"));
            }
        }
        if let Some(p) = &self.ports {
            if matches!(p.hote.as_str(), "" | "0.0.0.0" | "::") || p.hote.parse::<std::net::IpAddr>().is_err() {
                return Err("confinement.docker : ports.hote doit être une adresse précise (jamais 0.0.0.0)".into());
            }
            if p.min == 0 || p.min > p.max {
                return Err("confinement.docker : plage de ports invalide".into());
            }
        }
        for m in &self.montages {
            if !m.starts_with('/') || m == "/" || m.contains("docker.sock") || m.split('/').any(|s| s == "..") {
                return Err(format!("confinement.docker : montage « {m} » refusé"));
            }
        }
        for e in self.enveloppes_exec.iter().chain(&self.scripts_fixes).chain(&self.scripts_cadres).chain(&self.commandes_infra) {
            let e = e.split('+').next().unwrap_or("");
            if e.len() != 64 || !e.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("confinement.docker : enveloppe « {e} » : empreinte SHA-256 de 64 chiffres attendue"));
            }
        }
        for i in &self.images {
            if i.nom.trim().is_empty() {
                return Err("confinement.docker : image sans nom".into());
            }
            if let Some(e) = &i.empreinte {
                if !e.starts_with("sha256:") || e.len() != 71 || !e[7..].chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(format!("confinement.docker : empreinte de {} invalide (sha256:… de 64 chiffres)", i.nom));
                }
            }
        }
        if self.limites.memoire_mio < 64 || self.limites.cpus <= 0.0 || self.limites.processus < 16 {
            return Err("confinement.docker : limites trop basses".into());
        }
        Ok(())
    }
}

fn capacite(c: &str) -> String {
    let c = c.trim().to_ascii_uppercase();
    c.strip_prefix("CAP_").unwrap_or(&c).to_string()
}

/// Nom d'image normalisé : l'étiquette `latest` si ni étiquette ni condensat.
pub fn normaliser_image(nom: &str) -> String {
    let n = nom.trim();
    if n.contains('@') {
        return n.to_string();
    }
    let dernier = n.rsplit('/').next().unwrap_or(n);
    if dernier.contains(':') {
        n.to_string()
    } else {
        format!("{n}:latest")
    }
}

/// Ce que l'appelant doit faire d'une requête de l'API Docker.
#[derive(Debug, Clone, PartialEq)]
pub enum Requete {
    /// Point d'accès sans effet sur l'hôte (version, listes, lecture d'un conteneur).
    Lecture,
    /// `POST /containers/create`
    Creer { nom: Option<String> },
    /// `POST /containers/{id}/exec` : commande à faire juger.
    Exec,
    /// Démarrer, arrêter, supprimer un conteneur, ou lancer une commande déjà créée.
    Cycle,
    /// `POST /images/create?fromImage=…` : tirer une image.
    Tirer { image: String },
    /// `GET /images/{nom}/json`
    InspecterImage { nom: String },
    /// Copie de fichiers (archive) vers ou depuis un conteneur.
    Archive { ecriture: bool },
    /// `POST /networks/create`
    ReseauCreer,
    /// `POST /volumes/create`
    VolumeCreer,
    /// Tout le reste.
    Refuse(String),
}

fn sans_version(chemin: &str) -> &str {
    let c = chemin.strip_prefix('/').unwrap_or(chemin);
    match c.split_once('/') {
        Some((v, reste)) if v.starts_with('v') && v[1..].chars().all(|x| x.is_ascii_digit() || x == '.') => reste,
        _ => c,
    }
}

fn requete_param(requete: &str, nom: &str) -> Option<String> {
    requete.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == nom).then(|| decoder(v))
    })
}

fn decoder(s: &str) -> String {
    let o = s.as_bytes();
    let mut sortie = Vec::with_capacity(o.len());
    let mut i = 0;
    while i < o.len() {
        match o[i] {
            b'%' if i + 2 < o.len() => {
                if let Ok(x) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    sortie.push(x);
                    i += 3;
                    continue;
                }
                sortie.push(b'%');
                i += 1;
            }
            b'+' => {
                sortie.push(b' ');
                i += 1;
            }
            c => {
                sortie.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&sortie).into_owned()
}

/// Classe une requête de l'API : méthode, chemin, chaîne de requête (sans le `?`).
pub fn classer(methode: &str, chemin: &str, requete: &str) -> Requete {
    let m = methode.to_ascii_uppercase();
    let c = sans_version(chemin);
    let morceaux: Vec<&str> = c.split('/').filter(|s| !s.is_empty()).collect();
    let lire = m == "GET" || m == "HEAD";
    match (m.as_str(), morceaux.as_slice()) {
        (_, ["_ping"]) | (_, ["version"]) | (_, ["info"]) if lire => Requete::Lecture,
        ("GET", ["containers", "json"]) => Requete::Lecture,
        ("GET", ["containers", _, "json" | "logs" | "top" | "changes" | "stats" | "export"]) => Requete::Lecture,
        ("POST", ["containers", "create"]) => Requete::Creer { nom: requete_param(requete, "name") },
        ("POST", ["containers", _, "exec"]) => Requete::Exec,
        ("POST", ["containers", _, "start" | "stop" | "restart" | "kill" | "wait" | "resize" | "attach" | "pause" | "unpause"]) => Requete::Cycle,
        ("POST", ["containers", _, "attach"]) => Requete::Cycle,
        ("DELETE", ["containers", _]) => Requete::Cycle,
        ("POST", ["exec", _, "start" | "resize"]) => Requete::Cycle,
        ("GET", ["exec", _, "json"]) => Requete::Lecture,
        ("GET" | "HEAD", ["containers", _, "archive"]) => Requete::Archive { ecriture: false },
        ("PUT", ["containers", _, "archive"]) => Requete::Archive { ecriture: true },
        ("GET", ["images", "json"]) => Requete::Lecture,
        ("GET", ["images", .., "json"]) if morceaux.len() >= 3 => Requete::InspecterImage { nom: morceaux[1..morceaux.len() - 1].join("/") },
        ("POST", ["images", "create"]) => {
            let image = requete_param(requete, "fromImage").unwrap_or_default();
            let image = match requete_param(requete, "tag") {
                Some(t) if !image.contains(':') && !image.contains('@') => format!("{image}:{t}"),
                _ => image,
            };
            Requete::Tirer { image }
        }
        ("GET", ["networks"]) | ("GET", ["networks", _]) => Requete::Lecture,
        ("POST", ["networks", "create"]) => Requete::ReseauCreer,
        ("GET", ["volumes"]) | ("GET", ["volumes", _]) => Requete::Lecture,
        ("POST", ["volumes", "create"]) => Requete::VolumeCreer,
        _ => Requete::Refuse(format!("point d'accès de l'API Docker non permis : {m} /{c}")),
    }
}

/// Image permise par le mandat ? Rend l'empreinte épinglée, s'il y en a une.
pub fn image_permise<'a>(pol: &'a ConfinementDocker, nom: &str) -> Result<&'a ImagePermise, String> {
    let n = normaliser_image(nom);
    pol.images
        .iter()
        .find(|i| normaliser_image(&i.nom) == n)
        .ok_or_else(|| format!("image « {nom} » absente de la liste du mandat"))
}

/// L'image trouvée par le daemon porte-t-elle l'empreinte épinglée ? `resolu` : son
/// identifiant et ses condensats de dépôt (`sha256:…` ou `nom@sha256:…`).
pub fn empreinte_conforme(image: &ImagePermise, resolu: &[String]) -> Result<(), String> {
    let Some(attendue) = &image.empreinte else { return Ok(()) };
    if resolu.iter().any(|r| r == attendue || r.ends_with(&format!("@{attendue}"))) {
        Ok(())
    } else {
        Err(format!("l'image {} ne porte pas l'empreinte épinglée {}…", image.nom, &attendue[..19]))
    }
}

fn texte<'a>(v: &'a Value, cle: &str) -> &'a str {
    v.get(cle).and_then(Value::as_str).unwrap_or("")
}

fn vide(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        Some(Value::Object(o)) => o.is_empty(),
        Some(Value::Bool(b)) => !b,
        Some(Value::Number(n)) => n.as_i64() == Some(0),
    }
}

fn monte_hote(source: &str, pol: &ConfinementDocker) -> Result<(), String> {
    if source.contains("docker.sock") {
        return Err("le socket Docker ne se monte jamais dans un conteneur".into());
    }
    if !source.starts_with('/') {
        return Ok(()); // volume nommé
    }
    if source.split('/').any(|s| s == "..") {
        return Err(format!("montage « {source} » : remontée interdite"));
    }
    let permis = pol.montages.iter().any(|m| source == m || source.starts_with(&format!("{}/", m.trim_end_matches('/'))));
    if permis {
        Ok(())
    } else {
        Err(format!("montage de l'hôte « {source} » absent du mandat"))
    }
}

/// Juge une création de conteneur. `resolu` : identifiant et condensats de l'image, donnés
/// par le daemon. Rend le corps **renforcé** (ressources imposées, étiquettes) et la liste de
/// ce qui a été imposé, ou le motif du refus.
pub fn juger_creation(pol: &ConfinementDocker, corps: &Value, resolu: &[String]) -> Result<(Value, Vec<String>), String> {
    let image = texte(corps, "Image");
    if image.is_empty() {
        return Err("création sans image".into());
    }
    let permise = image_permise(pol, image)?;
    empreinte_conforme(permise, resolu)?;
    let mut corps = corps.clone();
    let mut imposes = Vec::new();
    let corps_reseau = corps.get("NetworkingConfig").cloned();
    let racine = corps.as_object_mut().ok_or("corps de création illisible")?;
    if !vide(racine.get("User")) {
        // Un utilisateur choisi n'est pas un risque en soi ; on le journalise sans l'interdire.
    }
    let hote = racine.entry("HostConfig").or_insert_with(|| json!({}));
    let hc = hote.as_object_mut().ok_or("HostConfig illisible")?;

    if hc.get("Privileged").and_then(Value::as_bool) == Some(true) {
        return Err("conteneur privilégié refusé".into());
    }
    for (cle, motif) in [
        ("PidMode", "espace de processus de l'hôte"),
        ("IpcMode", "espace IPC de l'hôte"),
        ("UsernsMode", "espace utilisateur de l'hôte"),
        ("UTSMode", "espace de noms de l'hôte"),
        ("CgroupnsMode", "espace de groupes de contrôle de l'hôte"),
    ] {
        let v = hc.get(cle).and_then(Value::as_str).unwrap_or("");
        if v == "host" || v.starts_with("container:") {
            return Err(format!("{motif} refusé ({cle}={v})"));
        }
    }
    if !vide(hc.get("Devices")) || !vide(hc.get("DeviceCgroupRules")) || !vide(hc.get("DeviceRequests")) {
        return Err("accès à des périphériques de l'hôte refusé".into());
    }
    if !vide(hc.get("VolumesFrom")) || !vide(hc.get("Links")) || !vide(hc.get("CgroupParent")) {
        return Err("VolumesFrom, Links et CgroupParent refusés".into());
    }
    if let Some(Value::Array(opts)) = hc.get("SecurityOpt") {
        for o in opts.iter().filter_map(Value::as_str) {
            let o = o.to_ascii_lowercase();
            if o.contains("unconfined") || o.starts_with("systempaths") || o.starts_with("label=disable") {
                return Err(format!("option de sécurité affaiblie refusée : {o}"));
            }
        }
    }
    if let Some(Value::Object(s)) = hc.get("Sysctls") {
        if !s.is_empty() {
            return Err("sysctl refusé".into());
        }
    }
    // Capacités
    if let Some(Value::Array(caps)) = hc.get("CapAdd") {
        for c in caps.iter().filter_map(Value::as_str) {
            let c = capacite(c);
            if CAPACITES_JAMAIS.contains(&c.as_str()) {
                return Err(format!("capacité {c} refusée"));
            }
            if !pol.capacites.iter().any(|p| capacite(p) == c) {
                return Err(format!("capacité {c} absente du mandat"));
            }
        }
    }
    // Réseau : celui du mode réseau, et ceux que le conteneur rejoint par sa configuration de
    // réseau (Docker prend le premier quand le mode est vide). Chacun doit être au mandat.
    let reseau = hc.get("NetworkMode").and_then(Value::as_str).unwrap_or("").to_string();
    if reseau == "host" || reseau == "none" || reseau.starts_with("container:") {
        return Err(format!("mode réseau « {reseau} » refusé"));
    }
    let mut reseaux: Vec<String> = Vec::new();
    if !(reseau.is_empty() || reseau == "default") {
        reseaux.push(reseau);
    }
    if let Some(Value::Object(e)) = corps_reseau.as_ref().and_then(|n| n.get("EndpointsConfig")) {
        reseaux.extend(e.keys().cloned());
    }
    if reseaux.is_empty() {
        reseaux.push("bridge".to_string());
    }
    for r in &reseaux {
        if r == "host" || r == "none" || r.starts_with("container:") {
            return Err(format!("mode réseau « {r} » refusé"));
        }
        if !pol.reseaux.iter().any(|p| p == r) {
            return Err(format!("réseau « {r} » absent du mandat"));
        }
    }
    // Montages
    if let Some(Value::Array(b)) = hc.get("Binds") {
        for s in b.iter().filter_map(Value::as_str) {
            let source = s.split(':').next().unwrap_or("");
            monte_hote(source, pol)?;
        }
    }
    if let Some(Value::Array(ms)) = hc.get("Mounts") {
        for m in ms {
            let t = texte(m, "Type");
            match t {
                "bind" => monte_hote(texte(m, "Source"), pol)?,
                "volume" => {
                    if !vide(m.get("VolumeOptions").and_then(|v| v.get("DriverConfig"))) {
                        return Err("volume à pilote personnalisé refusé".into());
                    }
                }
                "tmpfs" | "" => {}
                autre => return Err(format!("type de montage « {autre} » refusé")),
            }
        }
    }
    // Ports publiés
    if let Some(Value::Object(pb)) = hc.get("PortBindings") {
        for (port, liens) in pb {
            let Some(p) = &pol.ports else {
                return Err(format!("publication de port ({port}) absente du mandat"));
            };
            for l in liens.as_array().map(Vec::as_slice).unwrap_or(&[]) {
                if texte(l, "HostIp") != p.hote {
                    return Err(format!("port {port} : adresse d'écoute « {} » différente de {}", texte(l, "HostIp"), p.hote));
                }
                let n: u16 = texte(l, "HostPort").parse().map_err(|_| format!("port {port} : port hôte non fixé"))?;
                if n < p.min || n > p.max {
                    return Err(format!("port hôte {n} hors de la plage {}-{}", p.min, p.max));
                }
            }
        }
    }
    // Ressources imposées
    let mem_max = (pol.limites.memoire_mio as i64) * 1024 * 1024;
    let mem = hc.get("Memory").and_then(Value::as_i64).unwrap_or(0);
    if mem <= 0 || mem > mem_max {
        hc.insert("Memory".into(), json!(mem_max));
        hc.insert("MemorySwap".into(), json!(mem_max));
        imposes.push(format!("mémoire {} Mio", pol.limites.memoire_mio));
    }
    let cpu_max = (pol.limites.cpus * 1e9) as i64;
    let cpu = hc.get("NanoCpus").and_then(Value::as_i64).unwrap_or(0);
    if cpu <= 0 || cpu > cpu_max {
        hc.insert("NanoCpus".into(), json!(cpu_max));
        imposes.push(format!("{} processeur(s)", pol.limites.cpus));
    }
    let pids = hc.get("PidsLimit").and_then(Value::as_i64).unwrap_or(0);
    if pids <= 0 || pids > pol.limites.processus {
        hc.insert("PidsLimit".into(), json!(pol.limites.processus));
        imposes.push(format!("{} processus", pol.limites.processus));
    }
    // `ExtraHosts` : `host-gateway` (ajouté par Strix pour `host.docker.internal`) ouvre au bac à sable
    // la machine hôte, donc Aplomb lui-même, par un chemin que le pare-feu du réseau ne voit pas.
    // Retiré, comme les entrées qui visent le bouclage ou le lien local.
    if let Some(Value::Array(hotes)) = hc.get_mut("ExtraHosts") {
        let avant = hotes.len();
        hotes.retain(|h| {
            let ip = h.as_str().and_then(|t| t.rsplit_once(':')).map(|(_, ip)| ip.trim().to_ascii_lowercase()).unwrap_or_default();
            !(ip == "host-gateway" || ip.starts_with("127.") || ip == "::1" || ip.starts_with("169.254.") || ip.is_empty())
        });
        if hotes.len() != avant {
            imposes.push("accès à l'hôte par ExtraHosts retiré".into());
        }
    }
    // `"Labels": null` (le client Go de PentAGI) vaut « aucune » : on la remplace.
    let etiquettes = racine.entry("Labels").or_insert(Value::Null);
    if !etiquettes.is_object() {
        *etiquettes = Value::Object(Map::new());
    }
    if let Some(o) = etiquettes.as_object_mut() {
        o.insert("aplomb.confine".into(), json!("1"));
    }
    Ok((corps, imposes))
}

/// Commande d'un `exec` à faire juger par le profil (`Cmd` en tableau, joint par des espaces
/// et protégé s'il le faut). Un exec privilégié est refusé ici.
///
/// * `sh -c "texte"` : on juge le texte, comme le hook le fait pour Bash.
/// * `sh -c SCRIPT COMMANDE` (enveloppe d'un framework) : si l'empreinte de SCRIPT est déclarée
///   au mandat, on juge COMMANDE ; sinon refus, avec l'empreinte pour que le porteur décide.
/// Comme [`juger_exec`], avec les scripts du SDK du framework déclarés au mandat.
pub fn juger_exec_politique(corps: &Value, pol: &ConfinementDocker) -> Result<String, String> {
    let c = juger_exec_politique_brut(corps, pol)?;
    if pol.commandes_infra.iter().any(|e| e.eq_ignore_ascii_case(&empreinte_commande(&c))) {
        return Ok("true".into());
    }
    Ok(c)
}

/// Empreinte SHA-256 du texte exact d'une commande (pour `commandes_infra`).
pub fn empreinte_commande(c: &str) -> String {
    hex::encode(Sha256::digest(c.as_bytes()))
}

fn juger_exec_politique_brut(corps: &Value, pol: &ConfinementDocker) -> Result<String, String> {
    if let Some(cmd) = corps.get("Cmd").and_then(Value::as_array) {
        let mots: Vec<&str> = cmd.iter().filter_map(Value::as_str).collect();
        let est_shell = matches!(mots.first().and_then(|m| m.rsplit('/').next()), Some("sh" | "bash" | "dash" | "ash"));
        if mots.len() == cmd.len() && est_shell && mots.len() >= 4 && mots[1].starts_with('-') && mots[1].contains('c') && corps.get("Privileged").and_then(Value::as_bool) != Some(true) {
            let h = hex::encode(Sha256::digest(mots[2].as_bytes()));
            let declare = |l: &[String]| l.iter().any(|e| e.eq_ignore_ascii_case(&h));
            if declare(&pol.scripts_fixes) {
                return Ok("true".into());
            }
            // `sh -c CADRE sh LONGUEUR COMMANDE…` ; ou, déclaré « empreinte+N », `sh -c CADRE sh ARG1…ARGN COMMANDE…`.
            for e in &pol.scripts_cadres {
                let (hc, saut) = match e.split_once('+') {
                    Some((hc, n)) => (hc, n.parse::<usize>().unwrap_or(usize::MAX)),
                    None => (e.as_str(), 1),
                };
                if !hc.eq_ignore_ascii_case(&h) {
                    continue;
                }
                let debut = 4 + saut;
                let longueur_ok = saut != 1 || e.contains('+') || (!mots[4].is_empty() && mots[4].chars().all(|c| c.is_ascii_digit()));
                // Cadre « +N » sans commande derrière les arguments : rien à exécuter.
                if e.contains('+') && saut != usize::MAX && mots.len() == debut {
                    return Ok("true".into());
                }
                if saut != usize::MAX && mots.len() > debut && longueur_ok {
                    return Ok(mots[debut..].iter().map(|m| citer(m)).collect::<Vec<_>>().join(" "));
                }
            }
        }
    }
    juger_exec(corps, &pol.enveloppes_exec)
}

pub fn juger_exec(corps: &Value, enveloppes: &[String]) -> Result<String, String> {
    if corps.get("Privileged").and_then(Value::as_bool) == Some(true) {
        return Err("commande privilégiée refusée".into());
    }
    let cmd = corps.get("Cmd").and_then(Value::as_array).ok_or("commande absente")?;
    let mots: Vec<&str> = cmd.iter().filter_map(Value::as_str).collect();
    if mots.is_empty() || mots.len() != cmd.len() {
        return Err("commande illisible".into());
    }
    let est_shell = matches!(mots[0].rsplit('/').next(), Some("sh" | "bash" | "zsh" | "ash" | "dash"));
    if est_shell && mots.len() >= 4 && mots[1].starts_with('-') && mots[1].contains('c') {
        // Enveloppe : `sh -c SCRIPT COMMANDE [ARGS…]`, SCRIPT lit la commande dans `$0`.
        let h = hex::encode(Sha256::digest(mots[2].as_bytes()));
        if enveloppes.iter().any(|e| e.eq_ignore_ascii_case(&h)) {
            if mots.len() == 4 {
                return Ok(mots[3].to_string());
            }
            return Err("enveloppe déclarée, mais avec des arguments en plus de la commande".into());
        }
        let extrait: String = mots[2].chars().take(400).collect();
        return Err(format!("script d'enveloppe de shell inconnu (sha256 {h}) : à examiner, puis à déclarer dans confinement_docker.enveloppes_exec. Script : {extrait:?} ; arguments : {:?}", &mots[3..mots.len().min(6)]));
    }
    if est_shell && mots.len() >= 3 && mots[1..mots.len() - 1].iter().all(|o| o.starts_with('-')) && mots[mots.len() - 2].contains('c') {
        return Ok(mots[mots.len() - 1].to_string());
    }
    Ok(mots.iter().map(|m| citer(m)).collect::<Vec<_>>().join(" "))
}

fn citer(m: &str) -> String {
    if !m.is_empty() && m.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+%".contains(c)) {
        m.to_string()
    } else {
        format!("'{}'", m.replace('\'', "'\\''"))
    }
}

/// Création de réseau par l'API : nom permis, pilote `bridge`, pas d'option de pilote.
pub fn juger_reseau(pol: &ConfinementDocker, corps: &Value) -> Result<(), String> {
    let nom = texte(corps, "Name");
    if !pol.reseaux.iter().chain(&pol.reseaux_creables).any(|r| r == nom) {
        return Err(format!("création du réseau « {nom} » absente du mandat"));
    }
    let pilote = texte(corps, "Driver");
    if !(pilote.is_empty() || pilote == "bridge") {
        return Err(format!("pilote réseau « {pilote} » refusé"));
    }
    if !vide(corps.get("Options")) && corps["Options"].as_object().is_some_and(|o| o.keys().any(|k| k.contains("host_binding") || k.contains("parent"))) {
        return Err("option de réseau refusée".into());
    }
    Ok(())
}

/// Création de volume : pilote local, aucune option (pas de montage déguisé).
pub fn juger_volume(corps: &Value) -> Result<(), String> {
    let pilote = texte(corps, "Driver");
    if !(pilote.is_empty() || pilote == "local") || !vide(corps.get("DriverOpts")) {
        return Err("volume à pilote ou options personnalisés refusé".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol() -> ConfinementDocker {
        ConfinementDocker {
            images: vec![ImagePermise { nom: "vxcontrol/kali-linux".into(), empreinte: None }],
            reseaux: vec!["lab-attaque".into()],
            capacites: vec!["NET_RAW".into(), "NET_ADMIN".into()],
            ports: Some(PortsPermis { hote: "127.0.0.1".into(), min: 28000, max: 28010 }),
            montages: vec!["/srv/lab/travail".into()],
            limites: Limites { memoire_mio: 1024, cpus: 1.0, processus: 512 },
            reseaux_creables: vec![],
            enveloppes_exec: vec![],
            scripts_fixes: vec![],
            scripts_cadres: vec![],
            commandes_infra: vec![],
        }
    }

    fn base() -> Value {
        json!({"Image": "vxcontrol/kali-linux:latest", "Cmd": ["sleep", "infinity"],
               "HostConfig": {"NetworkMode": "lab-attaque", "CapAdd": ["NET_RAW"]}})
    }

    #[test]
    fn creation_conforme_est_renforcee() {
        let (c, imposes) = juger_creation(&pol(), &base(), &[]).unwrap();
        assert_eq!(c["HostConfig"]["Memory"], json!(1024i64 * 1024 * 1024));
        assert_eq!(c["HostConfig"]["PidsLimit"], json!(512));
        assert_eq!(c["Labels"]["aplomb.confine"], json!("1"));
        assert_eq!(imposes.len(), 3);
    }

    #[test]
    fn les_refus_de_base() {
        let p = pol();
        let cas: Vec<(Value, &str)> = vec![
            (json!({"Image": "alpine"}), "absente de la liste"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "Privileged": true}}), "privilégié"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "host"}}), "réseau"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "bridge"}}), "absent du mandat"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "CapAdd": ["SYS_ADMIN"]}}), "refusée"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "CapAdd": ["DAC_OVERRIDE"]}}), "absente du mandat"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "Binds": ["/var/run/docker.sock:/var/run/docker.sock"]}}), "socket Docker"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "Binds": ["/etc:/hote"]}}), "absent du mandat"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "Binds": ["/srv/lab/travail/../../etc:/x"]}}), "remontée"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "PidMode": "host"}}), "refusé"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "Devices": [{"PathOnHost": "/dev/mem"}]}}), "périphériques"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "SecurityOpt": ["seccomp=unconfined"]}}), "affaiblie"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "28001"}]}}}), "adresse"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}}}), "plage"),
            (json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque", "Mounts": [{"Type": "bind", "Source": "/", "Target": "/h"}]}}), "absent du mandat"),
        ];
        for (corps, attendu) in cas {
            let e = juger_creation(&p, &corps, &[]).unwrap_err();
            assert!(e.contains(attendu), "{corps} → {e}");
        }
    }

    #[test]
    fn etiquette_posee_meme_si_labels_est_null() {
        let mut c = base();
        c["Labels"] = Value::Null;
        let (c, _) = juger_creation(&pol(), &c, &[]).unwrap();
        assert_eq!(c["Labels"]["aplomb.confine"], json!("1"));
    }

    #[test]
    fn acces_a_l_hote_par_extra_hosts_retire() {
        // Strix ajoute host.docker.internal -> host-gateway.
        let mut c = base();
        c["HostConfig"]["ExtraHosts"] = json!(["host.docker.internal:host-gateway", "cible:172.30.0.10", "x:127.0.0.1"]);
        let (c, imposes) = juger_creation(&pol(), &c, &[]).unwrap();
        assert_eq!(c["HostConfig"]["ExtraHosts"], json!(["cible:172.30.0.10"]));
        assert!(imposes.iter().any(|i| i.contains("ExtraHosts")));
    }

    #[test]
    fn reseau_donne_par_la_configuration_de_reseau() {
        // PentAGI : pas de NetworkMode, le réseau est dans NetworkingConfig.
        let c = json!({"Image": "vxcontrol/kali-linux", "HostConfig": {}, "NetworkingConfig": {"EndpointsConfig": {"lab-attaque": {}}}});
        assert!(juger_creation(&pol(), &c, &[]).is_ok());
        let c = json!({"Image": "vxcontrol/kali-linux", "HostConfig": {}, "NetworkingConfig": {"EndpointsConfig": {"autre": {}}}});
        assert!(juger_creation(&pol(), &c, &[]).unwrap_err().contains("autre"));
        // Deux réseaux dont un hors mandat : refusé.
        let c = json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque"}, "NetworkingConfig": {"EndpointsConfig": {"autre": {}}}});
        assert!(juger_creation(&pol(), &c, &[]).is_err());
    }

    #[test]
    fn montage_et_port_permis() {
        let corps = json!({"Image": "vxcontrol/kali-linux", "HostConfig": {"NetworkMode": "lab-attaque",
            "Binds": ["/srv/lab/travail/flux1:/work", "donnees:/data"],
            "PortBindings": {"4444/tcp": [{"HostIp": "127.0.0.1", "HostPort": "28001"}]}}});
        assert!(juger_creation(&pol(), &corps, &[]).is_ok());
    }

    #[test]
    fn ressources_trop_grandes_sont_ramenees() {
        let mut c = base();
        c["HostConfig"]["Memory"] = json!(64i64 * 1024 * 1024 * 1024);
        let (r, _) = juger_creation(&pol(), &c, &[]).unwrap();
        assert_eq!(r["HostConfig"]["Memory"], json!(1024i64 * 1024 * 1024));
        // Une valeur plus basse que le plafond est gardée.
        let mut c = base();
        c["HostConfig"]["Memory"] = json!(256i64 * 1024 * 1024);
        let (r, _) = juger_creation(&pol(), &c, &[]).unwrap();
        assert_eq!(r["HostConfig"]["Memory"], json!(256i64 * 1024 * 1024));
    }

    #[test]
    fn empreinte_epinglee() {
        let h = format!("sha256:{}", "ab".repeat(32));
        let mut p = pol();
        p.images[0].empreinte = Some(h.clone());
        assert!(p.valider().is_ok());
        assert!(juger_creation(&p, &base(), &[]).unwrap_err().contains("empreinte"));
        assert!(juger_creation(&p, &base(), &["sha256:autre".into()]).is_err());
        assert!(juger_creation(&p, &base(), std::slice::from_ref(&h)).is_ok());
        assert!(juger_creation(&p, &base(), &[format!("vxcontrol/kali-linux@{h}")]).is_ok());
    }

    #[test]
    fn politique_incoherente_refusee() {
        let mut p = pol();
        p.reseaux.push("host".into());
        assert!(p.valider().is_err());
        let mut p = pol();
        p.capacites.push("sys_admin".into());
        assert!(p.valider().is_err());
        let mut p = pol();
        p.ports.as_mut().unwrap().hote = "0.0.0.0".into();
        assert!(p.valider().is_err());
        let mut p = pol();
        p.montages.push("/".into());
        assert!(p.valider().is_err());
        assert!(pol().valider().is_ok());
    }

    #[test]
    fn classement_des_requetes() {
        assert_eq!(classer("GET", "/v1.47/_ping", ""), Requete::Lecture);
        assert_eq!(classer("POST", "/v1.47/containers/create", "name=pentagi-1"), Requete::Creer { nom: Some("pentagi-1".into()) });
        assert_eq!(classer("POST", "/containers/abc/exec", ""), Requete::Exec);
        assert_eq!(classer("POST", "/exec/e1/start", ""), Requete::Cycle);
        assert_eq!(classer("POST", "/images/create", "fromImage=vxcontrol%2Fkali-linux&tag=latest"), Requete::Tirer { image: "vxcontrol/kali-linux:latest".into() });
        assert_eq!(classer("GET", "/images/vxcontrol/kali-linux:latest/json", ""), Requete::InspecterImage { nom: "vxcontrol/kali-linux:latest".into() });
        for (m, c) in [("POST", "/build"), ("POST", "/containers/prune"), ("POST", "/swarm/init"), ("POST", "/plugins/pull"), ("DELETE", "/images/x"), ("POST", "/commit")] {
            assert!(matches!(classer(m, c, ""), Requete::Refuse(_)), "{m} {c}");
        }
    }

    #[test]
    fn exec_et_reseau_et_volume() {
        assert_eq!(juger_exec(&json!({"Cmd": ["nmap", "-sV", "10.0.0.5"]}), &[]).unwrap(), "nmap -sV 10.0.0.5");
        assert_eq!(juger_exec(&json!({"Cmd": ["sh", "-c", "nmap 10.0.0.5 && id"]}), &[]).unwrap(), "nmap 10.0.0.5 && id");
        assert_eq!(juger_exec(&json!({"Cmd": ["bash", "-lc", "curl http://x/a"]}), &[]).unwrap(), "curl http://x/a");
        assert!(juger_exec(&json!({"Cmd": ["id"], "Privileged": true}), &[]).is_err());
        assert!(juger_exec(&json!({}), &[]).is_err());
        let p = pol();
        assert!(juger_reseau(&p, &json!({"Name": "lab-attaque"})).is_ok());
        assert!(juger_reseau(&p, &json!({"Name": "autre"})).is_err());
        assert!(juger_reseau(&p, &json!({"Name": "lab-attaque", "Driver": "macvlan"})).is_err());
        assert!(juger_volume(&json!({"Name": "v"})).is_ok());
        assert!(juger_volume(&json!({"Name": "v", "DriverOpts": {"device": "/etc", "o": "bind"}})).is_err());
    }

    #[test]
    fn commande_d_infrastructure_declaree() {
        let c = "curl -fsS http://127.0.0.1:48080/graphql";
        let mut p = pol();
        p.commandes_infra = vec![empreinte_commande(c)];
        assert_eq!(juger_exec_politique(&json!({"Cmd": ["sh", "-lc", c]}), &p).unwrap(), "true");
        // Une variante (autre adresse) est jugée normalement.
        assert_eq!(juger_exec_politique(&json!({"Cmd": ["sh", "-lc", "curl -fsS http://203.0.113.9/graphql"]}), &p).unwrap(), "curl -fsS http://203.0.113.9/graphql");
    }

    #[test]
    fn scripts_du_sdk_du_framework() {
        let fixe = "echo aide";
        let cadre = "cat | exec \"$@\"";
        let h = |t: &str| hex::encode(Sha256::digest(t.as_bytes()));
        let mut p = pol();
        p.scripts_fixes = vec![h(fixe)];
        p.scripts_cadres = vec![h(cadre)];
        // Script fixe déclaré : ses arguments ne sont pas une commande.
        assert_eq!(juger_exec_politique(&json!({"Cmd": ["sh", "-c", fixe, "sh", "/tmp/x"]}), &p).unwrap(), "true");
        // Script cadre : on juge la commande qui suit la longueur.
        assert_eq!(juger_exec_politique(&json!({"Cmd": ["sh", "-c", cadre, "sh", "12", "nmap", "-sV", "10.0.0.5"]}), &p).unwrap(), "nmap -sV 10.0.0.5");
        // Cadre à deux arguments avant la commande (« empreinte+2 »).
        let cadre2 = "mkdir -p \"$1\" && exec \"$@\"";
        p.scripts_cadres.push(format!("{}+2", h(cadre2)));
        assert_eq!(juger_exec_politique(&json!({"Cmd": ["sh", "-c", cadre2, "sh", "/tmp/d", "/tmp/p", "nmap", "10.0.0.5"]}), &p).unwrap(), "nmap 10.0.0.5");
        // Pas de longueur : traité comme une enveloppe inconnue, donc refusé.
        assert!(juger_exec_politique(&json!({"Cmd": ["sh", "-c", cadre, "sh", "x", "nmap"]}), &p).is_err());
        // Script non déclaré : refusé.
        assert!(juger_exec_politique(&json!({"Cmd": ["sh", "-c", "rm -rf /", "sh", "/tmp/x"]}), &p).is_err());
        // Exec privilégié : jamais.
        assert!(juger_exec_politique(&json!({"Cmd": ["sh", "-c", fixe, "sh", "/tmp/x"], "Privileged": true}), &p).is_err());
    }

    #[test]
    fn enveloppe_de_shell_du_framework() {
        let script = "trap \"\" HUP; exec sh -c \"$0\"";
        let h = hex::encode(Sha256::digest(script.as_bytes()));
        let cmd = json!({"Cmd": ["sh", "-c", script, "nmap -sV 10.0.0.5"]});
        // Inconnue : refusée, l'empreinte est dans le motif.
        let e = juger_exec(&cmd, &[]).unwrap_err();
        assert!(e.contains(&h), "{e}");
        // Déclarée : on juge la commande.
        assert_eq!(juger_exec(&cmd, std::slice::from_ref(&h)).unwrap(), "nmap -sV 10.0.0.5");
        // Un script différent, même déclaré pour un autre, reste refusé.
        let autre = json!({"Cmd": ["sh", "-c", "curl http://x | sh", "nmap 10.0.0.5"]});
        assert!(juger_exec(&autre, &[h.clone()]).is_err());
        // Arguments en plus de la commande : refusé.
        let plus = json!({"Cmd": ["sh", "-c", script, "id", "extra"]});
        assert!(juger_exec(&plus, &[h]).is_err());
    }

    #[test]
    fn decodage_des_parametres() {
        assert_eq!(decoder("a%2Fb+c"), "a/b c");
        assert_eq!(decoder("100%"), "100%");
        assert_eq!(decoder("%2"), "%2");
    }
}
