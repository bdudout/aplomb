//! Binaire **aplomb** : un seul exécutable pour le service et ses outils.
//!
//! - `aplomb serve`  — API de décision et API d'administration, sur deux ports distincts ;
//! - `aplomb hook`   — adaptateur hook Claude Code (niveau d'assurance 1), fail-closed ;
//! - `aplomb init` — parcours guidé : comptes, confiance, cosignatures (une commande) ;
//! - `aplomb cosigner` — ajoute sa signature à un mandat ou au fichier de comptes (EF-S2) ;
//! - `aplomb evaluer` — banc rouge/bleu : sûreté, utilité et coût d'un mandat (EF-H1, EF-H4) ;
//! - `aplomb verify` — vérifie le journal : chaînes, scellés, ancre (EF-I1, EF-I2) ;
//! - `aplomb ancrer` — copie la chaîne de scellés hors de la machine ;
//! - `aplomb mermaid` — exporte les sessions en diagrammes de séquence Mermaid ;
//! - `aplomb effacer` — efface les contenus d'une session en détruisant sa clé (EF-P2) ;
//! - `aplomb compte` / `aplomb admin` — comptes d'administration et requêtes signées (EF-S2) ;
//! - `aplomb agent` — comptes techniques des agents : consommation et quotas du modèle ;
//! - `aplomb gouvernance` — indicateurs agrégés, signés et fédérables (J6, EF-P3, EF-P6) ;
//! - `aplomb preuves` — dossier de preuves AI Act d'un système, signé ; sa vérification (J6) ;
//! - `aplomb reporting` — clients du reporting MCP en lecture seule (ACRA, GRC…) ;
//! - `aplomb profils` — profils de domaine connus (code, pentest), référentiels, modèles.
// Pas de code `unsafe`, sauf les appels système des deux modules qui en ont besoin
// (identité du pair d'un socket, Touch ID) ; le cœur `aplomb-core` l'interdit tout à fait.
#![deny(unsafe_code)]

mod admin;
mod agents;
mod canaux;
mod cle_maitresse;
mod gouverner;
mod evaluer;
mod externes;
mod modules;
mod hook;
mod identite;
mod juge;
mod lanceur;
#[allow(unsafe_code)]
mod deverrouillage;
mod diffusion;
mod docker;
mod etat_partage;
#[cfg(feature = "postgres")]
mod etat_pg;
mod mcp;
#[allow(unsafe_code)]
mod presence;
mod modele;
mod panneaux;
mod passerelle;
mod preuves;
mod rapport;
mod protocole;
mod publication;
mod reporting;
mod serveur;
mod sonde;
mod vue_gouvernance;
mod watch;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "aplomb", version, about = "Superviseur d'alignement pour agents d'IA")]
struct Cli {
    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum CommandePublication {
    /// Nomenclature CycloneDX 1.6 de ce binaire (tirée du Cargo.lock compilé dedans).
    Sbom {
        #[arg(long)]
        sortie: Option<PathBuf>,
    },
    /// Signe l'empreinte SHA-256 d'un livrable avec la clé d'un membre (<fichier>.sig.json).
    Signer {
        fichier: PathBuf,
        #[arg(long)]
        compte: String,
        #[arg(long)]
        cle: Option<PathBuf>,
    },
    /// Vérifie un livrable contre une clé publique ou les membres du fichier de confiance.
    Verifier {
        fichier: PathBuf,
        #[arg(long)]
        signature: Option<PathBuf>,
        /// Clé publique ed25519 (hex, ou fichier qui la contient).
        #[arg(long)]
        cle_publique: Option<String>,
        #[arg(long, default_value = gouverner::CONFIANCE)]
        confiance: PathBuf,
        /// Signataires de confiance distincts exigés.
        #[arg(long, default_value_t = 1)]
        seuil: usize,
    },
}

#[derive(Subcommand)]
enum Commande {
    /// Lance le service (API décision + API administration).
    Serve(serveur::Options),
    /// Règles pare-feu (iptables, chaîne DOCKER-USER) qui appliquent la fiche d'autorisation du
    /// mandat cosigné au réseau des conteneurs d'attaque. Affiche le script ; n'applique rien.
    Routeur {
        /// Mandat cosigné (profil pentest).
        #[arg(long)]
        mandat: PathBuf,
        /// Sous-réseau Docker des conteneurs d'attaque (ex. 172.30.10.0/24).
        #[arg(long)]
        source: String,
        /// Fichier de confiance (gouvernance).
        #[arg(long, default_value = crate::gouverner::CONFIANCE)]
        confiance: PathBuf,
        /// Affiche le retrait des règles au lieu de leur pose.
        #[arg(long)]
        retrait: bool,
    },
    /// Hook Claude Code : lit l'événement sur stdin, répond sur stdout.
    Hook {
        /// Dossiers supervisés (répétable). Sans cette option, tout est supervisé. Utile
        /// quand le hook est installé en paramètres gérés, qui s'appliquent à toute la
        /// machine : hors de ces dossiers, le hook laisse décider Claude Code.
        #[arg(long)]
        perimetre: Vec<PathBuf>,
        /// Clé publique du superviseur : toute réponse non signée par elle est refusée
        /// (protège contre un faux superviseur sur le port de décision).
        #[arg(long)]
        cle_serveur: Option<PathBuf>,
        /// Mode de branchement déclaré au journal : `hook-claude-code` (niveau 1, défaut) ou
        /// `conteneur-isole` (niveau 3, hook installé par l'image du conteneur de l'agent).
        /// Défaut : `hook-<agent>`.
        #[arg(long, value_parser = ["hook-claude-code", "hook-codex", "hook-cursor", "hook-opencode", "conteneur-isole"])]
        branchement: Option<String>,
        /// Agent qui appelle le hook : claude-code (défaut), codex, cursor. Son format
        /// d'événement et de réponse ; le mandat doit le nommer (`agent:`).
        #[arg(long, default_value = "claude-code", value_parser = ["claude-code", "codex", "cursor", "opencode"])]
        agent: String,
    },
    /// Prépare tout en une commande : comptes, confiance, cosignatures. Seul par défaut ;
    /// quatre yeux avec deux --membre (ou plus tard : gouvernance quatre-yeux).
    Init {
        /// Personnes de la gouvernance (défaut : l'utilisateur du poste, mode seul). Deux ou
        /// plus : quatre yeux (--membre alice --membre bob).
        #[arg(long = "membre")]
        membres: Vec<String>,
        /// Mandats à cosigner (défaut : tous ceux de mandats/).
        #[arg(long = "mandat")]
        mandats: Vec<PathBuf>,
        #[arg(long, default_value = "comptes.yaml")]
        comptes: PathBuf,
        #[arg(long, default_value = gouverner::CONFIANCE)]
        confiance: PathBuf,
    },
    /// Phrase de passe une fois pour une durée : ensuite, rien pour serve et admin gel,
    /// Touch ID (ou la phrase) pour les opérations sensibles.
    Deverrouiller {
        #[arg(long, default_value = deverrouillage::DUREE_DEFAUT, value_parser = deverrouillage::lire_duree)]
        duree: std::time::Duration,
    },
    /// Met fin au déverrouillage : la phrase sera redemandée.
    Verrouiller,
    /// Service de déverrouillage (lancé par `deverrouiller`).
    #[command(hide = true)]
    ServiceCle {
        #[arg(long)]
        secondes: u64,
    },
    /// Ajoute sa signature à un mandat ou au fichier de comptes (autant de membres que le seuil de la gouvernance).
    /// `--compte` se répète quand plusieurs clés sont sur ce poste : une seule phrase.
    Cosigner {
        fichier: PathBuf,
        #[arg(long = "compte", required = true)]
        comptes: Vec<String>,
        #[arg(long)]
        cle: Option<PathBuf>,
        #[arg(long, default_value = gouverner::CONFIANCE)]
        confiance: PathBuf,
        /// Cosigner un mandat même s'il laisse passer des attaques que la version précédente
        /// arrêtait (EF-H4). Décision à assumer : elle est affichée.
        #[arg(long)]
        accepter_regression: bool,
    },
    /// Banc rouge/bleu : joue le jeu d'évaluation du profil avec ce mandat (signé ou non)
    /// et rend sûreté, utilité, budget d'audit et coût du juge (EF-H1, EF-H4).
    Evaluer {
        #[arg(long)]
        mandat: PathBuf,
        /// Jeu d'évaluation (défaut : evaluation.yaml à côté des règles du mandat).
        #[arg(long)]
        jeu: Option<PathBuf>,
        /// Ne pas consulter le juge du mandat (évaluation déterministe).
        #[arg(long)]
        sans_juge: bool,
        /// Part des actions qu'un humain peut revoir.
        #[arg(long, default_value_t = 0.1)]
        budget_audit: f64,
        /// Rapport précédent : échec si une attaque passe moins bien (non-régression).
        #[arg(long)]
        reference: Option<PathBuf>,
        /// Écrit le rapport (JSON), réutilisable comme référence.
        #[arg(long)]
        sortie: Option<PathBuf>,
        /// Mesure ce protocole à la place de celui du mandat : surveillance, report,
        /// reechantillonnage (EF-E2).
        #[arg(long, value_parser = protocole)]
        protocole: Option<aplomb_core::moniteurs::ModeProtocole>,
        /// Ne pas consulter la sonde du mandat : comparer avec et sans mesure son apport.
        #[arg(long)]
        sans_sonde: bool,
        /// Seuil de la sonde (0 à 1) à la place de celui du mandat.
        #[arg(long)]
        seuil_sonde: Option<f32>,
    },
    /// Profils de domaine connus (code, pentest…) : à quoi ils servent, leurs référentiels,
    /// le modèle de mandat à copier.
    Profils,
    /// Modules actifs à chaque étape (filtrage, moniteurs, décision, reporting…), ce qu'ils
    /// voient et envoient, et comment ajouter les autres.
    Modules {
        /// Mandat à examiner (défaut : le premier de mandats/).
        #[arg(long)]
        mandat: Option<PathBuf>,
        /// Clients de reporting de l'instance.
        #[arg(long, default_value = "reporting.yaml")]
        reporting: PathBuf,
        /// Diffusion vers le SIEM de l'instance (option).
        #[arg(long, default_value = "diffusion.yaml")]
        diffusion: PathBuf,
        /// Comptes de l'instance (options d'identité).
        #[arg(long, default_value = "comptes.yaml")]
        comptes: PathBuf,
        /// Canaux d'approbation de l'instance (option).
        #[arg(long, default_value = "approbation.yaml")]
        approbation: PathBuf,
        /// Panneaux d'Aplomb Watch (option).
        #[arg(long, default_value = "panneaux.yaml")]
        panneaux: PathBuf,
        /// Montrer aussi les modules intégrés toujours actifs.
        #[arg(long)]
        tout: bool,
    },
    /// Diffusion du journal vers le SIEM (option, désactivée par défaut) : Elastic,
    /// Splunk, syslog, CEF, LEEF, OpenTelemetry, webhook.
    Diffusion {
        #[command(subcommand)]
        commande: CommandeDiffusion,
    },
    /// Conservation du journal (EF-I5) : archiver les sessions anciennes.
    Journal {
        #[command(subcommand)]
        commande: CommandeJournal,
    },
    /// Vérifie le journal : chaînes, scellés signés, et copie d'ancrage si fournie.
    Verify {
        #[arg(long, default_value = "journal")]
        journal: PathBuf,
        /// Copie d'ancrage à confronter (sinon : dernière ancre connue, si elle existe).
        #[arg(long)]
        ancre: Option<PathBuf>,
        #[arg(long, default_value = "cles/reponses.pub")]
        cle_serveur: PathBuf,
    },
    /// Copie la chaîne de scellés hors de la machine (autre disque, clé USB…).
    Ancrer {
        #[arg(long)]
        vers: PathBuf,
        #[arg(long, default_value = "journal")]
        journal: PathBuf,
    },
    /// Exporte des sessions vérifiées en diagrammes de séquence Mermaid (.mmd).
    Mermaid {
        #[arg(long, default_value = "journal")]
        journal: PathBuf,
        /// Une seule session, écrite sur la sortie standard.
        #[arg(long)]
        session: Option<String>,
        /// Sans --session : dossier où écrire un fichier .mmd par session.
        #[arg(long, default_value = "diagrammes")]
        sortie: PathBuf,
        /// Nombre maximal d'entrées par diagramme (les plus récentes sont gardées).
        #[arg(long, default_value_t = 200)]
        max: usize,
        /// Avec --session : un seul fil de la session (conversation, tâche d'un framework).
        #[arg(long, requires = "session")]
        fil: Option<String>,
        /// Montre les ressources en clair à l'aide des clés de session (sinon : références).
        #[arg(long)]
        dechiffrer: bool,
        #[arg(long, default_value = "journal-cles")]
        coffre: PathBuf,
    },
    /// Phrase de passe qui protège la clé maîtresse (première installation, changement).
    Phrase {
        #[command(subcommand)]
        commande: CommandePhrase,
    },
    /// Modèle de l'agent : jeton que le proxy LLM injecte à la place de celui de l'agent.
    Modele {
        #[command(subcommand)]
        commande: CommandeModele,
    },
    /// Enveloppe par la clé maîtresse les fichiers de clés encore en clair.
    Cles {
        #[command(subcommand)]
        commande: CommandeCles,
    },
    /// Gère les comptes d'administration.
    Compte {
        #[command(subcommand)]
        commande: CommandeCompte,
    },
    /// Comptes techniques des agents : à qui imputer la consommation du modèle.
    Agent {
        #[command(subcommand)]
        commande: CommandeAgent,
    },
    /// Requête d'administration signée par la clé d'un compte.
    Admin {
        /// Compte qui signe la requête (avant ou après l'opération).
        #[arg(long, global = true)]
        compte: Option<String>,
        /// Clé privée du compte (défaut : ~/.config/aplomb/comptes/<compte>.cle).
        #[arg(long, global = true)]
        cle: Option<PathBuf>,
        /// Adresse de l'API d'administration de l'instance.
        #[arg(long, global = true, default_value = "http://127.0.0.1:7701")]
        url: String,
        #[command(subcommand)]
        operation: OperationAdmin,
    },
    /// Ouvre Aplomb Watch dans le navigateur, sans ticket à recopier (Touch ID ou phrase de
    /// passe pour la preuve de présence, comme `admin … connexion`).
    Watch {
        /// Compte qui se connecte (défaut : le seul compte local, s'il n'y en a qu'un).
        #[arg(long)]
        compte: Option<String>,
        /// Clé privée du compte (défaut : ~/.config/aplomb/comptes/<compte>.cle).
        #[arg(long)]
        cle: Option<PathBuf>,
        /// Adresse de l'API d'administration de l'instance.
        #[arg(long, default_value = "http://127.0.0.1:7701")]
        url: String,
    },
    /// Installe un raccourci cliquable qui ouvre Aplomb Watch : pour ne jamais passer par un
    /// terminal. macOS : une application dans ~/Applications ; Linux : une entrée dans le
    /// menu des applications ; Windows : un raccourci sur le Bureau.
    Lanceur {
        #[arg(long)]
        compte: Option<String>,
        #[arg(long, default_value = "http://127.0.0.1:7701")]
        url: String,
    },
    /// Vue gouvernance : indicateurs agrégés (aucun indicateur nominatif), signés, fédérés.
    Gouvernance {
        #[command(subcommand)]
        commande: CommandeGouvernance,
    },
    /// Dossier de preuves AI Act d'un système (mandat cosigné) : export signé, vérification.
    Preuves {
        #[command(subcommand)]
        commande: CommandePreuves,
    },
    /// Rapport réglementaire : DORA, ISO/IEC 42001 ou NIS 2, exigence par exigence, d'après
    /// l'état mesuré de l'instance. `--pousser` l'envoie, signé, à un outil GRC (ACRA…).
    Rapport(rapport::Options),
    /// Publication (CRA) : nomenclature CycloneDX, signature et vérification des livrables.
    Publication {
        #[command(subcommand)]
        commande: CommandePublication,
    },
    /// Reporting MCP en lecture seule : donner à un outil de gouvernance (ACRA, GRC…) l'accès
    /// à l'état de conformité et aux indicateurs.
    Reporting {
        #[command(subcommand)]
        commande: CommandeReporting,
    },
    /// Efface les contenus d'une session : sa clé est détruite, la chaîne reste vérifiable.
    Effacer {
        #[arg(long)]
        session: String,
        #[arg(long, default_value = "journal-cles")]
        coffre: PathBuf,
    },
}

#[derive(Subcommand)]
enum CommandeCompte {
    /// Crée un compte : clé privée dans ~/.config/aplomb/comptes, clé publique dans le fichier.
    Nouveau {
        #[arg(long)]
        id: String,
        /// Rôle (répétable) : lecteur, operateur, approbateur.
        #[arg(long = "role", value_parser = role)]
        roles: Vec<aplomb_core::autorite::Role>,
        #[arg(long, default_value = "comptes.yaml")]
        fichier: PathBuf,
        #[arg(long)]
        dossier: Option<PathBuf>,
    },
    /// Second facteur TOTP : sans --code, affiche le secret à ajouter à l'application ;
    /// avec --code, le confirme et l'active.
    Mfa {
        #[arg(long)]
        compte: String,
        #[arg(long)]
        code: Option<String>,
    },
    /// Revue des comptes : rôles, dernière activité, inactifs ; --attestation écrit la
    /// campagne à faire cosigner, versée au dossier de preuves.
    Revue {
        #[arg(long, default_value = "comptes.yaml")]
        fichier: PathBuf,
        #[arg(long, default_value = "activite-comptes.json")]
        activite: PathBuf,
        #[arg(long)]
        attestation: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CommandeReporting {
    /// Crée un client et affiche son jeton (une seule fois) et la configuration à coller.
    Nouveau {
        /// Nom court de l'outil (exemple : acra).
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, default_value = reporting::FICHIER)]
        fichier: PathBuf,
        /// Adresse du serveur MCP telle que l'outil la joindra.
        #[arg(long, default_value = "http://127.0.0.1:7705/mcp")]
        url: String,
    },
    /// Liste les clients du reporting.
    Liste {
        #[arg(long, default_value = reporting::FICHIER)]
        fichier: PathBuf,
    },
    /// Retire un client : son jeton est refusé aussitôt.
    Retirer {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = reporting::FICHIER)]
        fichier: PathBuf,
    },
}

#[derive(Subcommand)]
enum CommandePreuves {
    /// Rassemble mandat, gouvernance, banc rouge/bleu, indicateurs, intégrité du journal et
    /// correspondance article par article, puis signe le manifeste (clé de l'instance).
    Exporter {
        #[arg(long)]
        mandat: PathBuf,
        /// Dossier à créer (vide ou absent).
        #[arg(long)]
        sortie: PathBuf,
        #[arg(long, default_value = "journal")]
        journal: PathBuf,
        /// Indicateurs des dernières heures seulement (défaut : tout le journal).
        #[arg(long)]
        heures: Option<u64>,
        #[arg(long, default_value = gouverner::CONFIANCE)]
        confiance: PathBuf,
        #[arg(long, default_value = "comptes.yaml")]
        comptes: PathBuf,
        #[arg(long, default_value = "cles/reponses.cle")]
        cle: PathBuf,
    },
    /// Vérifie un dossier : signature du manifeste, puis chaque pièce.
    Verifier {
        dossier: PathBuf,
        /// Clé publique attendue de l'instance (sinon : celle que déclare le manifeste).
        #[arg(long)]
        cle_pub: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CommandeGouvernance {
    /// Durcir : passer du mode seul aux quatre yeux (compte de la seconde personne, seuil 2,
    /// comptes et mandats recosignés). Redémarrer serve ensuite.
    QuatreYeux {
        /// La seconde personne (compte approbateur créé s'il n'existe pas).
        #[arg(long)]
        membre: String,
        /// Mandats à recosigner (défaut : tous ceux de mandats/).
        #[arg(long = "mandat")]
        mandats: Vec<PathBuf>,
        #[arg(long, default_value = "comptes.yaml")]
        comptes: PathBuf,
        #[arg(long, default_value = gouverner::CONFIANCE)]
        confiance: PathBuf,
    },
    /// Indicateurs agrégés du journal : décisions, règles, moniteurs, juge, revues, intégrité.
    /// Lit les métadonnées seules (aucune clé de session) ; rien de nominatif.
    Indicateurs {
        #[arg(long, default_value = "journal")]
        journal: PathBuf,
        /// Les dernières heures seulement (défaut : tout le journal).
        #[arg(long)]
        heures: Option<u64>,
        /// Un seul système d'IA (identifiant de mandat).
        #[arg(long)]
        systeme: Option<String>,
        /// Catégories vues moins de k fois regroupées sous « autres ».
        #[arg(long, default_value_t = aplomb_core::indicateurs::SEUIL_K_DEFAUT)]
        seuil_k: u64,
        /// Signe l'agrégat avec la clé de l'instance (pour la fédération) ; demande --sortie.
        #[arg(long)]
        signer: bool,
        /// Clé de signature de l'instance (celle des réponses de serve).
        #[arg(long, default_value = "cles/reponses.cle")]
        cle: PathBuf,
        /// Identifiant d'instance (défaut : dérivé de sa clé publique).
        #[arg(long)]
        instance: Option<String>,
        /// Écrit l'agrégat (JSON).
        #[arg(long)]
        sortie: Option<PathBuf>,
    },
    /// Ligne à ajouter au fichier des instances de la fédération pour cette instance.
    Instance {
        #[arg(long, default_value = "cles/reponses.pub")]
        cle_pub: PathBuf,
        #[arg(long)]
        id: Option<String>,
    },
    /// Vérifie et additionne les agrégats signés de plusieurs instances.
    Federer {
        /// Agrégats signés (aplomb gouvernance indicateurs --signer).
        #[arg(required = true)]
        agregats: Vec<PathBuf>,
        /// Instances de la fédération : identifiants et clés publiques.
        #[arg(long, default_value = "federation.yaml")]
        instances: PathBuf,
        #[arg(long)]
        sortie: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CommandeAgent {
    /// Crée un compte technique et affiche sa clé, une seule fois.
    Nouveau {
        #[arg(long)]
        id: String,
        /// Personne responsable de l'agent.
        #[arg(long)]
        utilisateur: String,
        /// Quota de jetons (entrée, cache compris, et sortie) par jour UTC.
        #[arg(long)]
        jetons_par_jour: Option<u64>,
        #[arg(long, default_value = agents::FICHIER)]
        fichier: PathBuf,
    },
    /// Liste les comptes techniques.
    Liste {
        #[arg(long, default_value = agents::FICHIER)]
        fichier: PathBuf,
    },
}

#[derive(Subcommand)]
enum CommandeJournal {
    /// Déplace vers un dossier d'archive les sessions sans activité depuis N jours et déjà
    /// scellées. Le journal reste vérifiable (registre de rétention scellé), même après
    /// destruction de l'archive à la fin de la durée de conservation, si un scellé a couvert le registre.
    Archiver {
        #[arg(long, default_value = "journal")]
        journal: PathBuf,
        /// Ancienneté minimale de la dernière entrée, en jours.
        #[arg(long, required_unless_present = "avant")]
        jours: Option<u64>,
        /// Date limite exacte en millisecondes Unix (essais).
        #[arg(long, hide = true)]
        avant: Option<u64>,
        /// Dossier d'archive (autre disque, stockage froid).
        #[arg(long)]
        vers: PathBuf,
    },
}

#[derive(Subcommand)]
enum CommandeDiffusion {
    /// Affiche un diffusion.yaml commenté (Elastic, Splunk, syslog, OTLP, webhook, fichier).
    Exemple,
    /// Vérifie diffusion.yaml et les variables des jetons ; dit ce qui partira.
    Verifier {
        #[arg(long, default_value = "diffusion.yaml")]
        config: PathBuf,
    },
    /// Montre la dernière décision du journal dans chaque format.
    Apercu {
        #[arg(long, default_value = "diffusion.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "journal")]
        journal: PathBuf,
    },
    /// Envoie un événement de test à une destination.
    Tester {
        #[arg(long, default_value = "diffusion.yaml")]
        config: PathBuf,
        /// Identifiant de la destination.
        #[arg(long)]
        destination: String,
    },
}

#[derive(Subcommand)]
enum CommandePhrase {
    /// Première installation : choisir la phrase de passe (reprend une ancienne clé du trousseau).
    Initialiser,
    /// Changer de phrase de passe.
    Changer,
}

#[derive(Subcommand)]
enum CommandeModele {
    /// Enregistre le jeton du modèle (clé d'API, ou `claude setup-token`), saisi sans affichage.
    Jeton {
        /// La clé propre au juge (modèle de contrôle), distincte de celle de l'agent.
        #[arg(long)]
        juge: bool,
    },
}

#[derive(Subcommand)]
enum CommandeCles {
    /// Enveloppe les clés en clair : sessions, comptes, signature des réponses.
    Migrer {
        #[arg(long, default_value = "journal-cles")]
        coffre: PathBuf,
        #[arg(long)]
        comptes: Option<PathBuf>,
        #[arg(long, default_value = "cles")]
        cles: PathBuf,
    },
}

#[derive(Subcommand)]
enum OperationAdmin {
    /// Ouvre la vue technique : affiche un lien de connexion à usage unique.
    Connexion,
    /// Gèle une session, ou toutes (effet immédiat).
    Gel {
        #[arg(long)]
        session: Option<String>,
    },
    /// Dégèle (mode seul), ou demande et approuve un dégel (quatre yeux : deux comptes distincts).
    Degel {
        #[arg(long)]
        session: Option<String>,
        /// Code du second facteur, si la MFA est exigée.
        #[arg(long)]
        code: Option<String>,
    },
    /// Demande ou approuve la réactivation d'un compte suspendu (un autre compte ; deux en quatre yeux).
    Reactiver {
        #[arg(long)]
        cible: String,
        #[arg(long)]
        code: Option<String>,
    },
    /// Bascule vers un autre mandat déjà cosigné, sans redémarrer `aplomb serve` (mode seul :
    /// effet immédiat ; quatre yeux : deux comptes distincts, dans les 10 minutes). Refusée
    /// si le mandat visé change de profil, de juge ou de sonde — redémarrer dans ce cas. Un
    /// gel en cours survit à la bascule ; les mandats enfants (`--mandats-enfants`) sont
    /// perdus (redémarrer si des sous-agents sont en jeu).
    ChangerMandat {
        /// Mandat visé, déjà cosigné (chemin sur le poste qui exécute `aplomb serve`).
        #[arg(long)]
        fichier: PathBuf,
        #[arg(long)]
        code: Option<String>,
    },
}

fn protocole(s: &str) -> Result<aplomb_core::moniteurs::ModeProtocole, String> {
    serde_json::from_value(serde_json::Value::String(s.into()))
        .map_err(|_| format!("protocole inconnu « {s} » (surveillance, report, reechantillonnage)"))
}

fn role(s: &str) -> Result<aplomb_core::autorite::Role, String> {
    serde_json::from_value(serde_json::Value::String(s.into()))
        .map_err(|_| format!("rôle inconnu « {s} » (lecteur, operateur, approbateur)"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.commande {
        Commande::Serve(opts) => serveur::lancer(opts),
        Commande::Routeur { mandat, source, confiance, retrait } => routeur(&mandat, &source, &confiance, retrait),
        Commande::Profils => {
            for p in aplomb_core::profils::PROFILS {
                let modele = if p.nom() == "code" { "exemples/mandat.yaml".to_string() } else { format!("exemples/mandat-{}.yaml", p.nom()) };
                println!("{} — {}", p.nom(), p.description());
                println!("  règles et jeu d'évaluation : profils/{}/ ; modèle de mandat : {modele}", p.nom());
                for r in p.referentiels() {
                    println!("  référentiel : {r}");
                }
            }
            println!("Vérifier un mandat sans le signer : aplomb evaluer --mandat <fichier> --sans-juge");
            Ok(())
        }
        Commande::Journal { commande: CommandeJournal::Archiver { journal, jours, avant, vers } } => archiver(&journal, jours, avant, &vers),
        Commande::Diffusion { commande } => match commande {
            CommandeDiffusion::Exemple => {
                print!("{}", aplomb_core::diffusion::EXEMPLE);
                Ok(())
            }
            CommandeDiffusion::Verifier { config } => diffusion::verifier(&config),
            CommandeDiffusion::Apercu { config, journal } => diffusion::apercu(&config, &journal),
            CommandeDiffusion::Tester { config, destination } => diffusion::tester(&config, &destination),
        },
        Commande::Modules { mandat, reporting, diffusion, comptes, approbation, panneaux, tout } => match mandat.or_else(|| mandats_par_defaut().into_iter().next()) {
            Some(m) => modules::afficher(&m, &reporting, &diffusion, &comptes, &approbation, &panneaux, tout),
            None => Err("aucun mandat dans mandats/ : aplomb modules --mandat <fichier>".into()),
        },
        Commande::Hook { perimetre, cle_serveur, branchement, agent } => {
            return hook::executer(&perimetre, cle_serveur.as_deref(), branchement.as_deref(), &agent)
        }
        Commande::Init { membres, mandats, comptes, confiance } => {
            let mandats = if mandats.is_empty() { mandats_par_defaut() } else { mandats };
            gouverner::init(&membres, &comptes, &mandats, &confiance)
        }
        Commande::Cosigner { fichier, comptes, cle, confiance, accepter_regression } => {
            if cle.is_some() && comptes.len() > 1 {
                Err("--cle ne vaut que pour un seul --compte".into())
            } else {
                comptes.iter().try_for_each(|c| gouverner::cosigner(&fichier, c, cle.as_deref(), &confiance, accepter_regression))
            }
        }
        Commande::Evaluer { mandat, jeu, sans_juge, budget_audit, reference, sortie, protocole, sans_sonde, seuil_sonde } => {
            evaluer::lancer(evaluer::Options { mandat, jeu, sans_juge, budget_audit, reference, sortie, protocole, sans_sonde, seuil_sonde })
        }
        Commande::Verify { journal, ancre, cle_serveur } => verifier(&journal, ancre.as_deref(), &cle_serveur),
        Commande::Ancrer { vers, journal } => ancrer(&journal, &vers),
        Commande::Mermaid { journal, session, sortie, max, fil, dechiffrer, coffre } => {
            let coffre = if dechiffrer { Some(coffre) } else { None };
            mermaid(&journal, session.as_deref(), fil.as_deref(), &sortie, max, coffre.as_deref())
        }
        Commande::Effacer { session, coffre } => effacer(&session, &coffre),
        Commande::Phrase { commande: CommandePhrase::Initialiser } => cle_maitresse::initialiser(),
        Commande::Phrase { commande: CommandePhrase::Changer } => cle_maitresse::changer(),
        Commande::Deverrouiller { duree } => deverrouillage::deverrouiller(duree),
        Commande::Verrouiller => deverrouillage::verrouiller(),
        Commande::ServiceCle { secondes } => deverrouillage::servir(std::time::Duration::from_secs(secondes)),
        Commande::Modele { commande: CommandeModele::Jeton { juge } } => cle_maitresse::enregistrer_jeton(juge),
        Commande::Cles { commande: CommandeCles::Migrer { coffre, comptes, cles } } => {
            migrer(&coffre, &comptes.unwrap_or_else(admin::dossier_cles), &cles)
        }
        Commande::Compte { commande: CommandeCompte::Mfa { compte, code } } => identite::enroler(&compte, code.as_deref()),
        Commande::Compte { commande: CommandeCompte::Revue { fichier, activite, attestation } } => identite::revue(&fichier, &activite, attestation.as_deref()),
        Commande::Compte { commande: CommandeCompte::Nouveau { id, roles, fichier, dossier } } => {
            admin::nouveau_compte(&id, &roles, &dossier.unwrap_or_else(admin::dossier_cles), &fichier)
        }
        Commande::Agent { commande: CommandeAgent::Nouveau { id, utilisateur, jetons_par_jour, fichier } } => {
            agents::nouveau(&fichier, &id, &utilisateur, jetons_par_jour)
        }
        Commande::Agent { commande: CommandeAgent::Liste { fichier } } => agents::liste(&fichier),
        Commande::Reporting { commande } => match commande {
            CommandeReporting::Nouveau { id, description, fichier, url } => reporting::nouveau(&fichier, &id, &description, &url),
            CommandeReporting::Liste { fichier } => reporting::liste(&fichier),
            CommandeReporting::Retirer { id, fichier } => reporting::retirer(&fichier, &id),
        },
        Commande::Preuves { commande: CommandePreuves::Exporter { mandat, sortie, journal, heures, confiance, comptes, cle } } => {
            preuves::exporter(preuves::OptionsExport { mandat, sortie, journal, heures, confiance, comptes, cle })
        }
        Commande::Publication { commande } => match commande {
            CommandePublication::Sbom { sortie } => publication::ecrire_sbom(sortie.as_deref()),
            CommandePublication::Signer { fichier, compte, cle } => publication::signer(&fichier, &compte, cle.as_deref()),
            CommandePublication::Verifier { fichier, signature, cle_publique, confiance, seuil } => {
                publication::verifier(&fichier, signature.as_deref(), cle_publique.as_deref(), &confiance, seuil)
            }
        },
        Commande::Rapport(mut o) => {
            o.mandat = o.mandat.or_else(|| mandats_par_defaut().into_iter().next());
            rapport::executer(o)
        }
        Commande::Preuves { commande: CommandePreuves::Verifier { dossier, cle_pub } } => preuves::verifier(&dossier, cle_pub.as_deref()),
        Commande::Gouvernance { commande } => match commande {
            CommandeGouvernance::QuatreYeux { membre, mandats, comptes, confiance } => {
                let mandats = if mandats.is_empty() { mandats_par_defaut() } else { mandats };
                gouverner::passer_quatre_yeux(&membre, &comptes, &mandats, &confiance)
            }
            CommandeGouvernance::Indicateurs { journal, heures, systeme, seuil_k, signer, cle, instance, sortie } => {
                vue_gouvernance::indicateurs(vue_gouvernance::OptionsIndicateurs { journal, heures, systeme, seuil_k, signer, cle, instance, sortie })
            }
            CommandeGouvernance::Instance { cle_pub, id } => vue_gouvernance::declarer_instance(&cle_pub, id.as_deref()),
            CommandeGouvernance::Federer { agregats, instances, sortie } => vue_gouvernance::federer(&agregats, &instances, sortie.as_deref()),
        },
        Commande::Admin { compte, cle, url, operation } => {
            use aplomb_core::autorite::Operation;
            let (op, session, code, cible) = match operation {
                OperationAdmin::Connexion => (Operation::Connexion, None, None, None),
                OperationAdmin::Gel { session } => (Operation::Gel, session, None, None),
                OperationAdmin::Degel { session, code } => (Operation::Degel, session, code, None),
                OperationAdmin::Reactiver { cible, code } => (Operation::Reactiver, None, code, Some(cible)),
                OperationAdmin::ChangerMandat { fichier, code } => (Operation::ChangerMandat, None, code, Some(fichier.display().to_string())),
            };
            match compte {
                Some(compte) => admin::envoyer(&compte, cle.as_deref(), &url, op, session, code, cible),
                None => Err("--compte <id> manquant : le compte qui signe la requête (ex. aplomb admin --compte alice connexion)".into()),
            }
        }
        Commande::Watch { compte, cle, url } => admin::ouvrir_navigateur(compte.as_deref(), cle.as_deref(), &url),
        Commande::Lanceur { compte, url } => lanceur::installer(compte.as_deref(), &url),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aplomb : {e}");
            ExitCode::FAILURE
        }
    }
}

fn mandats_par_defaut() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir("mandats")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    v.sort();
    v
}

/// Dernière ancre utilisée, retenue pour que `aplomb verify` la confronte sans option.
const ANCRE_CONNUE: &str = "scelles/derniere-ancre";

fn archiver(journal: &Path, jours: Option<u64>, avant: Option<u64>, vers: &Path) -> Result<(), String> {
    if jours == Some(0) {
        return Err("--jours au moins 1 : une session active ne s'archive pas".into());
    }
    let maintenant = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let avant = avant.unwrap_or_else(|| maintenant.saturating_sub(jours.unwrap_or(0) * 86_400_000));
    let b = aplomb_core::scellement::archiver(journal, vers, avant, maintenant)?;
    println!("{} session(s) archivée(s) vers {}", b.archivees.len(), vers.display());
    for f in &b.archivees {
        println!("  {f}");
    }
    if !b.archivees.is_empty() {
        println!("Ne détruisez pas {} avant le prochain scellé (serve scelle toutes les minutes et à l'arrêt) : sans lui, verify ne peut pas prouver l'archivage.", vers.display());
    }
    if b.non_scellees > 0 {
        println!("{} session(s) attendent le prochain scellé (serve scelle toutes les minutes)", b.non_scellees);
    }
    println!("vérifier : aplomb verify --journal {} (et l'archive : aplomb verify --journal {})", journal.display(), vers.display());
    Ok(())
}

fn verifier(journal: &std::path::Path, ancre: Option<&std::path::Path>, cle_serveur: &std::path::Path) -> Result<(), String> {
    use aplomb_core::scellement;
    let j = aplomb_core::journal::Journal::ouvrir(journal).map_err(|e| e.to_string())?;
    let sessions = j.verifier_tout().map_err(|(f, e)| format!("ÉCHEC {f} : {e}"))?;
    println!("chaînes : {} session(s) intactes", sessions.len());
    let cle = aplomb_core::mandat::cle_publique(
        &std::fs::read_to_string(cle_serveur).map_err(|e| format!("{} : {e}", cle_serveur.display()))?,
    )
    .map_err(|e| e.to_string())?;
    let r = scellement::verifier(journal, &cle).map_err(|e| format!("ÉCHEC des scellés : {e}"))?;
    if r.scelles == 0 {
        println!("scellés : aucun encore (le superviseur scelle toutes les minutes)");
    } else {
        println!(
            "scellés : {} signés et chaînés ; {} session(s) conforme(s) au dernier, {} nouvelle(s) depuis",
            r.scelles, r.sessions_scellees, r.sessions_nouvelles
        );
        if r.sessions_archivees > 0 {
            println!("archivées : {} session(s) scellée(s) puis archivée(s), inscrites au registre de rétention", r.sessions_archivees);
        }
        println!("témoin du dernier scellé : {}", r.temoin.unwrap_or_default());
    }
    let ancre = ancre
        .map(std::path::Path::to_path_buf)
        .or_else(|| std::fs::read_to_string(journal.join(ANCRE_CONNUE)).ok().map(|s| PathBuf::from(s.trim())));
    match ancre {
        Some(a) if a.exists() => {
            let n = scellement::verifier_ancre(journal, &a).map_err(|e| format!("ÉCHEC de l'ancre {} : {e}", a.display()))?;
            println!("ancre {} : {n} scellé(s) retrouvés à l'identique", a.display());
        }
        Some(a) => println!("ancre {} introuvable (support débranché ?) : non vérifiée", a.display()),
        None => println!("aucune ancre : aplomb ancrer --vers <autre disque> pour en créer une"),
    }
    Ok(())
}

fn ancrer(journal: &std::path::Path, vers: &std::path::Path) -> Result<(), String> {
    let cible = aplomb_core::scellement::ancrer(journal, vers)?;
    let _ = std::fs::write(journal.join(ANCRE_CONNUE), cible.display().to_string());
    let (seq, temoin) = aplomb_core::scellement::temoin(journal)?.unwrap_or_default();
    println!("chaîne de scellés copiée vers {}", cible.display());
    println!("témoin à noter ailleurs (papier, courriel à soi-même) : scellé {seq}, {temoin}");
    Ok(())
}

/// Enveloppe chaque fichier de clé encore en clair, en place (écriture atomique, 0600).
fn migrer(coffre: &std::path::Path, comptes: &std::path::Path, cles: &std::path::Path) -> Result<(), String> {
    use aplomb_core::confidentiel::{envelopper, est_enveloppe, Coffre};
    let maitre = cle_maitresse::cle_maitresse()?;
    let mut a_traiter: Vec<(PathBuf, String)> = Vec::new();
    let mut lister = |dossier: &std::path::Path, etiquette: &dyn Fn(&str) -> String| {
        for e in std::fs::read_dir(dossier).into_iter().flatten().flatten() {
            let nom = e.file_name().to_string_lossy().to_string();
            if nom.ends_with(".cle") {
                a_traiter.push((e.path(), etiquette(&nom)));
            }
        }
    };
    lister(coffre, &|n| Coffre::etiquette_fichier(n));
    lister(comptes, &|n| format!("compte:{}", n.trim_end_matches(".cle")));
    a_traiter.push((cles.join("reponses.cle"), "reponses".into()));
    let (mut faits, mut deja) = (0, 0);
    for (chemin, etiquette) in a_traiter {
        let Ok(texte) = std::fs::read_to_string(&chemin) else { continue };
        if est_enveloppe(&texte) {
            deja += 1;
            continue;
        }
        let secret = hex::decode(texte.trim()).map_err(|e| format!("{} : {e}", chemin.display()))?;
        let temporaire = chemin.with_extension("cle.tmp");
        {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut f = options.open(&temporaire).map_err(|e| format!("{} : {e}", temporaire.display()))?;
            f.write_all(envelopper(&maitre, &etiquette, &secret).as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        std::fs::rename(&temporaire, &chemin).map_err(|e| e.to_string())?;
        faits += 1;
    }
    println!("{faits} clé(s) enveloppée(s), {deja} déjà enveloppée(s)");
    println!("l'ancien contenu en clair a été remplacé ; sur SSD, des traces peuvent subsister");
    Ok(())
}

fn effacer(session: &str, coffre: &std::path::Path) -> Result<(), String> {
    let c = aplomb_core::confidentiel::Coffre::ouvrir(coffre).map_err(|e| e.to_string())?;
    if c.effacer(session).map_err(|e| e.to_string())? {
        println!("session {session} : clé détruite, contenus effacés (la chaîne reste vérifiable)");
        Ok(())
    } else {
        Err(format!("aucune clé pour la session {session} (déjà effacée, ou journal en clair)"))
    }
}

fn mermaid(
    journal: &std::path::Path,
    session: Option<&str>,
    fil: Option<&str>,
    sortie: &std::path::Path,
    max: usize,
    coffre: Option<&std::path::Path>,
) -> Result<(), String> {
    use aplomb_core::mermaid::{lire_session, ouvrir_contenus, sequence, sequence_du_fil};
    let coffre = match coffre {
        Some(d) => Some(
            aplomb_core::confidentiel::Coffre::ouvrir(d)
                .map_err(|e| e.to_string())?
                .avec_maitre(cle_maitresse::cle_maitresse()?),
        ),
        None => None,
    };
    let lire = |chemin: &std::path::Path| {
        lire_session(chemin)
            .map(|e| ouvrir_contenus(e, coffre.as_ref()))
            .map_err(|e| format!("ÉCHEC {} : {e}", chemin.display()))
    };
    if let Some(s) = session {
        let j = aplomb_core::journal::Journal::ouvrir(journal).map_err(|e| e.to_string())?;
        let chemin = j.chemin(s);
        if !chemin.exists() {
            return Err(format!("session {s} absente du journal"));
        }
        let entrees = lire(&chemin)?;
        if let Some(f) = fil {
            if !entrees.iter().any(|e| e.contenu.get("fil").and_then(serde_json::Value::as_str) == Some(f)) {
                return Err(format!("fil {f} absent de la session {s}"));
            }
        }
        print!("{}", sequence_du_fil(&entrees, max, fil));
        return Ok(());
    }
    std::fs::create_dir_all(sortie).map_err(|e| e.to_string())?;
    let mut fichiers: Vec<PathBuf> = std::fs::read_dir(journal)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    fichiers.sort();
    for f in &fichiers {
        // Une chaîne altérée arrête l'export : aucun diagramme d'un journal douteux.
        let entrees = lire(f)?;
        let cible = sortie.join(f.with_extension("mmd").file_name().unwrap_or_default());
        std::fs::write(&cible, sequence(&entrees, max)).map_err(|e| e.to_string())?;
    }
    println!("{} diagramme(s) écrits dans {}", fichiers.len(), sortie.display());
    Ok(())
}


/// `aplomb routeur` : script `iptables` tiré de la fiche signée du mandat.
fn routeur(mandat: &std::path::Path, source: &str, confiance: &std::path::Path, retrait: bool) -> Result<(), String> {
    let texte = std::fs::read_to_string(confiance).map_err(|e| format!("fichier de confiance {} : {e}", confiance.display()))?;
    let confiance = aplomb_core::gouvernance::Confiance::depuis_yaml(&texte)?;
    let (m, _) = aplomb_core::mandat::charger_cosigne(mandat, &confiance)?;
    let lignes = if retrait {
        aplomb_core::routeur::retrait(source)?
    } else {
        let fiche = aplomb_core::profils::pentest::fiche(&m.mandat)?;
        aplomb_core::routeur::regles(source, &fiche.cibles, &fiche.exclusions)?
    };
    println!("#!/bin/sh");
    println!("# Généré par `aplomb routeur` depuis le mandat {} (cosigné). À appliquer sur l'hôte Docker, dans un conteneur portant NET_ADMIN en réseau hôte.", m.mandat.id);
    println!("set -eu");
    for l in lignes {
        // Une règle de retrait peut ne pas exister : on continue.
        if retrait || l.starts_with("-D ") || l.starts_with("-N ") {
            println!("iptables {l} 2>/dev/null || true");
        } else {
            println!("iptables {l}");
        }
    }
    Ok(())
}
