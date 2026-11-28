//! **Moteur PostgreSQL de l'état partagé** (`--etat-partage postgres://…`), pour des
//! instances sur plusieurs machines. Compilé avec la fonctionnalité `postgres` (par défaut).
//!
//! Le client PostgreSQL synchrone ne tourne pas dans un exécuteur tokio : il vit dans un
//! fil à lui, qui reçoit les requêtes par un canal. Les décisions l'attendent comme elles
//! attendent SQLite. Pas de réponse dans le délai : erreur, donc refus.
//!
//! - **Une transaction à la fois entre instances** : `BEGIN`, puis un verrou consultatif
//!   de transaction (`pg_advisory_xact_lock`) propre au mandat, l'équivalent du
//!   `BEGIN IMMEDIATE` de SQLite.
//! - **Connexion perdue** : reconnexion à la requête suivante (adresse multi-hôtes et
//!   `target_session_attrs=read-write` pour suivre une bascule). Une transaction en cours
//!   est perdue avec la connexion : elle échoue jusqu'au bout, rien n'est appliqué à moitié.
//! - **TLS obligatoire hors de la machine** : un hôte qui n'est pas la boucle locale ou un
//!   socket Unix exige `sslmode=require`. Le certificat du serveur et son nom sont toujours
//!   vérifiés (racines publiques, plus l'autorité de `--etat-partage-ca`).
//! - **Mot de passe** : jamais dans l'adresse (visible dans la liste des processus). Il est
//!   lu dans `PGPASSWORD`.
//! - **Primaire disparu sans fermer la connexion** (coupure réseau, machine arrêtée net) :
//!   keepalive TCP court, et le fil qui ne répond pas dans le délai est tenu pour mort et
//!   remplacé par un fil neuf. Les opérations suivantes ne s'empilent pas derrière un appel
//!   bloqué. Une transaction en cours sur l'ancien fil est perdue (refus jusqu'au bout).
//! - **Transaction abandonnée** : `idle_in_transaction_session_timeout` court, pour qu'une
//!   connexion orpheline ne garde pas le verrou du mandat.
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use postgres::config::{Host, SslMode};
use postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use postgres::types::{ToSql, Type};
use postgres::{Client, Socket};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::rustls;

use crate::etat_partage::Valeur;

/// Délai de connexion à un hôte, si l'adresse n'en fixe pas.
const CONNEXION_S: u64 = 3;
/// Attente maximale du verrou du mandat (`lock_timeout`), avant de refuser.
const VERROU_S: u64 = 2;
/// Durée maximale d'une instruction (`statement_timeout`).
const INSTRUCTION_S: u64 = 5;
/// Transaction ouverte sans activité au-delà de ce délai : le serveur la coupe, et le
/// verrou du mandat est libéré (`idle_in_transaction_session_timeout`).
const INACTIF_S: u64 = 5;
/// Inactivité TCP avant la première sonde keepalive, intervalle et nombre de sondes.
const KEEPALIVE_S: u64 = 5;
const SONDE_S: u64 = 2;
const SONDES: u32 = 3;

/// Délai maximal d'une réponse du fil : la pire opération est `Debut` après une connexion
/// morte (deux connexions, chacune essayant tous les hôtes), puis l'attente du verrou ; la
/// marge couvre une instruction. Au-delà, le fil est tenu pour mort.
fn delai_reponse(cfg: &postgres::Config) -> Duration {
    let connexion = cfg.get_connect_timeout().copied().unwrap_or(Duration::from_secs(CONNEXION_S));
    let hotes = cfg.get_hosts().len().max(1) as u32;
    connexion * hotes * 2 + Duration::from_secs(VERROU_S + INSTRUCTION_S + 1)
}

enum Op {
    Lot(String),
    Executer(String, Vec<Valeur>),
    Lignes(String, Vec<Valeur>),
    Debut(i64),
    Fin,
    Annuler,
}

enum Reponse {
    Fait,
    Nombre(u64),
    Lignes(Vec<Vec<Valeur>>),
}

type Demande = (Op, mpsc::Sender<Result<Reponse, String>>);

/// Canal vers le fil courant, et si une transaction y est ouverte (pour qu'un fil de
/// remplacement refuse la suite de cette transaction au lieu de l'exécuter hors
/// transaction).
struct Canal {
    tx: mpsc::Sender<Demande>,
    transaction: bool,
}

/// Fil qui tient la connexion PostgreSQL. Gardés pour en relancer un neuf : l'adresse et
/// TLS.
pub struct Fil {
    canal: Mutex<Canal>,
    cfg: postgres::Config,
    tls: Tls,
    reponse: Duration,
    cible: String,
}

/// Démarre un fil PostgreSQL. `rompue` : une transaction était ouverte sur le fil
/// remplacé ; ses opérations restantes échouent jusqu'à `Fin` ou `Annuler`.
fn lancer(cfg: &postgres::Config, tls: &Tls, rompue: bool) -> Result<mpsc::Sender<Demande>, String> {
    let (tx, rx) = mpsc::channel::<Demande>();
    let (cfg, tls) = (cfg.clone(), tls.clone());
    std::thread::Builder::new()
        .name("aplomb-postgres".into())
        .spawn(move || servir(cfg, tls, rx, rompue))
        .map_err(|e| format!("état partagé : {e}"))?;
    Ok(tx)
}

fn local(h: &Host) -> bool {
    match h {
        Host::Tcp(n) => matches!(n.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]"),
        #[cfg(unix)]
        Host::Unix(_) => true,
    }
}

/// Adresse sans secret, pour l'affichage et le journal.
fn cible(cfg: &postgres::Config) -> String {
    let hotes: Vec<String> = cfg
        .get_hosts()
        .iter()
        .map(|h| match h {
            Host::Tcp(n) => n.clone(),
            #[cfg(unix)]
            Host::Unix(p) => p.display().to_string(),
        })
        .collect();
    let base = cfg.get_dbname().unwrap_or("");
    format!("postgres://{}@{}/{base}", cfg.get_user().unwrap_or(""), hotes.join(","))
}

impl Fil {
    /// Lit l'adresse, vérifie TLS et mot de passe, démarre le fil et se connecte une
    /// première fois (une base injoignable au démarrage est une erreur de démarrage).
    pub fn ouvrir(adresse: &str, ca: Option<&Path>) -> Result<Self, String> {
        let mut cfg: postgres::Config = adresse.parse().map_err(|e| format!("adresse PostgreSQL : {e}"))?;
        if cfg.get_password().is_some() {
            return Err("adresse PostgreSQL : pas de mot de passe dans l'adresse (visible dans la liste des processus) ; le mettre dans PGPASSWORD".into());
        }
        if let Ok(m) = std::env::var("PGPASSWORD") {
            cfg.password(m);
        }
        if cfg.get_hosts().is_empty() {
            return Err("adresse PostgreSQL : hôte manquant (postgres://compte@hote/base)".into());
        }
        let distant = cfg.get_hosts().iter().any(|h| !local(h));
        if distant && cfg.get_ssl_mode() != SslMode::Require {
            return Err("adresse PostgreSQL : un serveur hors de cette machine exige TLS ; ajouter ?sslmode=require à l'adresse".into());
        }
        if cfg.get_connect_timeout().is_none() {
            cfg.connect_timeout(Duration::from_secs(CONNEXION_S));
        }
        // Un primaire disparu sans fermer la connexion se voit en une quinzaine de secondes
        // au lieu de deux heures (défaut du système).
        cfg.keepalives(true);
        if cfg.get_keepalives_idle() > Duration::from_secs(KEEPALIVE_S) {
            cfg.keepalives_idle(Duration::from_secs(KEEPALIVE_S));
        }
        if cfg.get_keepalives_interval().is_none() {
            cfg.keepalives_interval(Duration::from_secs(SONDE_S));
        }
        if cfg.get_keepalives_retries().is_none() {
            cfg.keepalives_retries(SONDES);
        }
        cfg.application_name("aplomb");
        let reponse = delai_reponse(&cfg);
        // Données envoyées et jamais acquittées (le keepalive ne joue pas alors) : Linux
        // seulement ; ailleurs, le remplacement du fil couvre ce cas.
        #[cfg(target_os = "linux")]
        if cfg.get_tcp_user_timeout().is_none() {
            cfg.tcp_user_timeout(reponse);
        }
        let tls = Tls::nouveau(ca)?;
        let cible = cible(&cfg);
        let tx = lancer(&cfg, &tls, false)?;
        let fil = Self { canal: Mutex::new(Canal { tx, transaction: false }), cfg, tls, reponse, cible };
        fil.lot("SELECT 1")?;
        Ok(fil)
    }

    pub fn cible(&self) -> &str {
        &self.cible
    }

    /// Remplace le fil courant par un neuf. L'ancien, s'il vit encore, finit son appel
    /// bloqué, voit son canal fermé et s'arrête en fermant sa connexion.
    fn remplacer(&self, canal: &mut Canal) -> Result<(), String> {
        canal.tx = lancer(&self.cfg, &self.tls, canal.transaction)?;
        Ok(())
    }

    fn demander(&self, op: Op) -> Result<Reponse, String> {
        // Le verrou couvre l'aller-retour : une seule opération à la fois, comme avec un
        // seul fil, et pas de remplacement concurrent.
        let mut canal = self.canal.lock().unwrap_or_else(|e| e.into_inner());
        let ouvre = matches!(op, Op::Debut(_));
        let ferme = matches!(op, Op::Fin | Op::Annuler);
        let (tx, rx) = mpsc::channel();
        if let Err(mpsc::SendError((op, tx))) = canal.tx.send((op, tx)) {
            // Fil arrêté (panique) : un neuf, et un seul nouvel essai.
            self.remplacer(&mut canal)?;
            canal.tx.send((op, tx)).map_err(|_| "état partagé : fil PostgreSQL arrêté".to_string())?;
        }
        let r = match rx.recv_timeout(self.reponse) {
            Ok(r) => r,
            Err(e) => {
                // Pas de réponse dans le délai (appel bloqué sur un primaire disparu) ou fil
                // mort en route : il est tenu pour mort et remplacé. Une transaction ouverte
                // est perdue : la suite échoue jusqu'à `Fin` ou `Annuler`.
                if ferme {
                    canal.transaction = false;
                }
                self.remplacer(&mut canal)?;
                return Err(match e {
                    mpsc::RecvTimeoutError::Timeout => "état partagé : PostgreSQL ne répond pas, connexion remplacée".to_string(),
                    mpsc::RecvTimeoutError::Disconnected => "état partagé : fil PostgreSQL arrêté, relancé".to_string(),
                });
            }
        };
        if ouvre {
            canal.transaction = r.is_ok();
        } else if ferme {
            canal.transaction = false;
        }
        r
    }

    pub fn lot(&self, sql: &str) -> Result<(), String> {
        self.demander(Op::Lot(sql.into())).map(|_| ())
    }

    pub fn executer(&self, sql: &str, p: Vec<Valeur>) -> Result<u64, String> {
        match self.demander(Op::Executer(sql.into(), p))? {
            Reponse::Nombre(n) => Ok(n),
            _ => Ok(0),
        }
    }

    pub fn lignes(&self, sql: &str, p: Vec<Valeur>) -> Result<Vec<Vec<Valeur>>, String> {
        match self.demander(Op::Lignes(sql.into(), p))? {
            Reponse::Lignes(l) => Ok(l),
            _ => Ok(Vec::new()),
        }
    }

    pub fn debut(&self, verrou: i64) -> Result<(), String> {
        self.demander(Op::Debut(verrou)).map(|_| ())
    }

    pub fn fin(&self) -> Result<(), String> {
        self.demander(Op::Fin).map(|_| ())
    }

    pub fn annuler(&self) {
        let _ = self.demander(Op::Annuler);
    }
}

/// Erreur lisible : pour une erreur du serveur, son code et son message (l'affichage par
/// défaut ne dit que « db error »).
fn err(e: postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("état partagé : {} ({})", d.message(), d.code().code()),
        None => format!("état partagé : {e}"),
    }
}

/// État du fil : la connexion, et si la transaction en cours est encore valable.
struct Etat {
    client: Option<Client>,
    transaction: bool,
    rompue: bool,
}

fn servir(cfg: postgres::Config, tls: Tls, rx: mpsc::Receiver<Demande>, rompue: bool) {
    let mut e = Etat { client: None, transaction: rompue, rompue };
    for (op, tx) in rx {
        let r = traiter(&cfg, &tls, &mut e, op);
        if e.client.as_ref().is_some_and(|c| c.is_closed()) {
            e.client = None;
        }
        let _ = tx.send(r);
    }
}

fn connecter<'a>(cfg: &postgres::Config, tls: &Tls, e: &'a mut Etat) -> Result<&'a mut Client, String> {
    if e.client.as_ref().map_or(true, |c| c.is_closed()) {
        let mut c = cfg.connect(tls.clone()).map_err(err)?;
        // Un verrou tenu trop longtemps ailleurs : refus plutôt qu'attente.
        // Une transaction abandonnée (fil remplacé, instance arrêtée net) est coupée par le
        // serveur : le verrou du mandat ne reste pas pris.
        c.batch_execute(&format!(
            "SET lock_timeout = '{VERROU_S}s'; SET statement_timeout = '{INSTRUCTION_S}s'; SET idle_in_transaction_session_timeout = '{INACTIF_S}s'"
        ))
        .map_err(err)?;
        e.client = Some(c);
    }
    Ok(e.client.as_mut().expect("connexion"))
}

fn parametres(p: &[Valeur]) -> Vec<&(dyn ToSql + Sync)> {
    p.iter()
        .map(|v| match v {
            Valeur::T(s) => s as &(dyn ToSql + Sync),
            Valeur::E(n) => n as &(dyn ToSql + Sync),
        })
        .collect()
}

fn traiter(cfg: &postgres::Config, tls: &Tls, e: &mut Etat, op: Op) -> Result<Reponse, String> {
    match op {
        Op::Annuler => {
            if let Some(c) = e.client.as_mut().filter(|c| !c.is_closed()) {
                let _ = c.batch_execute("ROLLBACK");
            }
            e.transaction = false;
            e.rompue = false;
            Ok(Reponse::Fait)
        }
        Op::Fin => {
            let rompue = e.rompue || e.client.as_ref().map_or(true, |c| c.is_closed());
            e.transaction = false;
            e.rompue = false;
            if rompue {
                if let Some(c) = e.client.as_mut().filter(|c| !c.is_closed()) {
                    let _ = c.batch_execute("ROLLBACK");
                }
                return Err("état partagé : transaction interrompue, rien n'est appliqué".into());
            }
            e.client.as_mut().expect("connexion").batch_execute("COMMIT").map_err(err)?;
            Ok(Reponse::Fait)
        }
        Op::Debut(verrou) => {
            e.transaction = false;
            e.rompue = false;
            // Une connexion morte (bascule, redémarrage de la base) ne se voit qu'au premier
            // échange. Avant BEGIN, rien n'est commencé : on se reconnecte une fois et on
            // réessaie, pour ne pas refuser la première décision après chaque bascule.
            if let Err(x) = connecter(cfg, tls, e)?.batch_execute("BEGIN") {
                if !x.is_closed() && !e.client.as_ref().map_or(true, |c| c.is_closed()) {
                    return Err(err(x));
                }
                e.client = None;
                connecter(cfg, tls, e)?.batch_execute("BEGIN").map_err(err)?;
            }
            let c = e.client.as_mut().expect("connexion");
            if let Err(x) = c.execute("SELECT pg_advisory_xact_lock($1)", &[&verrou]) {
                let _ = c.batch_execute("ROLLBACK");
                return Err(err(x));
            }
            e.transaction = true;
            Ok(Reponse::Fait)
        }
        op => {
            // Dans une transaction, une connexion perdue ne se remplace pas : la suite
            // s'exécuterait hors transaction.
            if e.transaction && (e.rompue || e.client.as_ref().map_or(true, |c| c.is_closed())) {
                e.rompue = true;
                return Err("état partagé : connexion PostgreSQL perdue pendant la transaction".into());
            }
            let r = requete(connecter(cfg, tls, e)?, op);
            if r.is_err() && e.transaction {
                e.rompue = true;
            }
            r
        }
    }
}

fn requete(c: &mut Client, op: Op) -> Result<Reponse, String> {
    match op {
        Op::Lot(sql) => c.batch_execute(&sql).map(|_| Reponse::Fait).map_err(err),
        Op::Executer(sql, p) => c.execute(sql.as_str(), &parametres(&p)).map(Reponse::Nombre).map_err(err),
        Op::Lignes(sql, p) => {
            let lignes = c.query(sql.as_str(), &parametres(&p)).map_err(err)?;
            let mut v = Vec::with_capacity(lignes.len());
            for l in &lignes {
                let mut ligne = Vec::with_capacity(l.len());
                for (i, col) in l.columns().iter().enumerate() {
                    ligne.push(match *col.type_() {
                        Type::INT8 => Valeur::E(l.try_get::<_, i64>(i).map_err(err)?),
                        Type::INT4 => Valeur::E(l.try_get::<_, i32>(i).map_err(err)? as i64),
                        _ => Valeur::T(l.try_get::<_, String>(i).map_err(err)?),
                    });
                }
                v.push(ligne);
            }
            Ok(Reponse::Lignes(v))
        }
        _ => Ok(Reponse::Fait),
    }
}

/// TLS par rustls (le fournisseur `ring` du reste du binaire) : certificat et nom du
/// serveur vérifiés.
#[derive(Clone)]
struct Tls(Arc<rustls::ClientConfig>);

impl Tls {
    fn nouveau(ca: Option<&Path>) -> Result<Self, String> {
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        let mut racines = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        if let Some(ca) = ca {
            let nom = ca.display();
            for c in CertificateDer::pem_file_iter(ca).map_err(|e| format!("ca {nom} : {e}"))? {
                racines.add(c.map_err(|e| format!("ca {nom} : {e}"))?).map_err(|e| format!("ca {nom} : {e}"))?;
            }
        }
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(racines)
            .with_no_client_auth();
        Ok(Self(Arc::new(cfg)))
    }
}

pub struct Connecteur {
    cfg: Arc<rustls::ClientConfig>,
    nom: rustls::pki_types::ServerName<'static>,
}

impl MakeTlsConnect<Socket> for Tls {
    type Stream = Flux;
    type TlsConnect = Connecteur;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domaine: &str) -> Result<Connecteur, io::Error> {
        let nom = rustls::pki_types::ServerName::try_from(domaine.to_string()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Connecteur { cfg: self.0.clone(), nom })
    }
}

impl TlsConnect<Socket> for Connecteur {
    type Stream = Flux;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Flux, io::Error>> + Send>>;

    fn connect(self, flux: Socket) -> Self::Future {
        Box::pin(async move {
            let c = tokio_rustls::TlsConnector::from(self.cfg).connect(self.nom, flux).await?;
            Ok(Flux(c))
        })
    }
}

/// Flux TLS vers PostgreSQL.
pub struct Flux(tokio_rustls::client::TlsStream<Socket>);

impl TlsStream for Flux {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl AsyncRead for Flux {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Flux {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses_refusees() {
        let e = |a: &str| Fil::ouvrir(a, None).err().unwrap();
        assert!(e("postgres://aplomb:secret@127.0.0.1/aplomb").contains("PGPASSWORD"));
        assert!(e("postgres://aplomb@db.interne/aplomb").contains("sslmode=require"));
        assert!(e("postgres://aplomb@db1,db2/aplomb?sslmode=prefer").contains("sslmode=require"));
    }
}
