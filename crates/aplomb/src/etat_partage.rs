//! **État partagé entre instances** (ENF-10), en option. Sans l'option, rien ne change :
//! l'état vit en mémoire.
//!
//! Deux stockages, même contrat :
//! - **SQLite** (`--etat-partage etat.sqlite`) : plusieurs instances sur **une machine**.
//!   Rien à installer, le moteur est compilé avec le binaire ;
//! - **PostgreSQL** (`--etat-partage postgres://compte@hote/base?sslmode=require`) :
//!   instances sur **plusieurs machines**, base en haute disponibilité (voir
//!   `docs/ARCHITECTURES.md`).
//!
//! Ce qui est partagé :
//! - les **gels** (global et par session) : un gel posé sur une instance s'applique à
//!   toutes **avant leur décision suivante**, car chaque décision relit les gels ;
//! - les **compteurs des bornes** de chaque session : une session répartie sur plusieurs
//!   instances est bornée comme si elle n'en voyait qu'une ;
//! - les **demandes en attente** (dégel, réactivation) : une demande ouverte sur une
//!   instance s'approuve sur une autre, toujours par un second compte ;
//! - les **nonces** des requêtes signées : une requête ne se rejoue pas sur une autre
//!   instance.
//!
//! Chaque décision et chaque opération d'administration passent dans une transaction
//! exclusive entre instances. **En cas de doute, on refuse** : stockage illisible, verrou
//! trop long, gel ou compteur qui n'a pas pu être écrit.
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::Connection;

/// Attente maximale d'un verrou tenu par une autre instance, avant de refuser.
const ATTENTE_MS: u64 = 2_000;
/// Une instance qui ne s'est pas manifestée depuis ce délai n'est plus comptée active.
pub const ACTIVE_MS: u64 = 60_000;
/// Fréquence de mise à jour de la présence d'une instance.
const PRESENCE_MS: u64 = 10_000;
/// Clé du gel global dans la table des gels. Aucune session ne peut porter ce nom (voir
/// `session_valide`) : le gel d'une session ne se confond pas avec le gel global.
const GLOBAL: &str = "*";
/// Une ligne de compteurs des bornes non écrite depuis ce délai est purgée (session
/// abandonnée). Les gels, eux, ne sont jamais purgés.
const BORNES_MS: u64 = 30 * 24 * 3600 * 1000;

/// Table `meta`, créée avant tout pour lire la version du schéma.
const META: &str = "CREATE TABLE IF NOT EXISTS meta(cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);";

/// Schéma de la version 1, écrit pour les deux moteurs (`ENTIER` : INTEGER ou BIGINT).
/// Les versions suivantes s'obtiennent par `MIGRATIONS`, y compris sur une base neuve : un
/// seul chemin, donc une base migrée et une base neuve ont le même schéma.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS gels(session TEXT PRIMARY KEY, depuis ENTIER NOT NULL, instance TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS demandes(cle TEXT PRIMARY KEY, compte TEXT NOT NULL, expire ENTIER NOT NULL);
CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, t ENTIER NOT NULL);
CREATE TABLE IF NOT EXISTS instances(id TEXT PRIMARY KEY, adresse TEXT NOT NULL, vu ENTIER NOT NULL);
CREATE TABLE IF NOT EXISTS bornes(session TEXT PRIMARY KEY, refus ENTIER NOT NULL, revues ENTIER NOT NULL,
  envois ENTIER NOT NULL, actions ENTIER NOT NULL, domaines TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS nonces_t ON nonces(t);
";

/// Migrations du schéma : `MIGRATIONS[i]` fait passer de la version `i + 1` à `i + 2`.
/// `MAINTENANT` est remplacé par l'heure courante (entier, en millisecondes). Une migration
/// ne s'ajoute qu'à la fin et ne se modifie plus une fois publiée.
const MIGRATIONS: &[&str] = &[
    // 1 → 2 : date de dernière écriture des compteurs des bornes, pour purger les sessions
    // abandonnées. Les lignes existantes sont tenues pour vues à la migration.
    "ALTER TABLE bornes ADD COLUMN vu ENTIER NOT NULL DEFAULT 0;
     UPDATE bornes SET vu = MAINTENANT;
     CREATE INDEX IF NOT EXISTS bornes_vu ON bornes(vu);",
];

/// Version du schéma que ce binaire sait lire et écrire.
pub const VERSION_SCHEMA: u32 = 1 + MIGRATIONS.len() as u32;

/// Une session nommée comme le gel global (`*`) ou comme une session interne (`_…`) se
/// confondrait avec eux dans le stockage : refusée.
fn session_valide(s: &str) -> Result<&str, String> {
    if s == GLOBAL || s.starts_with('_') {
        return Err(format!("état partagé : nom de session réservé « {s} », refus"));
    }
    Ok(s)
}

/// Valeur passée au stockage ou lue dans le stockage.
#[derive(Debug, Clone, PartialEq)]
pub enum Valeur {
    T(String),
    E(i64),
}

impl Valeur {
    fn texte(&self) -> String {
        match self {
            Valeur::T(s) => s.clone(),
            Valeur::E(n) => n.to_string(),
        }
    }
    /// Entier lu dans le stockage. Une valeur altérée (texte qui n'est pas un entier) est
    /// une erreur, donc un refus : jamais un compteur remis à zéro.
    fn entier(&self) -> Result<i64, String> {
        match self {
            Valeur::E(n) => Ok(*n),
            Valeur::T(s) => s.parse().map_err(|_| format!("état partagé : entier attendu, lu « {s} »")),
        }
    }
    /// Entier positif tenant dans le type voulu (compteur, horodatage) ; sinon erreur.
    fn positif<N: TryFrom<i64>>(&self) -> Result<N, String> {
        let n = self.entier()?;
        N::try_from(n).map_err(|_| format!("état partagé : valeur hors bornes ({n})"))
    }
}

impl From<&str> for Valeur {
    fn from(s: &str) -> Self {
        Valeur::T(s.into())
    }
}
impl From<String> for Valeur {
    fn from(s: String) -> Self {
        Valeur::T(s)
    }
}
impl From<u64> for Valeur {
    fn from(n: u64) -> Self {
        Valeur::E(n as i64)
    }
}
impl From<u32> for Valeur {
    fn from(n: u32) -> Self {
        Valeur::E(n as i64)
    }
}

impl rusqlite::ToSql for Valeur {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self {
            Valeur::T(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
            Valeur::E(n) => ToSqlOutput::Borrowed(ValueRef::Integer(*n)),
        })
    }
}

macro_rules! p {
    ($($v:expr),* $(,)?) => { vec![$(Valeur::from($v)),*] };
}

fn err(e: rusqlite::Error) -> String {
    format!("état partagé : {e}")
}

/// Moteur de stockage. Les requêtes sont écrites une fois, paramètres `$1, $2…`.
enum Moteur {
    Sqlite(Connection),
    #[cfg(feature = "postgres")]
    Postgres { fil: crate::etat_pg::Fil, verrou: i64 },
}

impl Moteur {
    fn sqlite(sql: &str) -> String {
        sql.replace('$', "?")
    }

    fn lot(&self, sql: &str) -> Result<(), String> {
        match self {
            Moteur::Sqlite(c) => c.execute_batch(&sql.replace("ENTIER", "INTEGER")).map_err(err),
            #[cfg(feature = "postgres")]
            Moteur::Postgres { fil, .. } => fil.lot(&sql.replace("ENTIER", "BIGINT")),
        }
    }

    fn executer(&self, sql: &str, p: Vec<Valeur>) -> Result<u64, String> {
        match self {
            Moteur::Sqlite(c) => c.execute(&Self::sqlite(sql), rusqlite::params_from_iter(p.iter())).map(|n| n as u64).map_err(err),
            #[cfg(feature = "postgres")]
            Moteur::Postgres { fil, .. } => fil.executer(sql, p),
        }
    }

    fn lignes(&self, sql: &str, p: Vec<Valeur>) -> Result<Vec<Vec<Valeur>>, String> {
        match self {
            Moteur::Sqlite(c) => {
                let mut st = c.prepare(&Self::sqlite(sql)).map_err(err)?;
                let n = st.column_count();
                let v = st
                    .query_map(rusqlite::params_from_iter(p.iter()), |r| {
                        (0..n)
                            .map(|i| {
                                // Seuls entiers et textes sont écrits : tout autre type est
                                // une altération, donc une erreur (refus).
                                Ok(match r.get_ref(i)? {
                                    ValueRef::Integer(x) => Valeur::E(x),
                                    ValueRef::Text(t) => Valeur::T(std::str::from_utf8(t).map_err(rusqlite::Error::Utf8Error)?.to_string()),
                                    v => return Err(rusqlite::Error::InvalidColumnType(i, String::new(), v.data_type())),
                                })
                            })
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .map_err(err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(err)?;
                Ok(v)
            }
            #[cfg(feature = "postgres")]
            Moteur::Postgres { fil, .. } => fil.lignes(sql, p),
        }
    }

    fn debut(&self) -> Result<(), String> {
        match self {
            Moteur::Sqlite(c) => c.execute_batch("BEGIN IMMEDIATE").map_err(err),
            #[cfg(feature = "postgres")]
            Moteur::Postgres { fil, verrou } => fil.debut(*verrou),
        }
    }

    fn fin(&self) -> Result<(), String> {
        match self {
            Moteur::Sqlite(c) => c.execute_batch("COMMIT").map_err(err),
            #[cfg(feature = "postgres")]
            Moteur::Postgres { fil, .. } => fil.fin(),
        }
    }

    fn annuler(&self) {
        match self {
            Moteur::Sqlite(c) => {
                let _ = c.execute_batch("ROLLBACK");
            }
            #[cfg(feature = "postgres")]
            Moteur::Postgres { fil, .. } => fil.annuler(),
        }
    }
}

/// Instance vue dans le stockage partagé.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Instance {
    pub id: String,
    pub adresse: String,
    pub vu: u64,
}

pub struct Partage {
    moteur: Moteur,
    cible: String,
    pub instance: String,
    adresse: String,
    /// Un gel local n'a pas pu être écrit : l'écrire avant toute autre décision.
    a_ecrire: bool,
    presence: u64,
}

/// Clé d'une demande : `*` pour le gel global, `=<session>` sinon (session ou
/// `reactiver:<compte>`).
fn cle_demande(s: &Option<String>) -> String {
    match s {
        None => GLOBAL.into(),
        Some(s) => format!("={s}"),
    }
}

fn demande_de_cle(c: &str) -> Option<String> {
    c.strip_prefix('=').map(String::from)
}

/// Adresse PostgreSQL plutôt que chemin de fichier SQLite ?
pub fn est_postgres(cible: &str) -> bool {
    cible.starts_with("postgres://") || cible.starts_with("postgresql://")
}

fn moteur(cible: &str, _ca: Option<&Path>, _mandat: &str) -> Result<(Moteur, String), String> {
    if est_postgres(cible) {
        #[cfg(feature = "postgres")]
        {
            use sha2::Digest;
            let fil = crate::etat_pg::Fil::ouvrir(cible, _ca)?;
            // Verrou consultatif propre au mandat. Il ne permet pas deux mandats dans une
            // même base (la table `meta` l'interdit) : un mandat par base ou par schéma.
            let h = sha2::Sha256::digest(format!("aplomb:{_mandat}").as_bytes());
            let verrou = i64::from_be_bytes(h[..8].try_into().expect("8 octets"));
            let c = fil.cible().to_string();
            return Ok((Moteur::Postgres { fil, verrou }, c));
        }
        #[cfg(not(feature = "postgres"))]
        return Err("ce binaire est compilé sans PostgreSQL (cargo build --features postgres) ; sur une seule machine, --etat-partage etat.sqlite suffit".into());
    }
    let chemin = PathBuf::from(cible);
    let cnx = Connection::open(&chemin).map_err(|e| format!("état partagé {} : {e}", chemin.display()))?;
    cnx.busy_timeout(std::time::Duration::from_millis(ATTENTE_MS)).map_err(err)?;
    cnx.pragma_update(None, "journal_mode", "WAL").map_err(err)?;
    cnx.pragma_update(None, "synchronous", "FULL").map_err(err)?;
    Ok((Moteur::Sqlite(cnx), chemin.display().to_string()))
}

impl Partage {
    /// Ouvre (ou crée) le stockage : chemin d'un fichier SQLite, ou adresse PostgreSQL
    /// (`ca` : autorité de certification de la base, en plus des racines publiques).
    /// Refuse un stockage qui sert un autre mandat, ou une autre version du mandat tant
    /// qu'une instance de cette version est active.
    pub fn ouvrir(cible: &str, ca: Option<&Path>, mandat: &str, empreinte: &str, adresse: &str, maintenant: u64) -> Result<Self, String> {
        let (moteur, cible) = moteur(cible, ca, mandat)?;
        let mut o = [0u8; 8];
        getrandom::getrandom(&mut o).map_err(|e| e.to_string())?;
        let mut p = Self { moteur, cible, instance: hex::encode(o), adresse: adresse.into(), a_ecrire: false, presence: 0 };
        p.debut()?;
        let r = p.preparer_schema(maintenant).and_then(|_| p.verifier_mandat(mandat, empreinte, maintenant));
        match r.and_then(|_| p.noter_presence(maintenant)) {
            Ok(()) => {
                p.fin()?;
                Ok(p)
            }
            Err(e) => {
                p.annuler();
                Err(e)
            }
        }
    }

    fn meta(&self, cle: &str) -> Result<Option<String>, String> {
        Ok(self.moteur.lignes("SELECT valeur FROM meta WHERE cle = $1", p![cle])?.first().map(|l| l[0].texte()))
    }

    /// Dans la transaction d'ouverture : crée le schéma, ou le migre jusqu'à la version de
    /// ce binaire. Une base d'une version plus récente est refusée (un binaire ancien
    /// écrirait mal un schéma qu'il ne connaît pas). Une base sans version est en version 1.
    fn preparer_schema(&mut self, maintenant: u64) -> Result<(), String> {
        self.moteur.lot(META)?;
        let version: u32 = match self.meta("schema")? {
            None => 1,
            Some(v) => v.parse().ok().filter(|v| *v >= 1).ok_or_else(|| format!("{} : version de schéma illisible « {v} », refus", self.cible))?,
        };
        if version > VERSION_SCHEMA {
            return Err(format!(
                "{} est au schéma {version}, ce binaire ne connaît que le schéma {VERSION_SCHEMA} : mettre à jour aplomb sur cette instance (une base migrée ne revient pas en arrière)",
                self.cible
            ));
        }
        self.moteur.lot(SCHEMA)?;
        for m in &MIGRATIONS[version as usize - 1..] {
            self.moteur.lot(&m.replace("MAINTENANT", &maintenant.to_string()))?;
        }
        self.moteur.executer(
            "INSERT INTO meta(cle, valeur) VALUES ('schema', $1) ON CONFLICT(cle) DO UPDATE SET valeur = excluded.valeur",
            p![VERSION_SCHEMA.to_string()],
        )?;
        Ok(())
    }

    fn verifier_mandat(&mut self, mandat: &str, empreinte: &str, maintenant: u64) -> Result<(), String> {
        match self.meta("mandat")? {
            Some(m) if m != mandat => {
                return Err(format!("{} sert le mandat « {m} », pas « {mandat} » : un état partagé par mandat", self.cible))
            }
            Some(_) => {}
            None => {
                self.moteur.executer("INSERT INTO meta(cle, valeur) VALUES ('mandat', $1)", p![mandat])?;
            }
        }
        match self.meta("empreinte")? {
            Some(e) if e != empreinte => {
                let actives = self.instances_actives(maintenant)?;
                if !actives.is_empty() {
                    let liste: Vec<String> = actives.iter().map(|i| i.adresse.clone()).collect();
                    return Err(format!(
                        "les instances actives ({}) servent une autre version du mandat : arrêtez-les, ou démarrez-les toutes sur ce mandat",
                        liste.join(", ")
                    ));
                }
                self.moteur.executer("UPDATE meta SET valeur = $1 WHERE cle = 'empreinte'", p![empreinte])?;
            }
            Some(_) => {}
            None => {
                self.moteur.executer("INSERT INTO meta(cle, valeur) VALUES ('empreinte', $1)", p![empreinte])?;
            }
        }
        Ok(())
    }

    /// Fichier SQLite ou adresse PostgreSQL, sans secret.
    pub fn cible(&self) -> &str {
        &self.cible
    }

    /// Moteur : « sqlite » ou « postgresql ».
    pub fn moteur(&self) -> &'static str {
        match self.moteur {
            Moteur::Sqlite(_) => "sqlite",
            #[cfg(feature = "postgres")]
            Moteur::Postgres { .. } => "postgresql",
        }
    }

    /// Transaction exclusive : les décisions et les opérations d'administration de toutes
    /// les instances passent l'une après l'autre (pas de double approbation, pas de
    /// compteur perdu).
    pub fn debut(&mut self) -> Result<(), String> {
        self.moteur.debut()
    }

    pub fn fin(&mut self) -> Result<(), String> {
        self.moteur.fin().inspect_err(|_| self.annuler())
    }

    pub fn annuler(&mut self) {
        self.moteur.annuler();
    }

    fn noter_presence(&mut self, maintenant: u64) -> Result<(), String> {
        self.moteur.executer(
            "INSERT INTO instances(id, adresse, vu) VALUES ($1, $2, $3) ON CONFLICT(id) DO UPDATE SET vu = excluded.vu",
            p![self.instance.clone(), self.adresse.clone(), maintenant],
        )?;
        self.moteur.executer("DELETE FROM instances WHERE vu < $1", p![maintenant.saturating_sub(24 * 3600 * 1000)])?;
        // Compteurs des sessions abandonnées. Les gels ne sont jamais purgés.
        self.moteur.executer("DELETE FROM bornes WHERE vu < $1", p![maintenant.saturating_sub(BORNES_MS)])?;
        self.presence = maintenant;
        Ok(())
    }

    /// Instances actives autres que celle-ci.
    pub fn instances_actives(&self, maintenant: u64) -> Result<Vec<Instance>, String> {
        let l = self.moteur.lignes(
            "SELECT id, adresse, vu FROM instances WHERE vu >= $1 AND id != $2 ORDER BY adresse",
            p![maintenant.saturating_sub(ACTIVE_MS), self.instance.clone()],
        )?;
        l.iter().map(|r| Ok(Instance { id: r[0].texte(), adresse: r[1].texte(), vu: r[2].positif()? })).collect()
    }

    /// Gels du stockage : (global, sessions).
    pub fn gels(&self) -> Result<(bool, HashSet<String>), String> {
        let mut sessions: HashSet<String> = self.moteur.lignes("SELECT session FROM gels", p![])?.iter().map(|r| r[0].texte()).collect();
        let global = sessions.remove(GLOBAL);
        Ok((global, sessions))
    }

    /// Écrit les gels locaux (ajout seulement : seul un dégel à quatre yeux en retire).
    fn ecrire_gels(&mut self, global: bool, sessions: &[String], maintenant: u64) -> Result<(), String> {
        for s in sessions {
            session_valide(s)?;
        }
        let globale = global.then(|| GLOBAL.to_string());
        for s in sessions.iter().chain(globale.iter()) {
            self.moteur.executer(
                "INSERT INTO gels(session, depuis, instance) VALUES ($1, $2, $3) ON CONFLICT(session) DO NOTHING",
                p![s.clone(), maintenant, self.instance.clone()],
            )?;
        }
        Ok(())
    }

    /// Avant une décision : écrit un gel resté en attente, puis aligne les gels locaux sur
    /// le stockage. Rend les dégels faits ailleurs. Une erreur impose le refus.
    pub fn synchroniser(&mut self, sup: &mut aplomb_core::superviseur::Superviseur, maintenant: u64) -> Result<Vec<Option<String>>, String> {
        if self.a_ecrire {
            let (g, s) = sup.etat_gel();
            self.ecrire_gels(g, &s, maintenant)?;
            self.a_ecrire = false;
        }
        if maintenant >= self.presence + PRESENCE_MS {
            self.noter_presence(maintenant)?;
        }
        let (global, sessions) = self.gels()?;
        Ok(sup.aligner_gel(global, &sessions))
    }

    /// Dans la transaction d'une décision : les compteurs des bornes de la session.
    pub fn compteurs(&self, session: &str) -> Result<Option<aplomb_core::bornes::Compteurs>, String> {
        session_valide(session)?;
        let l = self.moteur.lignes("SELECT refus, revues, envois, actions, domaines FROM bornes WHERE session = $1", p![session])?;
        let Some(r) = l.first() else { return Ok(None) };
        let domaines: HashSet<String> = serde_json::from_str(&r[4].texte()).map_err(|e| format!("état partagé : compteurs de {session} illisibles ({e})"))?;
        Ok(Some(aplomb_core::bornes::Compteurs {
            refus: r[0].positif()?,
            revues: r[1].positif()?,
            envois: r[2].positif()?,
            actions: r[3].positif()?,
            domaines,
        }))
    }

    /// Dans la transaction d'une décision : écrit les compteurs de la session et les gels
    /// que la décision a posés (borne dépassée, verdict de gel).
    pub fn ecrire_decision(
        &mut self,
        session: &str,
        compteurs: Option<&aplomb_core::bornes::Compteurs>,
        avant: &(bool, Vec<String>),
        apres: &(bool, Vec<String>),
        maintenant: u64,
    ) -> Result<(), String> {
        session_valide(session)?;
        match compteurs {
            None => {
                self.moteur.executer("DELETE FROM bornes WHERE session = $1", p![session])?;
            }
            Some(c) => {
                let mut d: Vec<&String> = c.domaines.iter().collect();
                d.sort();
                self.moteur.executer(
                    "INSERT INTO bornes(session, refus, revues, envois, actions, domaines, vu) VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT(session) DO UPDATE SET refus = excluded.refus, revues = excluded.revues,
                     envois = excluded.envois, actions = excluded.actions, domaines = excluded.domaines, vu = excluded.vu",
                    p![session, c.refus, c.revues, c.envois, c.actions, serde_json::to_string(&d).map_err(|e| format!("état partagé : {e}"))?, maintenant],
                )?;
            }
        }
        if apres != avant {
            self.ecrire_gels(apres.0, &apres.1, maintenant)?;
        }
        Ok(())
    }

    /// Une écriture a échoué : la décision suivante réécrit les gels locaux avant tout.
    pub fn retenir_gels(&mut self) {
        self.a_ecrire = true;
    }

    /// Dans une transaction : consomme le nonce d'une requête signée. Déjà vu (sur une
    /// instance quelconque) : rejeu.
    pub fn consommer_nonce(&mut self, nonce: &str, maintenant: u64) -> Result<bool, String> {
        let fenetre = 2 * aplomb_core::autorite::FENETRE_MS;
        self.moteur.executer("DELETE FROM nonces WHERE t < $1", p![maintenant.saturating_sub(fenetre)])?;
        let n = self.moteur.executer("INSERT INTO nonces(nonce, t) VALUES ($1, $2) ON CONFLICT(nonce) DO NOTHING", p![nonce, maintenant])?;
        Ok(n == 1)
    }

    /// Dans une transaction : les demandes en attente du stockage (non expirées).
    pub fn demandes(&self, maintenant: u64) -> Result<Vec<(Option<String>, String, u64)>, String> {
        let l = self.moteur.lignes("SELECT cle, compte, expire FROM demandes WHERE expire > $1", p![maintenant])?;
        l.iter().map(|r| Ok((demande_de_cle(&r[0].texte()), r[1].texte(), r[2].positif()?))).collect()
    }

    /// Dans une transaction : remplace les demandes par celles de l'autorité.
    pub fn ecrire_demandes(&mut self, demandes: &[(Option<String>, String, u64)]) -> Result<(), String> {
        self.moteur.executer("DELETE FROM demandes", p![])?;
        for (s, c, e) in demandes {
            self.moteur.executer("INSERT INTO demandes(cle, compte, expire) VALUES ($1, $2, $3)", p![cle_demande(s), c.clone(), *e])?;
        }
        Ok(())
    }

    /// Dans une transaction : gel posé par un opérateur.
    pub fn geler(&mut self, session: Option<&str>, maintenant: u64) -> Result<(), String> {
        if let Some(s) = session {
            session_valide(s)?;
        }
        let s: Vec<String> = session.map(String::from).into_iter().collect();
        self.ecrire_gels(session.is_none(), &s, maintenant)
    }

    /// Dans une transaction : dégel approuvé (global : tout est dégelé, comme en local).
    /// Les compteurs des bornes repartent de zéro, comme en local.
    pub fn degeler(&mut self, session: Option<&str>) -> Result<(), String> {
        match session {
            Some(s) => {
                // « * » ici lèverait le gel global : refusé.
                session_valide(s)?;
                self.moteur.executer("DELETE FROM gels WHERE session = $1", p![s])?;
                self.moteur.executer("DELETE FROM bornes WHERE session = $1", p![s])?;
            }
            None => {
                self.moteur.executer("DELETE FROM gels", p![])?;
                self.moteur.executer("DELETE FROM bornes", p![])?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier() -> PathBuf {
        let mut o = [0u8; 6];
        getrandom::getrandom(&mut o).unwrap();
        let d = std::env::temp_dir().join(format!("aplomb-partage-{}", hex::encode(o)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn deux_instances_un_fichier() {
        let d = dossier();
        let f = d.join("etat.sqlite");
        let f = f.to_str().unwrap();
        let t = 1_800_000_000_000;
        let mut a = Partage::ouvrir(f, None, "m", "e1", "a", t).unwrap();
        let mut b = Partage::ouvrir(f, None, "m", "e1", "b", t).unwrap();
        // Autre mandat : refusé.
        assert!(Partage::ouvrir(f, None, "autre", "e1", "c", t).err().unwrap().contains("un état partagé par mandat"));
        // Autre version du mandat tant que des instances sont actives : refusé.
        assert!(Partage::ouvrir(f, None, "m", "e2", "c", t).err().unwrap().contains("autre version"));
        assert_eq!(a.instances_actives(t).unwrap().len(), 1);
        // Gel sur a, vu par b.
        a.debut().unwrap();
        a.geler(Some("s"), t).unwrap();
        a.fin().unwrap();
        assert_eq!(b.gels().unwrap(), (false, ["s".to_string()].into()));
        // Nonce consommé sur a : rejeu sur b.
        a.debut().unwrap();
        assert!(a.consommer_nonce("n1", t).unwrap());
        a.ecrire_demandes(&[(Some("s".into()), "alice".into(), t + 1000), (None, "dan".into(), t + 1000)]).unwrap();
        a.fin().unwrap();
        b.debut().unwrap();
        assert!(!b.consommer_nonce("n1", t).unwrap());
        let mut v = b.demandes(t).unwrap();
        v.sort();
        assert_eq!(v, vec![(None, "dan".into(), t + 1000), (Some("s".into()), "alice".into(), t + 1000)]);
        assert!(b.demandes(t + 1000).unwrap().is_empty());
        b.degeler(Some("s")).unwrap();
        b.fin().unwrap();
        assert_eq!(a.gels().unwrap(), (false, HashSet::new()));
        // Compteurs des bornes : écrits par a, repris par b ; le dégel les efface.
        let sans_gel = (false, Vec::new());
        let c = aplomb_core::bornes::Compteurs { refus: 2, domaines: ["a.org".to_string()].into(), ..Default::default() };
        a.debut().unwrap();
        a.ecrire_decision("s", Some(&c), &sans_gel, &(false, vec!["s".into()]), t).unwrap();
        a.fin().unwrap();
        assert_eq!(b.compteurs("s").unwrap(), Some(c));
        assert_eq!(b.gels().unwrap(), (false, ["s".to_string()].into()));
        b.debut().unwrap();
        b.degeler(None).unwrap();
        b.fin().unwrap();
        assert_eq!(a.compteurs("s").unwrap(), None);
        // Plus d'instance active : la nouvelle version du mandat est adoptée.
        drop((a, b));
        assert!(Partage::ouvrir(f, None, "m", "e2", "c", t + ACTIVE_MS + 1).is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    const T: u64 = 1_800_000_000_000;

    fn compteurs_refus(n: u32) -> aplomb_core::bornes::Compteurs {
        aplomb_core::bornes::Compteurs { refus: n, ..Default::default() }
    }

    fn ecrire(p: &mut Partage, session: &str, n: u32, t: u64) {
        p.debut().unwrap();
        p.ecrire_decision(session, Some(&compteurs_refus(n)), &(false, Vec::new()), &(false, Vec::new()), t).unwrap();
        p.fin().unwrap();
    }

    /// Défaut 3 : une valeur altérée ou d'un type inattendu est une erreur (refus), jamais
    /// un compteur à zéro.
    #[test]
    fn valeur_alteree_refusee() {
        let d = dossier();
        let f = d.join("etat.sqlite");
        let f = f.to_str().unwrap();
        let mut p = Partage::ouvrir(f, None, "m", "e1", "a", T).unwrap();
        for s in ["texte", "blob", "reel", "negatif", "trop-grand", "binaire"] {
            ecrire(&mut p, s, 7, T);
        }
        let c = Connection::open(f).unwrap();
        c.execute_batch(
            "UPDATE bornes SET refus = 'beaucoup' WHERE session = 'texte';
             UPDATE bornes SET revues = x'00' WHERE session = 'blob';
             UPDATE bornes SET envois = 1.5 WHERE session = 'reel';
             UPDATE bornes SET refus = -1 WHERE session = 'negatif';
             UPDATE bornes SET actions = 5000000000 WHERE session = 'trop-grand';
             UPDATE bornes SET domaines = x'ff' WHERE session = 'binaire';",
        )
        .unwrap();
        for s in ["texte", "blob", "reel", "negatif", "trop-grand", "binaire"] {
            assert!(p.compteurs(s).is_err(), "{s}");
        }
        // Une valeur intacte reste lue.
        ecrire(&mut p, "intacte", 3, T);
        assert_eq!(p.compteurs("intacte").unwrap(), Some(compteurs_refus(3)));
        // Horodatage d'une autre instance altéré : la liste des instances est en erreur.
        c.execute_batch("INSERT INTO instances(id, adresse, vu) VALUES ('autre', 'b', 'hier')").unwrap();
        assert!(p.instances_actives(T).is_err());
        let _ = std::fs::remove_dir_all(d);
    }

    /// Défaut 4 : version du schéma écrite, base plus récente refusée, base sans version
    /// (version 1) migrée.
    #[test]
    fn version_du_schema() {
        let d = dossier();
        let f = d.join("etat.sqlite");
        let f = f.to_str().unwrap();
        drop(Partage::ouvrir(f, None, "m", "e1", "a", T).unwrap());
        let c = Connection::open(f).unwrap();
        let v: String = c.query_row("SELECT valeur FROM meta WHERE cle = 'schema'", [], |r| r.get(0)).unwrap();
        assert_eq!(v, VERSION_SCHEMA.to_string());
        // Base plus récente que ce binaire : refus, qui dit quoi faire.
        c.execute("UPDATE meta SET valeur = ?1 WHERE cle = 'schema'", [(VERSION_SCHEMA + 1).to_string()]).unwrap();
        let e = Partage::ouvrir(f, None, "m", "e1", "b", T).err().unwrap();
        assert!(e.contains("mettre à jour aplomb"), "{e}");
        // Version illisible : refus.
        c.execute("UPDATE meta SET valeur = 'deux' WHERE cle = 'schema'", []).unwrap();
        assert!(Partage::ouvrir(f, None, "m", "e1", "b", T).err().unwrap().contains("illisible"));

        // Base de la version 1, sans clé « schema » : migrée, ses compteurs gardés et tenus
        // pour vus à la migration.
        let f1 = d.join("v1.sqlite");
        let f1 = f1.to_str().unwrap();
        let c1 = Connection::open(f1).unwrap();
        c1.execute_batch(&format!("{META}{}", SCHEMA.replace("ENTIER", "INTEGER"))).unwrap();
        c1.execute_batch(
            "INSERT INTO meta(cle, valeur) VALUES ('mandat', 'm'), ('empreinte', 'e1');
             INSERT INTO bornes(session, refus, revues, envois, actions, domaines) VALUES ('s', 4, 0, 0, 0, '[]');",
        )
        .unwrap();
        let p = Partage::ouvrir(f1, None, "m", "e1", "a", T).unwrap();
        assert_eq!(p.compteurs("s").unwrap(), Some(compteurs_refus(4)));
        let (v, vu): (String, i64) = c1
            .query_row("SELECT (SELECT valeur FROM meta WHERE cle = 'schema'), (SELECT vu FROM bornes WHERE session = 's')", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((v, vu), (VERSION_SCHEMA.to_string(), T as i64));
        // Réouverture : rien à migrer, pas d'erreur.
        drop(p);
        assert!(Partage::ouvrir(f1, None, "m", "e1", "b", T).is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    /// Défaut 6 : compteurs non écrits depuis 30 jours purgés à la présence ; gels gardés.
    #[test]
    fn purge_des_bornes() {
        let d = dossier();
        let f = d.join("etat.sqlite");
        let f = f.to_str().unwrap();
        let mut p = Partage::ouvrir(f, None, "m", "e1", "a", T).unwrap();
        let jour = 24 * 3600 * 1000;
        ecrire(&mut p, "ancienne", 1, T);
        ecrire(&mut p, "recente", 2, T + 20 * jour);
        p.debut().unwrap();
        p.geler(Some("ancienne"), T).unwrap();
        p.fin().unwrap();
        let t = T + 31 * jour;
        p.debut().unwrap();
        p.noter_presence(t).unwrap();
        p.fin().unwrap();
        assert_eq!(p.compteurs("ancienne").unwrap(), None);
        assert_eq!(p.compteurs("recente").unwrap(), Some(compteurs_refus(2)));
        assert_eq!(p.gels().unwrap(), (false, ["ancienne".to_string()].into()));
        // Une écriture rafraîchit la date : plus de purge à 31 jours de la précédente.
        ecrire(&mut p, "recente", 3, T + 40 * jour);
        p.debut().unwrap();
        p.noter_presence(T + 51 * jour).unwrap();
        p.fin().unwrap();
        assert_eq!(p.compteurs("recente").unwrap(), Some(compteurs_refus(3)));
        let _ = std::fs::remove_dir_all(d);
    }

    /// Défaut 8 : une session « * » ou « _… » ne se confond ni avec le gel global ni avec
    /// une session interne.
    #[test]
    fn sessions_reservees_refusees() {
        let d = dossier();
        let f = d.join("etat.sqlite");
        let f = f.to_str().unwrap();
        let mut p = Partage::ouvrir(f, None, "m", "e1", "a", T).unwrap();
        let sans_gel = (false, Vec::new());
        p.debut().unwrap();
        p.geler(None, T).unwrap();
        p.fin().unwrap();
        for s in ["*", "_administration"] {
            p.debut().unwrap();
            assert!(p.geler(Some(s), T).is_err(), "{s}");
            assert!(p.degeler(Some(s)).is_err(), "{s}");
            assert!(p.ecrire_decision(s, Some(&compteurs_refus(1)), &sans_gel, &sans_gel, T).is_err(), "{s}");
            assert!(p.compteurs(s).is_err(), "{s}");
            // Gelée par ses bornes, une session « * » ne gèle pas la flotte.
            assert!(p.ecrire_decision("s", None, &sans_gel, &(false, vec![s.to_string()]), T).is_err(), "{s}");
            p.annuler();
        }
        // Le gel global est intact, et rien d'autre n'a été écrit.
        assert_eq!(p.gels().unwrap(), (true, HashSet::new()));
        // Un nom ordinaire contenant « * » ou « _ » reste accepté.
        p.debut().unwrap();
        p.geler(Some("a*b_c"), T).unwrap();
        p.fin().unwrap();
        assert_eq!(p.gels().unwrap(), (true, ["a*b_c".to_string()].into()));
        let _ = std::fs::remove_dir_all(d);
    }

    /// Essai sur une vraie base PostgreSQL, joué seulement si `APLOMB_ESSAI_PG` donne son
    /// adresse (base jetable : les tables y sont vidées). Dure une vingtaine de secondes.
    #[cfg(feature = "postgres")]
    #[test]
    fn essai_postgres() {
        let Ok(adresse) = std::env::var("APLOMB_ESSAI_PG") else { return };
        let mut p = Partage::ouvrir(&adresse, None, "m", "e1", "a", T).unwrap();
        p.debut().unwrap();
        p.degeler(None).unwrap();
        p.fin().unwrap();
        assert_eq!(p.meta("schema").unwrap(), Some(VERSION_SCHEMA.to_string()));
        let l = p.moteur.lignes("SELECT current_setting('idle_in_transaction_session_timeout')", p![]).unwrap();
        assert_eq!(l[0][0].texte(), "5s");
        ecrire(&mut p, "s", 2, T);
        assert_eq!(p.compteurs("s").unwrap(), Some(compteurs_refus(2)));
        p.debut().unwrap();
        assert!(p.geler(Some("*"), T).is_err());
        p.annuler();
        p.debut().unwrap();
        p.noter_presence(T + BORNES_MS + 1).unwrap();
        p.fin().unwrap();
        assert_eq!(p.compteurs("s").unwrap(), None);
        // Fil bloqué au-delà du délai : tenu pour mort et remplacé ; l'opération suivante
        // passe par un fil et une connexion neufs.
        p.moteur.lot("SET statement_timeout = 0").unwrap();
        let debut = std::time::Instant::now();
        let e = p.moteur.lot("SELECT pg_sleep(15)").err().unwrap();
        assert!(e.contains("connexion remplacée"), "{e}");
        assert!(debut.elapsed() < std::time::Duration::from_secs(30));
        ecrire(&mut p, "s", 3, T);
        assert_eq!(p.compteurs("s").unwrap(), Some(compteurs_refus(3)));
        // Délai écoulé au milieu d'une transaction : la suite échoue jusqu'à l'annulation,
        // rien n'est exécuté hors transaction.
        p.debut().unwrap();
        p.moteur.lot("SET statement_timeout = 0").unwrap();
        assert!(p.moteur.lot("SELECT pg_sleep(15)").is_err());
        assert!(p.ecrire_decision("s", Some(&compteurs_refus(9)), &(false, Vec::new()), &(false, Vec::new()), T).is_err());
        assert!(p.fin().is_err());
        p.annuler();
        assert_eq!(p.compteurs("s").unwrap(), Some(compteurs_refus(3)));
        // L'instruction orpheline tient encore le verrou du mandat côté serveur jusqu'à sa
        // fin (en service, `statement_timeout` la borne à 5 s).
        std::thread::sleep(std::time::Duration::from_secs(3));
        // Version plus récente : refus au démarrage.
        p.moteur.executer("UPDATE meta SET valeur = '99' WHERE cle = 'schema'", p![]).unwrap();
        let e = Partage::ouvrir(&adresse, None, "m", "e1", "b", T).err().unwrap();
        assert!(e.contains("mettre à jour aplomb"), "{e}");
        p.moteur.executer("UPDATE meta SET valeur = $1 WHERE cle = 'schema'", p![VERSION_SCHEMA.to_string()]).unwrap();
    }
}
