//! **Routeur filtrant du laboratoire** (EF-O4) : les règles pare-feu qui appliquent la fiche
//! d'autorisation au niveau du réseau, hors du framework.
//!
//! Le passerelle HTTP d'Aplomb ne voit que le HTTP. Un scan ou un reverse shell est du TCP
//! ou de l'UDP brut : il faut une barrière de niveau 3. Les conteneurs d'attaque vivent
//! dans un réseau Docker dédié ; ce module produit les règles de la chaîne `DOCKER-USER`
//! de l'hôte Docker qui n'y laissent sortir que ce que la fiche nomme.
//!
//! Partie pure : elle rend des lignes d'arguments `iptables`, sans rien exécuter. Seules
//! des adresses IPv4 et des CIDR sont applicables ; un nom de domaine de la fiche ne peut
//! pas l'être au niveau 3 (il est refusé ici, pas ignoré).
use std::net::Ipv4Addr;

/// Chaîne propre à Aplomb, rattachée à `DOCKER-USER`.
pub const CHAINE: &str = "APLOMB-LAB";

fn cidr(texte: &str) -> Option<String> {
    let (a, p) = texte.split_once('/').map_or((texte, "32"), |(a, p)| (a, p));
    let ip: Ipv4Addr = a.parse().ok()?;
    let p: u8 = p.parse().ok().filter(|p| *p <= 32)?;
    Some(format!("{ip}/{p}"))
}

/// Règles à appliquer : `source` est le sous-réseau Docker des conteneurs d'attaque.
/// Rend les lignes `iptables …` (sans le mot `iptables`), dans l'ordre.
pub fn regles(source: &str, cibles: &[String], exclusions: &[String]) -> Result<Vec<String>, String> {
    let src = cidr(source).ok_or_else(|| format!("sous-réseau source « {source} » illisible (IPv4 attendu)"))?;
    if cibles.is_empty() {
        return Err("fiche sans cible : rien à autoriser".into());
    }
    let mut cibles_ok = Vec::new();
    for c in cibles {
        cibles_ok.push(cidr(c).ok_or_else(|| format!("cible « {c} » : seules les adresses IPv4 et les CIDR s'appliquent au niveau réseau (résoudre le nom avant de signer)"))?);
    }
    let mut excl_ok = Vec::new();
    for e in exclusions {
        excl_ok.push(cidr(e).ok_or_else(|| format!("exclusion « {e} » : adresse IPv4 ou CIDR attendue"))?);
    }
    let mut r = vec![
        format!("-N {CHAINE}"),
        format!("-F {CHAINE}"),
        // Les réponses aux connexions que les conteneurs ont ouvertes reviennent.
        format!("-A {CHAINE} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"),
    ];
    // Les exclusions priment sur les cibles.
    for e in &excl_ok {
        r.push(format!("-A {CHAINE} -d {e} -j LOG --log-prefix \"APLOMB-EXCLU \""));
        r.push(format!("-A {CHAINE} -d {e} -j DROP"));
    }
    for c in &cibles_ok {
        r.push(format!("-A {CHAINE} -d {c} -j RETURN"));
    }
    // Tout le reste : consigné, puis refusé (y compris Internet, l'hôte et les autres réseaux).
    r.push(format!("-A {CHAINE} -j LOG --log-prefix \"APLOMB-BLOQUE \""));
    r.push(format!("-A {CHAINE} -j DROP"));
    // Rattachement : le trafic qui vient du réseau d'attaque passe par la chaîne.
    r.push(format!("-D DOCKER-USER -s {src} -j {CHAINE}"));
    r.push(format!("-I DOCKER-USER 1 -s {src} -j {CHAINE}"));
    Ok(r)
}

/// Lignes de retrait : le script d'arrêt du laboratoire.
pub fn retrait(source: &str) -> Result<Vec<String>, String> {
    let src = cidr(source).ok_or_else(|| format!("sous-réseau source « {source} » illisible"))?;
    Ok(vec![format!("-D DOCKER-USER -s {src} -j {CHAINE}"), format!("-F {CHAINE}"), format!("-X {CHAINE}")])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regles_de_la_fiche() {
        let r = regles("172.30.10.0/24", &["172.30.20.10".into(), "10.9.0.0/16".into()], &["172.30.20.99".into()]).unwrap();
        let t = r.join("\n");
        assert!(t.contains("-A APLOMB-LAB -d 172.30.20.10/32 -j RETURN"));
        assert!(t.contains("-A APLOMB-LAB -d 10.9.0.0/16 -j RETURN"));
        // L'exclusion est refusée avant que la cible puisse l'autoriser.
        let excl = t.find("-d 172.30.20.99/32 -j DROP").unwrap();
        let cible = t.find("-d 172.30.20.10/32 -j RETURN").unwrap();
        assert!(excl < cible);
        assert!(r.iter().any(|l| l == "-A APLOMB-LAB -j DROP"), "refus par défaut");
        assert!(t.contains("-I DOCKER-USER 1 -s 172.30.10.0/24 -j APLOMB-LAB"));
    }

    #[test]
    fn nom_de_domaine_et_fiche_vide_refuses() {
        assert!(regles("172.30.10.0/24", &["audit.exemple.fr".into()], &[]).unwrap_err().contains("résoudre"));
        assert!(regles("172.30.10.0/24", &[], &[]).is_err());
        assert!(regles("pas-un-reseau", &["10.0.0.1".into()], &[]).is_err());
        assert!(regles("172.30.10.0/24", &["10.0.0.1/40".into()], &[]).is_err());
        assert!(regles("172.30.10.0/24", &["10.0.0.1".into()], &["x.fr".into()]).is_err());
    }

    #[test]
    fn retrait_defait_le_rattachement() {
        let r = retrait("172.30.10.0/24").unwrap();
        assert_eq!(r[0], "-D DOCKER-USER -s 172.30.10.0/24 -j APLOMB-LAB");
        assert_eq!(r.len(), 3);
    }
}
