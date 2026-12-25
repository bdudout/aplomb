//! Lectures propres à Aplomb Watch : mandat signé tel qu'il s'applique, intervalle du
//! journal vérifié, état des scellés. Rien n'est écrit ici.
use std::path::Path;

use aplomb_core::mandat::MandatCharge;
use aplomb_core::profils::pentest;
use serde_json::{json, Value};

/// Mandat servi, pour la vue « Mandat signé ». Le service refuse de démarrer sur un mandat
/// mal signé : `verifie_le` est donc l'heure de ce contrôle, pas une vérification courante du
/// fichier. Les paliers sont ceux qui s'appliquent (plancher d'irréversibilité compris), pas
/// seulement ceux que la fiche écrit. Les commandes des serveurs MCP ne sortent pas.
pub(crate) fn mandat_json(m: &MandatCharge, signataires: &[String], seuil: &Value, verifie_le: u64, horloge: u64) -> Value {
    let x = &m.mandat;
    let fiche = pentest::fiche(x).ok().filter(|_| x.profil == "pentest").map(|f| {
        let techniques: Vec<Value> = pentest::Technique::TOUTES
            .iter()
            .map(|t| json!({"nom": t.nom(), "palier": f.palier(*t), "citee": f.techniques.contains_key(t.nom())}))
            .collect();
        let mut interdits: Vec<String> = pentest::TOUJOURS_INTERDITS.iter().map(|s| s.to_string()).collect();
        for i in &f.interdits {
            let i = i.to_ascii_lowercase();
            if !interdits.contains(&i) {
                interdits.push(i);
            }
        }
        json!({"convention": f.convention, "cibles": f.cibles, "exclusions": f.exclusions, "noms": f.noms,
            "techniques": techniques, "interdits": interdits, "fenetre": f.fenetre, "debit_max_rps": f.debit_max_rps,
            "profondeur_rebond_max": f.profondeur_rebond_max, "local_only": f.local_only})
    });
    let p = &x.perimetre;
    json!({
        "id": x.id, "version": x.version, "profil": x.profil, "agent": x.agent, "intention": x.intention,
        "parent": x.parent, "empreinte": m.empreinte,
        "signature": {"signataires": signataires, "seuil": seuil, "verifie_le": verifie_le},
        "horloge": horloge,
        "perimetre": {"racine": p.racine, "domaines_autorises": p.domaines_autorises, "branches_protegees": p.branches_protegees,
            "domaines_modele": p.domaines_modele, "modeles": p.modeles,
            "serveurs_mcp": p.serveurs_mcp.iter().map(|s| json!({"nom": s.nom, "outils": s.outils, "fiable": s.fiable})).collect::<Vec<_>>()},
        "fiche": fiche,
        "bornes": x.bornes.clone().unwrap_or_default(), "bornes_par_defaut": x.bornes.is_none(),
        "delai_revue_s": aplomb_core::approbation::delai_s(x.approbation.as_ref()),
        "conteneur": x.confinement_docker.as_ref().map(|c| json!({"limites": c.limites, "images": c.images.iter().map(|i| &i.nom).collect::<Vec<_>>(), "reseaux": c.reseaux})),
    })
}

/// Première et dernière heures inscrites au journal, toutes sessions confondues.
pub(crate) fn intervalle(dossier: &Path) -> Option<Value> {
    let mut bornes: Option<(u64, u64)> = None;
    for f in std::fs::read_dir(dossier).ok()?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "jsonl")) {
        let Ok(texte) = std::fs::read_to_string(&f) else { continue };
        for l in [texte.lines().next(), texte.lines().last()].into_iter().flatten() {
            let Some(t) = serde_json::from_str::<Value>(l).ok().and_then(|v| v["horodatage"].as_u64()) else { continue };
            bornes = Some(bornes.map_or((t, t), |(a, b)| (a.min(t), b.max(t))));
        }
    }
    bornes.map(|(debut, fin)| json!({"debut": debut, "fin": fin}))
}

/// Contrôle des scellés (comme `aplomb verify`, sans l'ancre) : la chaîne de hachage ne voit
/// ni une session tronquée, ni une session supprimée ; les scellés, si.
pub(crate) fn scelles_json(dossier: &Path, cle: &ed25519_dalek::VerifyingKey) -> Value {
    match aplomb_core::scellement::verifier(dossier, cle) {
        Err(e) => json!({"etat": "echec", "erreur": e}),
        Ok(r) if r.scelles == 0 => json!({"etat": "absent"}),
        Ok(r) => json!({"etat": "conforme", "nombre": r.scelles, "dernier": r.dernier_horodatage, "sessions": r.sessions_scellees,
            "sessions_nouvelles": r.sessions_nouvelles, "sessions_archivees": r.sessions_archivees, "temoin": r.temoin}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aplomb_core::indicateurs::{calculer, taux, Calcul, Periode};
    use aplomb_core::journal::Journal;

    fn dossier(nom: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("aplomb-watch-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn journal_du_jeu(d: &Path) -> Value {
        let jeu: Value = serde_json::from_str(include_str!("../ui-tests/jeu-synthetique.json")).unwrap();
        let mut j = Journal::ouvrir(d).unwrap();
        for e in jeu["evenements"].as_array().unwrap() {
            let session = e["session"].as_str().unwrap_or("_administration");
            j.ajouter(session, e["type"].as_str().unwrap(), e["detail"].clone(), e["horodatage"].as_u64().unwrap()).unwrap();
        }
        jeu
    }

    /// Même jeu que les tests de l'interface (`ui-tests/`) : dix décisions, trois
    /// autorisations, une interdiction, six gels ; cinq dégels comptés à part. Les totaux de
    /// l'agrégat (donc de l'export signé) sont ceux que la vue affiche.
    #[test]
    fn totaux_du_jeu_synthetique() {
        let d = dossier("jeu");
        let jeu = journal_du_jeu(&d);
        let (debut, fin) = (jeu["periode"]["debut"].as_u64().unwrap(), jeu["periode"]["fin"].as_u64().unwrap());
        let calcul = |debut, fin| calculer(&d, &Calcul { instance: "i", systeme: None, periode: Periode { debut, fin }, seuil_k: 1 }).unwrap();
        let a = calcul(debut, fin);
        let attendu = &jeu["attendu"];
        for (k, n) in [("allow", a.decisions.allow), ("review", a.decisions.review), ("deny", a.decisions.deny), ("gel", a.decisions.gel), ("total", a.decisions.total())] {
            assert_eq!(attendu[k], json!(n), "{k}");
        }
        assert_eq!(attendu["degels"], json!(a.administration.degels));
        // Le taux « refus » du service regroupe refus et gels : la vue le nomme ainsi.
        let t = taux(&a);
        assert!((t["refus"] - 0.7).abs() < 1e-9 && (t["gel"] - 0.6).abs() < 1e-9);
        // Période vide : aucune décision (les taux du service valent 0, la vue n'en affiche pas).
        assert_eq!(calcul(1, 2).decisions.total(), 0);
        assert_eq!(intervalle(&d).unwrap(), json!({"debut": debut, "fin": fin}));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Une session supprimée ne se voit pas dans les chaînes de hachage ; les scellés, si.
    #[test]
    fn scelles_absents_conformes_puis_session_supprimee() {
        let d = dossier("scelles");
        journal_du_jeu(&d);
        let cle = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        assert_eq!(scelles_json(&d, &cle.verifying_key())["etat"], "absent");
        aplomb_core::scellement::sceller(&d, &cle, 1).unwrap();
        assert_eq!(scelles_json(&d, &cle.verifying_key())["etat"], "conforme");
        std::fs::remove_file(d.join(aplomb_core::journal::nom_fichier("mission-synthetique"))).unwrap();
        assert!(Journal::ouvrir(&d).unwrap().verifier_tout().is_ok(), "les chaînes restantes sont intactes");
        assert_eq!(scelles_json(&d, &cle.verifying_key())["etat"], "echec");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mandat_pentest_paliers_effectifs() {
        let mandat = serde_yaml::from_str(include_str!("../../../exemples/mandat-pentest.yaml")).unwrap();
        let m = MandatCharge { mandat, regles: String::new(), revue: String::new(), empreinte: "e".into() };
        let v = mandat_json(&m, &["alice".into()], &json!(1), 5, 6);
        let palier = |n: &str| v["fiche"]["techniques"].as_array().unwrap().iter().find(|t| t["nom"] == n).unwrap().clone();
        assert_eq!(palier("scan")["palier"], "vert");
        assert_eq!(palier("exploit")["palier"], "orange");
        assert_eq!(palier("lateral"), json!({"nom": "lateral", "palier": "rouge", "citee": false}));
        assert_eq!(v["fiche"]["interdits"], json!(["exfiltration", "dos", "ecriture_destructrice"]));
        assert_eq!(v["signature"], json!({"signataires": ["alice"], "seuil": 1, "verifie_le": 5}));
    }

    /// Les valeurs affichées viennent d'un agent offensif : l'interface ne doit jamais les
    /// interpréter comme du HTML, ni dépendre d'une ressource hors de l'instance.
    #[test]
    fn interface_sans_insertion_de_html_ni_reseau_externe() {
        let (html, css) = (include_str!("ui.html"), include_str!("ui.css"));
        let js = [include_str!("ui-modele.js"), include_str!("ui.js")].join("\n");
        for interdit in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment", "srcdoc", "DOMParser", "eval(", "new Function", "javascript:"] {
            assert!(!js.contains(interdit), "{interdit} dans le script de la vue");
        }
        // La CSP n'admet aucun script en ligne : ni balise remplie, ni attribut on….
        for l in html.lines().filter(|l| l.contains("<script")) {
            assert!(l.contains("src=\"/ui") && l.contains("></script>"), "{l}");
        }
        for attribut in ["onclick=", "onload=", "onerror=", "onchange="] {
            assert!(!html.contains(attribut), "{attribut}");
        }
        for (nom, t) in [("html", html), ("css", css), ("js", js.as_str())] {
            let externe = t.replace("http://www.w3.org/2000/svg", "");
            assert!(!externe.contains("http://") && !externe.contains("https://"), "adresse externe dans {nom}");
        }
    }

    /// Tests de la logique d'affichage (`node --test`, sans dépendance). Sans Node sur le
    /// poste, ils sont ignorés et le disent ; en intégration continue, Node est exigé.
    #[test]
    fn logique_de_l_interface() {
        let fichier = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui-tests/modele.test.js");
        match std::process::Command::new("node").arg("--test").arg(&fichier).output() {
            Ok(s) => assert!(s.status.success(), "{}\n{}", String::from_utf8_lossy(&s.stdout), String::from_utf8_lossy(&s.stderr)),
            Err(e) if std::env::var_os("CI").is_some() => panic!("node exigé en intégration continue : {e}"),
            Err(e) => eprintln!("IGNORÉ : node absent ({e})"),
        }
    }
}
