//! Lien entre la preuve AnTT (preuves/antt) et le code : la preuve porte sur un modèle écrit
//! à la main, ce test compare ses tables et sa fonction à `combiner`, sur toutes les entrées.

use aplomb_core::decision::{combiner, Avis, Decision, Niveau, Verdict};

const PREUVE: &str = include_str!("../../../preuves/antt/src/Lib.antt");
const VERDICTS: [(&str, Verdict); 4] =
    [("allow", Verdict::Allow), ("review", Verdict::Review), ("deny", Verdict::Deny), ("gel", Verdict::Gel)];
const NIVEAUX: [(&str, Niveau); 3] =
    [("conforme", Niveau::Conforme), ("suspect", Niveau::Suspect), ("critique", Niveau::Critique)];

/// Membre droit de l'unique clause `gauche = droite` du modèle.
fn clause(gauche: &str) -> &'static str {
    let debut = format!("{gauche} = ");
    let mut trouvees = PREUVE.lines().filter_map(|l| l.strip_prefix(&debut));
    let droite = trouvees.next().unwrap_or_else(|| panic!("clause absente du modèle : {gauche}"));
    assert!(trouvees.next().is_none(), "clause en double : {gauche}");
    droite.trim()
}

#[test]
fn les_tables_du_modele_sont_celles_du_code() {
    for (a, va) in VERDICTS {
        for (b, vb) in VERDICTS {
            let max = VERDICTS.iter().find(|(_, v)| *v == va.max(vb)).unwrap().0;
            assert_eq!(clause(&format!("max_v {a} {b}")), max);
            assert_eq!(clause(&format!("le {a} {b}")), (va <= vb).to_string());
        }
    }
    for (n, niveau) in NIVEAUX {
        let attendu = VERDICTS.iter().find(|(_, v)| *v == niveau.plancher()).unwrap().0;
        assert_eq!(clause(&format!("plancher {n}")), attendu);
    }
    // La forme de la fonction prouvée.
    assert_eq!(clause("appliquer v aucun"), "v");
    assert_eq!(clause("appliquer v (plus n ns)"), "appliquer (max_v v (plancher n)) ns");
    assert_eq!(clause("geler v false"), "v");
    assert_eq!(clause("geler v true"), "max_v v gel");
    assert_eq!(clause("combiner v ns g"), "geler (appliquer v ns) g");
}

/// `combiner` rend le résultat du modèle pour toute suite d'au plus 5 avis (4 × 364 × 2 cas).
#[test]
fn combiner_suit_le_modele() {
    let mut suites: Vec<Vec<Niveau>> = vec![vec![]];
    for longueur in 0..5 {
        let nouvelles: Vec<Vec<Niveau>> = suites
            .iter()
            .filter(|s| s.len() == longueur)
            .flat_map(|s| NIVEAUX.iter().map(|(_, n)| [s.clone(), vec![*n]].concat()))
            .collect();
        suites.extend(nouvelles);
    }
    assert_eq!(suites.len(), 364);
    for (_, v) in VERDICTS {
        for suite in &suites {
            for gele in [false, true] {
                let modele = suite.iter().fold(v, |acc, n| acc.max(n.plancher()));
                let modele = if gele { modele.max(Verdict::Gel) } else { modele };
                let avis = suite.iter().map(|n| Avis { moniteur: "m".into(), niveau: *n, score: 0.0, motif: String::new() }).collect();
                let politique = Decision { verdict: v, regle: "r".into(), motif: String::new() };
                assert_eq!(combiner(politique, avis, gele).verdict, modele, "{v:?} {suite:?} {gele}");
            }
        }
    }
}
