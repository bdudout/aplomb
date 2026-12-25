// Logique d'affichage d'Aplomb Watch : `node --test crates/aplomb/ui-tests/` (sans dépendance).
// Lancés aussi par `cargo test` (crates/aplomb/src/watch.rs), sur le même jeu synthétique.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const M = require("../src/ui-modele.js");
const jeu = require("./jeu-synthetique.json");

const T = jeu.periode.debut;
const decision = (o = {}) => ({ type: "decision", horodatage: T, session: "s", seq: 1, detail: { outil: "Bash", verdict: "allow", regle: "r", ...o } });
const liste = M.fusionner([], jeu.evenements).liste;

test("jeu synthétique : dix décisions, dégels à part", () => {
  const c = M.compter(liste);
  for (const k of ["allow", "review", "deny", "gel", "total", "degels"]) assert.equal(c[k], jeu.attendu[k], k);
  assert.equal(c.demandes, 9);
  assert.equal(c.sansIdentifiant, 1);
  // Vue par défaut : décisions seules ; « Administration » ajoute les cinq dégels, sans changer les totaux.
  assert.equal(M.filtrer(liste).length, 10);
  assert.equal(M.filtrer(liste, { types: ["administration"] }).length, 15);
  for (const [v, n] of [["allow", 3], ["review", 0], ["deny", 1], ["gel", 6]]) assert.equal(M.filtrer(liste, { verdict: v }).length, n, v);
  assert.equal(M.filtrer(liste, { recherche: "cible-exclue" }).length, 1);
});

test("refus strict, gel et « refus ou gel » séparés", () => {
  const p = M.parts(M.compter(liste));
  assert.equal(p.refus, 0.1);
  assert.equal(p.gel, 0.6);
  assert.deepEqual(p.refusOuGel, { n: 7, part: 0.7, refus: 1, gels: 6 });
  assert.equal(p.lignes.reduce((s, l) => s + l.n, 0), p.total);
});

test("période vide : parts indéfinies, jamais 0 %", () => {
  const p = M.parts({ allow: 0, review: 0, deny: 0, gel: 0 });
  assert.equal(p.vide, true);
  for (const l of p.lignes) assert.equal(l.part, null);
  assert.equal(M.pourcent(p.refus), "—");
  assert.equal(M.nombre(undefined), "—");
  assert.equal(M.nombre(0), "0");
});

test("validation en attente, puis réponse et exécution reliées par l'identifiant", () => {
  const e = decision({ verdict: "review", appel: "a" });
  assert.equal(M.compter([e]).review, 1);
  assert.equal(M.application(e, [e]).etat, "non-confirmee");
  const refusee = { type: "observation", horodatage: T + 1, session: "s", seq: 2, detail: { appel: "a", revue: "refusée", par: "bob" } };
  const r = M.application(e, [e, refusee]);
  assert.equal(r.etat, "non-confirmee", "une revue refusée n'est pas une exécution");
  assert.equal(r.reponse, refusee);
  assert.equal(M.famille(refusee), "reponse");
  assert.equal(M.compter([e, refusee]).total, 1, "la réponse humaine n'est pas une seconde décision");
  assert.equal(M.application(e, [e, { ...refusee, seq: 3, detail: { appel: "a", statut: "ok" } }]).etat, "rapportee");
  // Même identifiant dans une autre session : pas de lien.
  assert.equal(M.application(e, [{ ...refusee, session: "autre", detail: { appel: "a" } }]).etat, "non-confirmee");
  assert.equal(M.application(decision(), [e]).etat, "non-relie");
});

test("identités d'un dégel", () => {
  const etat = (d) => M.identites(d).etat;
  assert.equal(etat({ demandeur: "alice", approbateur: "bob", quatre_yeux: true }), "distincts");
  assert.equal(etat({ demandeur: "alice", approbateur: "alice", quatre_yeux: false }), "seul");
  assert.equal(etat({ demandeur: "alice", approbateur: "alice", quatre_yeux: true }), "incoherent");
  assert.equal(etat({ demandeur: "alice", approbateur: "sso:Alice@exemple.test", quatre_yeux: true }), "proches");
  assert.equal(etat({ demandeur: "alice" }), "absent");
  assert.deepEqual(liste.filter((e) => e.type === "administration").map((e) => etat(e.detail)), ["seul", "seul", "distincts", "distincts", "distincts"]);
});

test("journal : aucun état « vérifié » sans réponse du service", () => {
  const etat = (c) => M.verification(c).etat;
  assert.equal(etat(null), "non-verifie");
  assert.equal(etat({ enCours: true }), "en-cours");
  assert.equal(etat({ indisponible: true }), "indisponible");
  assert.equal(etat({}), "indisponible");
  assert.equal(etat({ intact: false, fichier: "f", erreur: "e" }), "echec");
  assert.equal(etat({ intact: true, entrees: 3, scelles: { etat: "echec" } }), "echec");
  assert.equal(etat({ intact: true, entrees: 0 }), "vide");
  assert.equal(etat({ intact: true, entrees: 3, scelles: { etat: "conforme" } }), "verifie");
});

test("télémétrie interrompue ou absente", () => {
  const l = (o) => M.liaison({ flux: true, contact: T, depuis: null, maintenant: T + 1000, ...o }).etat;
  assert.equal(l({}), "directe");
  assert.equal(l({ flux: false }), "interrompue");
  assert.equal(l({ maintenant: T + 600000 }), "interrompue");
  assert.equal(l({ contact: 0 }), "attente");
  const p = (o) => M.etatPoint({ mode: "filtrage", decisions: 0, dernier: null, ...o }).etat;
  assert.equal(p({}), "inconnu");
  assert.equal(p({ dernier: T }), "inconnu", "un signal sans décision ne prouve pas un contrôle");
  assert.equal(p({ dernier: T, decisions: 1 }), "effectif");
  assert.equal(p({ mode: "journalisation", dernier: T, decisions: 1 }), "observation");
});

test("fusion : sans doublon, récent d'abord, borne respectée", () => {
  const { liste: l, ajoutes } = M.fusionner(liste, jeu.evenements);
  assert.equal(ajoutes, 0);
  assert.equal(l.length, 15);
  assert.ok(liste.every((e, i) => !i || liste[i - 1].horodatage >= e.horodatage));
  // À heure égale, le dernier arrivé est en tête, que les événements viennent ensemble ou non.
  const a = decision(), b = { ...a, seq: 2 }, c = { ...a, seq: 3 };
  assert.deepEqual(M.fusionner(M.fusionner([], [a, b]).liste, [c]).liste.map((e) => e.seq), [3, 2, 1]);
  assert.equal(M.fusionner([], jeu.evenements, 4).liste.length, 4);
  assert.equal(M.fusionner([], [{ type: "revue", horodatage: T, detail: {} }]).ajoutes, 0);
});

test("regroupement : observations identiques et voisines, jamais les décisions", () => {
  const obs = (seq, ressource) => ({ type: "observation", horodatage: T + seq, session: "s", seq, detail: { outil: "Modele", verbe: "modele", ressource } });
  const g = M.regrouper([obs(5, "/a"), obs(4, "/a"), decision(), obs(3, "/a"), obs(2, "/b"), decision(), decision()]);
  assert.deepEqual(g.map((x) => x.evenements.length), [2, 1, 1, 1, 1, 1]);
  assert.deepEqual([g[0].debut, g[0].fin], [T + 4, T + 5]);
});

test("fenêtre d'autorisation comparée à l'heure du service", () => {
  const f = { debut: "2026-10-27T07:00:00Z", fin: "2026-10-27T19:00:00Z" }, a = (h) => M.fenetre(f, Date.parse(h)).etat;
  assert.equal(a("2026-10-27T06:59:59Z"), "a-venir");
  assert.equal(a("2026-10-27T12:00:00Z"), "ouverte");
  assert.equal(a("2026-10-27T19:00:01Z"), "close");
  assert.equal(M.fenetre(null, T).etat, "absente");
});

test("valeurs hostiles rendues telles quelles, jamais transformées", () => {
  const h = "<img src=x onerror=alert(1)>";
  assert.equal(M.titreRegle(h), h);
  assert.ok(M.identites({ demandeur: h, approbateur: "bob" }).texte.includes(h));
  assert.equal(M.titreRegle("constructor"), "constructor");
});
