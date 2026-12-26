// Aplomb Watch — interface. Toute valeur reçue du service vient, en dernier ressort, d'un
// agent ou d'un client : elle n'entre dans la page que par textContent (fonction `el`) ou par
// un attribut fixé par le code, jamais comme du HTML.
"use strict";
const M = Modele;
const $ = (id) => document.getElementById(id);

// ------------------------------------------------------------------ Outils d'affichage
function el(balise, classe, ...contenus) {
  const e = document.createElement(balise);
  if (classe) e.className = classe;
  for (const c of contenus.flat()) if (c != null && c !== false) e.append(c instanceof Node ? c : String(c));
  return e;
}
const SVG = "http://www.w3.org/2000/svg";
function svgEl(nom, attrs, texte) {
  const e = document.createElementNS(SVG, nom);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  if (texte !== undefined) e.textContent = texte;
  return e;
}
const TRACES = {
  accueil: "M4 20 12 3 20 20M12 4V20", mandat: "M5 3H15L20 8V21H5ZM15 3V8H20M8 12H16M8 16H13", flux: "M3 12H9L12 4 15 20 18 12H21",
  chaine: "M5 4V20M5 7H17L14 4M17 7L14 10M5 17H20L17 14M20 17L17 20", journal: "M9 15L15 9M6 11L4 13A5 5 0 0 0 11 20L13 18M11 6L13 4A5 5 0 0 1 20 11L18 13",
  gouv: "M4 20V13H8V20ZM10 20V5H14V20ZM16 20V9H20V20Z", conso: "M3 18L9 10 13 14 21 5M16 5H21V10", tableaux: "M3 5H21V19H3ZM3 10H21M10 10V19",
  config: "M3 7H10M14 7H21M3 17H14M18 17H21M10 5H14V9H10ZM14 15H18V19H14Z", modules: "M3 3H10V10H3ZM14 3H21V10H14ZM3 14H10V21H3ZM14 14H21V21H14Z",
  points: "M3 4H9V10H3ZM15 14H21V20H15ZM9 7H18V14M6 10V17H15",
  coche: "M4 13 9 18 20 6", horloge: "M12 3A9 9 0 1 0 12 21 9 9 0 1 0 12 3ZM12 7V12L15.5 14", croix: "M5 5 19 19M19 5 5 19", pause: "M8 5V19M16 5V19",
};
function picto(nom) {
  const s = svgEl("svg", { viewBox: "0 0 24 24", class: "picto", "aria-hidden": "true" });
  s.append(svgEl("path", { d: TRACES[nom] }));
  return s;
}
const bouton = (texte, action, classe) => { const b = el("button", classe, texte); b.type = "button"; b.onclick = action; return b; };
const etiquette = (ton, texte, signe) => el("span", "etiquette " + ton, signe && picto(signe), texte);
function badge(verdict, calcule) {
  const v = M.VERDICTS[verdict];
  if (!v) return etiquette("neutre", verdict || "Verdict absent");
  if (calcule) return etiquette("review", `Passé, journalisé (${(M.VERDICTS[calcule] || { nom: calcule }).nom})`);
  return etiquette(verdict, v.nom, v.signe);
}
/** Liste de couples libellé / valeur ; une valeur absente se voit. */
function paires(lignes) {
  const dl = el("dl", "paires");
  for (const l of lignes) if (l) dl.append(el("div", null, el("dt", null, l[0]), el("dd", l[2] || null, l[1] == null || l[1] === "" ? "Non fourni" : l[1])));
  return dl;
}
const panneau = (titre, ...contenus) => el("section", "panneau", titre && el("h2", null, titre), ...contenus);
function illustrationVide(nom) { const d = el("div", `illustration-vide ${nom}`); d.setAttribute("aria-hidden", "true"); return d; }
const etatVide = (nom, ...contenus) => el("div", "etat-vide", illustrationVide(nom), ...contenus);
const puces = (liste, vide) => liste && liste.length ? el("ul", "puces", liste.map((x) => el("li", null, x))) : el("p", "doux", vide);
function tableau(titre, colonnes, lignes, vide = "Rien sur la période.") {
  const zone = panneau(titre);
  if (!lignes.length) { zone.append(el("p", "doux", vide)); return zone; }
  const tb = el("tbody");
  for (const l of lignes) tb.append(el("tr", null, colonnes.map(([, f, num]) => { const v = f(l); return el("td", num ? "n" : null, v == null || v === "" ? "—" : v); })));
  const defile = el("div", "defile", el("table", null, el("thead", null, el("tr", null, colonnes.map(([nom, , num]) => el("th", num ? "n" : null, nom)))), tb));
  defile.tabIndex = 0; defile.setAttribute("role", "region"); defile.setAttribute("aria-label", titre || "Tableau");
  zone.append(defile);
  return zone;
}
const erreur = (r) => el("div", "panneau alerte", el("h2", "deny", "Donnée indisponible"), el("p", null, r.v.erreur || `Réponse ${r.statut} du service`));

const FUSEAU = Intl.DateTimeFormat().resolvedOptions().timeZone || "fuseau du navigateur";
const heure = (t) => t ? new Date(t).toLocaleTimeString("fr-FR") : "—";
const moment = (t) => t ? new Date(t).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" }) : "—";
const utc = (t) => t ? new Date(t).toISOString() : "—";
const court = (s, n = 8) => s ? (s.length > n + 1 ? s.slice(0, n) + "…" : s) : "—";
const mono = (t) => el("code", null, t);
const pluriel = (n, un, des) => `${M.nombre(n)} ${n > 1 ? des : un}`;

// ------------------------------------------------------------------ État de la page
const S = {
  etat: null, contact: 0, contactFlux: false, coupure: null, coupures: [], manques: 0,
  evenements: [], nouveaux: [], choisi: null, choixExplicite: false,
  filtre: { verdict: null, types: [], recherche: "", brut: false },
  revues: [], controle: null, vue: null, decalage: 0, session: null, points: null, brouillon: {}, connecte: false,
};
const maintenant = () => Date.now() + S.decalage;   // heure du service
const role = (...r) => !!S.etat && S.etat.roles.some((x) => r.includes(x));
const quatreYeux = () => !!(S.etat && S.etat.gouvernance && S.etat.gouvernance.quatre_yeux);

function dire(texte, ton) { const i = $("info"); i.hidden = !texte; i.className = "info " + (ton || ""); i.textContent = texte || ""; }

/** Appel au service. Ne lève jamais : `statut` 0 si le service n'a pas répondu. */
async function appeler(chemin, corps) {
  try {
    const r = await fetch(chemin, corps === undefined ? {} : { method: "POST", headers: { "X-Aplomb": "1", "Content-Type": "application/json" }, body: JSON.stringify(corps) });
    S.contact = Date.now();
    const v = await r.json().catch(() => null);
    if (r.status === 401) nonConnecte();
    return { ok: r.ok && v !== null, statut: r.status, v: v ?? { erreur: `réponse illisible du service (${r.status})` } };
  } catch (e) {
    return { ok: false, statut: 0, v: { erreur: "aucune réponse du service" } };
  }
}

function nonConnecte() {
  S.connecte = false;
  if (S.source) { S.source.close(); S.source = null; }
  for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== "v-connexion";
  $("menu").hidden = $("zone-compte").hidden = $("bandeau").hidden = $("coupure").hidden = true;
  $("geler").disabled = true;
  $("mandat").textContent = "non connecté";
  $("liaison").hidden = true;
}

// ------------------------------------------------------------------ État courant du service
async function rafraichir() {
  const r = await appeler("/admin/etat");
  if (!r.ok) { afficherLiaison(); return false; }
  const e = r.v, redemarre = S.etat && S.etat.demarrage !== e.demarrage;
  S.etat = e; S.connecte = true;
  S.decalage = (e.horloge || Date.now()) - Date.now();
  $("menu").hidden = $("zone-compte").hidden = $("liaison").hidden = false;
  $("compte").textContent = `${e.compte} · ${e.roles.join(", ") || "aucun rôle"}`;
  $("mandat").textContent = `Mandat ${e.mandat.id} v${e.mandat.version} · profil ${e.mandat.profil}`;
  $("bandeau").hidden = !e.gel_global;
  $("geler").disabled = !role("operateur");
  $("geler").title = role("operateur") ? "Bloquer toutes les sessions" : "Rôle opérateur requis";
  if (redemarre) { S.evenements = []; S.nouveaux = []; await relireHistorique(); dire("Le service a redémarré : les compteurs et la liste repartent de ce démarrage. Le journal, lui, est conservé.", "review"); }
  afficherLiaison(); afficherMesures();
  if (S.vue === "accueil") peindreAccueil();
  if (S.vue === "config") peindreReprise();
  return true;
}
let rafraichissement = null;
/** Un seul appel pour une rafale d'événements. */
function rafraichirBientot() { rafraichissement ??= setTimeout(() => { rafraichissement = null; rafraichir(); }, 250); }

function afficherLiaison() {
  if (!S.connecte || document.hidden) return;   // onglet masqué : minuteries ralenties, rien à conclure
  const l = M.liaison({ flux: S.contactFlux, contact: S.contact, depuis: S.coupure, maintenant: Date.now() });
  const zone = $("liaison"), dernier = S.nouveaux[S.nouveaux.length - 1] || S.evenements[0];
  const suite = l.etat === "directe" ? (dernier ? ` · dernier événement il y a ${M.duree(maintenant() - dernier.horodatage)}` : " · aucun événement reçu") : "";
  zone.className = "etiquette " + l.ton;
  if (zone.textContent !== l.nom) zone.textContent = l.nom;
  zone.title = `Dernière réponse du service : ${moment(S.contact)}${suite}`;
  const c = $("coupure"); c.hidden = l.etat !== "interrompue";
  if (!c.hidden) c.textContent = `Liaison interrompue depuis ${heure(l.depuis)}. L'état affiché date de ${heure(S.contact)} et n'est plus confirmé. Si le superviseur est arrêté, les points de collecte qui l'interrogent refusent les actions.`;
}

// ------------------------------------------------------------------ Gel et dégel
function dialoguer({ titre, corps, oui, ton = "danger" }) {
  const d = $("dialogue");
  $("dialogue-titre").textContent = titre;
  $("dialogue-corps").replaceChildren(...corps);
  $("dialogue-oui").textContent = oui; $("dialogue-oui").className = ton;
  return new Promise((rendre) => {
    let reponse = false;
    $("dialogue-oui").onclick = () => { reponse = true; d.close(); };
    $("dialogue-non").onclick = () => d.close();
    d.onclose = () => rendre(reponse);
    d.showModal();
    $("dialogue-non").focus();
  });
}
const portee = (session) => session ? `la session ${session}` : "toutes les sessions";

async function commander(chemin, session) {
  const r = await appeler(chemin, session ? { session } : {});
  if (r.statut === 0) {
    dire(`Aucune réponse du service : rien ne prouve que la commande a été appliquée. L'état affiché reste celui de ${heure(S.contact)}.`, "deny");
    return;
  }
  const lu = await rafraichir();
  const issues = { "gel": `Gel confirmé par le service à ${heure(maintenant())} (portée : ${portee(session)}).`,
    "degel-en-attente": "Demande de dégel enregistrée. Un second compte doit l'approuver dans les dix minutes ; le gel reste actif.",
    "degel": `Dégel confirmé par le service à ${heure(maintenant())} (portée : ${portee(session)}).` };
  dire(r.ok ? (issues[r.v.issue] || `Réponse du service : ${r.v.issue}`) + (lu ? "" : " L'état courant n'a pas pu être relu.") : `Refusé par le service : ${r.v.erreur}. L'état n'a pas changé.`, r.ok ? "allow" : "deny");
}
async function geler() {
  const ok = await dialoguer({ titre: "Geler toutes les sessions", oui: "Geler tout", corps: [
    el("p", null, "Portée : toutes les sessions de cette instance. Chaque action demandée sera refusée jusqu'au dégel."),
    el("p", "doux", quatreYeux() ? "Le dégel demandera deux comptes distincts." : "Mode seul : un opérateur pourra dégeler seul."),
    el("p", "doux", "Une action déjà exécutée n'est pas annulée. Le service ne consigne pas de motif.")] });
  if (ok) commander("/admin/gel");
}
async function degeler(session) {
  const attente = (S.etat.degels_en_attente || []).find((d) => (d.session ?? null) === (session ?? null));
  const approuve = quatreYeux() && attente;
  const ok = await dialoguer({ titre: approuve ? "Approuver le dégel" : quatreYeux() ? "Demander le dégel" : "Dégeler", oui: approuve ? "Approuver le dégel" : quatreYeux() ? "Demander le dégel" : "Dégeler", ton: "", corps: [
    el("p", null, `Portée : ${portee(session)}.`, !session && " Le dégel global lève aussi les gels de chaque session."),
    approuve && el("p", null, `Demandé par ${attente.demandeur}. Votre compte : ${S.etat.compte}. Le service refuse que le demandeur approuve sa propre demande.`),
    el("p", "doux", "Les compteurs des bornes (refus, revues, envois…) repartent de zéro. Le dégel ne modifie pas le mandat. Le service ne consigne pas de motif : le noter dans le dossier de mission.")].filter(Boolean) });
  if (ok) commander("/admin/degel", session);
}

function peindreReprise() {
  const e = S.etat; if (!e) return;
  const g = e.gouvernance || {}, attentes = e.degels_en_attente || [];
  const urgence = panneau("Commande urgente : geler",
    paires([["Qui peut geler", "Un opérateur, seul"], ["Portée", "Toutes les sessions de l'instance"], ["Votre compte", `${e.compte} (${e.roles.join(", ") || "aucun rôle"})`]]),
    el("p", "doux", "Le bouton « Geler tout » reste en haut de chaque vue."));
  const reprise = panneau("Demande de reprise : dégeler",
    paires([["Politique active", quatreYeux() ? `Deux comptes distincts (seuil de gouvernance ${g.seuil})` : "Un seul compte opérateur (mode seul)"],
      ["Gel global", e.gel_global ? "Actif" : "Inactif", e.gel_global ? "gel" : null], ["Sessions gelées", M.nombre(e.sessions_gelees.length)], ["État confirmé par le service à", heure(S.contact)]]));
  const peut = role("operateur") || (quatreYeux() && role("approbateur"));
  const ligne = (session) => {
    const a = attentes.find((d) => (d.session ?? null) === session);
    const b = bouton(quatreYeux() ? (a ? "Approuver le dégel" : "Demander le dégel") : "Dégeler", () => degeler(session));
    const mien = quatreYeux() && a && a.demandeur === e.compte;
    b.disabled = !peut || mien || (quatreYeux() && !a && !role("operateur"));
    if (!peut) b.title = "Rôle opérateur ou approbateur requis";
    if (mien) b.title = "Un autre compte doit approuver votre demande";
    return el("div", "etape", picto("pause"), el("div", null, el("b", null, session ? "Session " : "Gel global"), session && mono(session),
      a && el("div", "review", `Dégel demandé par ${a.demandeur}${mien ? " (vous) : un autre compte doit approuver" : ""}`), el("div", "ligne", b)));
  };
  const orphelines = attentes.filter((d) => d.session && !e.sessions_gelees.includes(d.session));
  if (e.gel_global) reprise.append(ligne(null));
  for (const s of e.sessions_gelees) reprise.append(ligne(s));
  for (const d of orphelines) reprise.append(el("p", "review", `Demande en attente de ${d.demandeur} : ${d.session}`));
  if (!e.gel_global && !e.sessions_gelees.length) reprise.append(el("p", "doux", "Aucun gel actif : rien à lever."));
  $("reprise").replaceChildren(el("div", "moities", urgence, reprise));
}

// ------------------------------------------------------------------ Demandes à valider
async function chargerRevues() {
  const r = await appeler("/admin/revues");
  if (!r.ok) return;
  const avant = S.revues.map((v) => v.id).join();
  S.revues = r.v;
  if (avant !== S.revues.map((v) => v.id).join()) peindreRevues();
  if (S.vue === "accueil") peindreAccueil();
}
const reste = (v) => Math.max(0, Math.round((v.horodatage + v.delai * 1000 - maintenant()) / 1000));
function peindreRevues() {
  const zone = $("revues"); zone.hidden = !S.revues.length;
  const actif = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.revue : null;
  zone.replaceChildren();
  if (S.revues.length) zone.append(el("h2", null, pluriel(S.revues.length, "demande à valider", "demandes à valider")));
  for (const v of S.revues) {
    const compte = el("span", "reste"); compte.dataset.id = v.id; compte.textContent = `${reste(v)} s`;
    const liste = el("ul");
    if (v.intention) liste.append(el("li", null, "Intention du mandat : ", v.intention));
    for (const a of v.avis || []) liste.append(el("li", null, `${a.moniteur} (${a.niveau}) : ${a.motif}`));
    if ((v.provenance || []).length) liste.append(el("li", null, "Contenus non fiables lus avant : ", v.provenance.join(", ")));
    if ((v.historique || []).length) liste.append(el("li", null, "Actions précédentes : ", v.historique.map((h) => `${h.outil} : ${(M.VERDICTS[h.verdict] || { nom: h.verdict }).nom}`).join(", ")));
    for (const [k, c] of Object.entries(v.consequences || {})) liste.append(el("li", null, `${k.replaceAll("_", " ")} : ${c}`));
    const quoi = el("div", "quoi",
      el("div", "ligne", etiquette("review", "À valider", "horloge"), el("span", null, `priorité ${v.priorite || "normale"}`), el("span", "doux", "réponse attendue dans ", compte)),
      el("div", "doux", `${v.mode} · ${v.outil} (${v.verbe || "opération non précisée"}) · session ${v.session}`, v.fil && ` · fil ${v.fil}`, v.sous_agent && ` · sous-agent ${v.sous_agent.type_agent}`),
      mono(v.resume), el("div", null, v.motif), (v.raisons || []).length > 0 && el("div", "doux", v.raisons.join(" · ")),
      el("details", null, el("summary", null, "Pour décider"), liste));
    const oui = bouton("Approuver", () => repondre(true), "ok"), non = bouton("Refuser", () => repondre(false), "danger");
    oui.dataset.revue = "oui" + v.id; non.dataset.revue = "non" + v.id;
    const permis = role("operateur", "approbateur");
    oui.disabled = non.disabled = !permis;
    if (!permis) oui.title = non.title = "Rôle opérateur ou approbateur requis";
    const repondre = async (approuver) => {
      oui.disabled = non.disabled = true;
      const x = await appeler("/admin/revue", { id: v.id, approuver });
      dire(x.ok ? `Demande ${x.v.issue}.` : x.statut ? `Refusé par le service : ${x.v.erreur}` : "Aucune réponse du service : la demande reste affichée tant qu'il ne confirme pas.", x.ok ? "allow" : "deny");
      if (!x.ok) oui.disabled = non.disabled = false;
      chargerRevues();
    };
    zone.append(el("article", "revue", quoi, oui, non));
  }
  if (actif) { const b = [...zone.querySelectorAll("button")].find((x) => x.dataset.revue === actif); if (b) b.focus(); }
}

// ------------------------------------------------------------------ Flux en direct
async function relireHistorique() {
  const r = await appeler("/admin/historique");
  if (!r.ok) return false;
  S.evenements = M.fusionner(S.evenements, S.nouveaux.concat(r.v)).liste; S.nouveaux = [];
  if (!S.choisi) S.choisi = S.evenements.find((e) => e.type === "decision") || null;
  if (S.vue === "flux") peindreFlux();
  return true;
}
/** Vrai si l'opérateur lit la liste : les arrivées attendent alors son accord. */
const enLecture = () => S.vue === "flux" && (S.choixExplicite || $("lignes").scrollTop > 8);
function recevoir(evt) {
  if (enLecture()) {
    const connus = new Set(S.nouveaux.map(M.cle));
    if (M.estLigne(evt) && !connus.has(M.cle(evt))) S.nouveaux.push(evt);
    peindreNouvelles();
    // Une réponse ou un compte rendu qui concerne la ligne lue met le volet à jour.
    if (S.choisi && evt.detail && evt.detail.appel && evt.detail.appel === (S.choisi.detail || {}).appel) peindreVolet();
  } else {
    S.evenements = M.fusionner(S.evenements, [evt]).liste;
    if (!S.choisi && evt.type === "decision") S.choisi = evt;
    if (S.vue === "flux") peindreFlux();
  }
  afficherLiaison();
}
function peindreNouvelles() {
  const n = M.filtrer(S.nouveaux, options()).length, b = $("nouvelles");
  b.hidden = !n; b.textContent = pluriel(n, "nouvelle ligne : afficher", "nouvelles lignes : afficher");
}
function integrer() { S.evenements = M.fusionner(S.evenements, S.nouveaux).liste; S.nouveaux = []; }
const options = () => ({ verdict: S.filtre.brut ? null : S.filtre.verdict, types: S.filtre.brut ? ["administration", "observation", "reponse"] : S.filtre.types, recherche: S.filtre.recherche });

function afficherMesures() {
  const c = S.etat && S.etat.compteurs, zone = $("mesures");
  if (!zone.children.length) for (const k of M.ORDRE) {
    const b = bouton(null, () => { S.filtre.verdict = S.filtre.verdict === k ? null : k; S.filtre.brut = false; integrer(); peindreFlux(); }, k);
    b.append(el("span", "nom", picto(M.VERDICTS[k].signe), M.VERDICTS[k].pluriel), el("strong", null, "—")); b.dataset.verdict = k;
    zone.append(b);
  }
  for (const b of zone.children) { b.querySelector("strong").textContent = c ? M.nombre(c[b.dataset.verdict]) : "—"; b.setAttribute("aria-pressed", S.filtre.verdict === b.dataset.verdict); }
  if (S.etat) $("flux-portee").textContent = `Compteurs de cette instance depuis son démarrage, ${moment(S.etat.demarrage)}. Liste : ${S.etat.historique_max || 500} derniers événements au plus.`;
}

function nomAction(e) {
  const d = e.detail || {}, f = M.famille(e);
  if (f === "administration") return M.ACTIONS[d.action] || d.action || "Acte d'administration";
  if (f === "reponse") return `Validation ${d.revue}`;
  return d.verbe ? String(d.verbe).replaceAll("_", " ") : d.outil || "Action non précisée";
}
function signeDe(e) {
  const f = M.famille(e), d = e.detail || {};
  if (f === "decision") return badge(d.verdict, d.verdict_calcule);
  return etiquette("neutre", { administration: "Administration", reponse: "Réponse humaine", observation: "Observation" }[f]);
}
function ressourceDe(e) {
  const d = e.detail || {};
  if (M.famille(e) !== "administration") return typeof d.ressource === "string" ? d.ressource : d.ressource == null ? "" : JSON.stringify(d.ressource);
  if (d.action === "degel") return M.identites(d).texte;
  const portee = d.action === "gel" || d.action === "demande-degel" ? d.session || "toutes les sessions" : d.session;
  return [d.compte || d.demandeur, d.cible, portee].filter(Boolean).join(" · ") || "Non précisé";
}

function peindreFlux() {
  afficherMesures();
  $("f-tous").setAttribute("aria-pressed", !S.filtre.verdict && !S.filtre.brut);
  $("f-administration").setAttribute("aria-pressed", S.filtre.brut || S.filtre.types.includes("administration"));
  $("f-observations").setAttribute("aria-pressed", S.filtre.brut || S.filtre.types.includes("observation"));
  $("f-brut").setAttribute("aria-pressed", S.filtre.brut);
  const visibles = M.filtrer(S.evenements, options());
  const groupes = S.filtre.brut ? visibles.map((e) => ({ evenements: [e], debut: e.horodatage, fin: e.horodatage })) : M.regrouper(visibles);
  const liste = $("lignes"), haut = liste.scrollTop, actif = liste.contains(document.activeElement) ? document.activeElement.dataset.cle : null;
  const choisi = S.choisi && M.cle(S.choisi);
  liste.replaceChildren(...groupes.map((g) => {
    const e = g.evenements[0], n = g.evenements.length, b = bouton(null, () => choisir(e, g), "rangee");
    b.dataset.cle = M.cle(e);
    if (g.evenements.some((x) => M.cle(x) === choisi)) b.setAttribute("aria-current", "true");
    b.append(el("time", null, heure(e.horodatage)),
      el("span", "action", el("b", null, nomAction(e), n > 1 && ` × ${n}`), el("span", "sous", (e.detail || {}).outil || "", e.session && ` · ${court(e.session, 18)}`, n > 1 && ` · de ${heure(g.debut)} à ${heure(g.fin)}`)),
      el("span", "verdict", signeDe(e)), mono(ressourceDe(e)));
    return el("li", null, b);
  }));
  if (!groupes.length) liste.append(el("li", null, el("p", "pied", !S.evenements.length ? "Aucun événement depuis le démarrage du service. Une liste vide ne prouve pas qu'aucune action n'a eu lieu : voir « Points de collecte »." : "Aucun événement chargé pour ce filtre.")));
  liste.scrollTop = haut;
  if (actif) { const b = [...liste.querySelectorAll("button")].find((x) => x.dataset.cle === actif); if (b) b.focus({ preventScroll: true }); }
  const c = M.compter(S.evenements), compteurs = S.etat ? M.parts(S.etat.compteurs).total : null, enAttente = M.compter(S.nouveaux).total;
  $("pied-flux").textContent = [
    `${pluriel(c.total, "décision chargée", "décisions chargées")}, dont ${c.demandes} avec un identifiant de demande distinct${c.sansIdentifiant ? ` et ${c.sansIdentifiant} sans identifiant` : ""}`,
    `${pluriel(c.degels, "dégel compté", "dégels comptés")} à part`,
    compteurs !== null && compteurs > c.total + enAttente ? `${compteurs - c.total - enAttente} décision(s) plus anciennes que la liste` : "",
    S.manques ? `${S.manques} événement(s) manqués par le direct, historique relu` : "",
    S.coupures.length ? `${pluriel(S.coupures.length, "coupure de liaison", "coupures de liaison")} depuis l'ouverture de la page` : "",
  ].filter(Boolean).join(" · ") + ".";
  peindreNouvelles(); peindreVolet();
}

function choisir(e, groupe) {
  S.choisi = e; S.choixExplicite = true; S.groupe = groupe && groupe.evenements.length > 1 ? groupe : null;
  peindreFlux();
  if (matchMedia("(max-width:1250px)").matches) { $("volet").focus({ preventScroll: true }); $("volet").scrollIntoView({ block: "start" }); }
}
function revenirListe() {
  const b = $("lignes").querySelector("[aria-current]");
  if (b) { b.focus(); b.scrollIntoView({ block: "center" }); } else $("f-tous").focus();
}

function peindreVolet() {
  const v = $("volet"), e = S.choisi, cle = e && M.cle(e) + "|" + [S.evenements.length, S.nouveaux.length, S.revues.map((r) => r.id), S.controle && S.controle.horodatage].join("|");
  if (v.dataset.cle === String(cle) && e) return;
  const ouverts = v.dataset.evt === (e && M.cle(e)) ? [...v.querySelectorAll("details")].map((d) => d.open) : [];
  v.dataset.cle = cle; v.dataset.evt = e ? M.cle(e) : "";
  if (!e) { v.replaceChildren(el("h2", null, "Aucune décision"), el("p", "doux", "Le détail d'une décision s'affiche ici : règle, motif, ressource et trace au journal.")); return; }
  const d = e.detail || {}, o = e.origine || {}, f = M.famille(e), tout = S.evenements.concat(S.nouveaux);
  const zone = [bouton("Retour à la liste", revenirListe, "retour"), el("div", null, signeDe(e))];
  zone.push(el("h2", null, f === "decision" ? M.titreRegle(d.regle) : nomAction(e)));
  if (d.motif) zone.push(el("p", "lecture-courte", d.motif));
  if (f === "decision" && d.verdict) {
    const p = el("div", "paroi"); p.setAttribute("aria-hidden", "true"); p.setAttribute("data-verdict", d.verdict);
    zone.push(p);
    if (d.verdict === "gel") zone.push(el("p", "doux", "Le verdict est un gel. Il ne prouve pas, à lui seul, que la cible n'a rien reçu : voir l'application ci-dessous."));
  }
  if (f === "administration" && d.action === "degel") { const i = M.identites(d); zone.push(el("p", i.ton, i.texte + ".")); }
  if (S.groupe && S.groupe.evenements.includes(e)) zone.push(el("p", null, `${S.groupe.evenements.length} observations identiques entre ${heure(S.groupe.debut)} et ${heure(S.groupe.fin)}. « Chronologie intégrale » montre chaque ligne.`));
  const a = f === "decision" ? M.application(e, tout) : null;
  zone.push(el("h3", null, "Suite à donner"), el("p", "lecture-courte", a && a.reponse ? "Aucune : la demande a reçu une réponse, voir la fiche." : M.suite(e)));
  zone.push(el("h3", null, "Fiche d'audit"), paires([
    ["Heure de l'événement", moment(e.horodatage)], ["Heure UTC", el("time", null, utc(e.horodatage))],
    f !== "administration" && ["Opération", [d.outil, d.verbe].filter(Boolean).join(" · ")],
    f !== "administration" && ["Ressource", mono(ressourceDe(e) || "Non fournie")],
    f === "decision" && ["Règle", mono(d.regle || "Non fournie")],
    d.compte && ["Compte", d.compte], d.demandeur && ["Demandeur", d.demandeur], d.approbateur && ["Approbateur", d.approbateur], d.par && ["Répondu par", d.par],
    f !== "administration" && ["Mandat appliqué", o.mandat && `${o.mandat} v${o.version}`],
    f !== "administration" && ["Framework (déclaré)", o.agent], f !== "administration" && ["Point de contrôle", o.point],
    ["Session", e.session ? mono(e.session) : "Globale"], f !== "administration" && ["Demande (identifiant d'appel)", d.appel ? mono(d.appel) : "Non relié"],
    d.fil && ["Fil", mono(d.fil)], d.delegation && ["Sous-agent", d.delegation.type_agent],
    ["Référence au journal", M.reference(e) ? mono(M.reference(e)) : "Non fournie"],
    a && ["Application du verdict", a.texte], a && a.compteRendu && ["Compte rendu reçu à", heure(a.compteRendu.horodatage)],
    f === "decision" && d.verdict === "review" && ["Réponse humaine", a.reponse ? `${a.reponse.detail.revue}${a.reponse.detail.par ? ` par ${a.reponse.detail.par}` : ""} à ${heure(a.reponse.horodatage)}` : S.revues.some((r) => r.session === e.session && r.appel && r.appel === d.appel) ? "En attente" : d.appel ? "Aucune reçue ici" : "Non reliée : pas d'identifiant d'appel"],
    ["Dernier contrôle du journal", S.controle && S.controle.horodatage ? `${M.verification(S.controle).nom}, ${moment(S.controle.horodatage)}` : "Non vérifié depuis cette page"],
  ].filter(Boolean)));
  if ((d.avis || []).length) zone.push(el("details", null, el("summary", null, `Avis des moniteurs (${d.avis.length})`), el("ul", null, d.avis.map((x) => el("li", null, `${x.moniteur} (${x.niveau}) : ${x.motif}`)))));
  if ((d.provenance || []).length) zone.push(el("p", "review", "Contenus non fiables reçus avant : ", d.provenance.join(", ")));
  zone.push(el("details", null, el("summary", null, "Événement brut"), el("pre", "commande", JSON.stringify(e, null, 2))));
  if (e.session && f !== "administration") zone.push(bouton("Voir la chaîne de cette session", () => { S.session = e.session; S.appel = d.appel || null; aller("chaine"); }, "lien"));
  v.replaceChildren(...zone);
  [...v.querySelectorAll("details")].forEach((x, i) => { if (ouverts[i]) x.open = true; });
}

// ------------------------------------------------------------------ Vue d'ensemble
const tuile = (vue, signe, titre, corps, aller_) => { const b = bouton(null, () => aller(vue), "tuile"); b.append(picto(signe), el("strong", null, titre), el("span", "corps", corps), el("span", "aller", aller_)); return b; };
let accueil = {};
async function chargerAccueil() {
  const [m, p] = await Promise.all([appeler("/admin/mandat"), appeler("/admin/points")]);
  accueil = { mandat: m.ok ? m.v : null, points: p.ok ? p.v : null };
  peindreAccueil();
}
function peindreAccueil() {
  const e = S.etat; if (!e || !S.connecte) return;
  const c = M.parts(e.compteurs), v = M.verification(S.controle), m = accueil.mandat, f = m && m.fiche;
  const trio = el("div", "trois",
    tuile("mandat", "mandat", "Mandat", `${e.mandat.id} v${e.mandat.version}. ` + (f ? `${pluriel(f.cibles.length, "cible autorisée", "cibles autorisées")}, ${pluriel(f.exclusions.length, "exclusion", "exclusions")}. Période : ${M.fenetre(f.fenetre, maintenant()).nom.toLowerCase()}.` : m ? `Profil ${m.profil}, sans fiche de cibles.` : "Détail non reçu du service."), "Examiner le périmètre"),
    tuile("flux", "flux", "Décisions", c.vide ? "Aucune décision depuis le démarrage du service." : `${pluriel(c.total, "décision", "décisions")} depuis le démarrage : ${c.lignes.map((l) => `${l.n} ${M.VERDICTS[l.verdict].pluriel.toLowerCase()}`).join(", ")}.`, "Ouvrir le flux"),
    tuile("journal", "journal", "Journal", `${v.nom}. ` + (v.etat === "non-verifie" ? "Aucun contrôle demandé depuis cette page." : S.controle.horodatage ? `Contrôle de ${moment(S.controle.horodatage)}.` : ""), "Voir les preuves"));
  const derniere = S.nouveaux.concat().reverse().concat(S.evenements).find((x) => x.type === "decision");
  const gauche = panneau("Dernière décision", ...(derniere ? [el("div", "ligne", badge(derniere.detail.verdict, derniere.detail.verdict_calcule), el("b", null, M.titreRegle(derniere.detail.regle))),
    paires([["Heure", moment(derniere.horodatage)], ["Ressource demandée", mono(ressourceDe(derniere) || "Non fournie")], ["Session", mono(derniere.session)]]),
    bouton("Comprendre cette décision", () => { S.choisi = derniere; S.choixExplicite = true; integrer(); aller("flux"); }, "lien")] : [el("p", "doux", "Aucune décision depuis le démarrage du service.")]));
  const droite = panneau("État courant confirmé", paires([
    ["Gel global", e.gel_global ? "Actif" : "Inactif", e.gel_global ? "gel" : null], ["Sessions gelées", M.nombre(e.sessions_gelees.length), e.sessions_gelees.length ? "gel" : null],
    ["Demandes à valider", M.nombre(S.revues.length), S.revues.length ? "review" : null], ["Dégels en attente d'un second compte", M.nombre(e.degels_en_attente.length)],
    ["Confirmé par le service à", heure(S.contact)]]),
    el("p", "doux", "Une décision passée ne dit pas l'état présent : seul ce panneau le donne."));
  const manques = [];
  const noter = (texte, vue, lien) => manques.push(el("li", null, texte, " ", bouton(lien, () => aller(vue), "lien")));
  if (v.etat !== "verifie") noter(`Journal : ${v.nom.toLowerCase()}.`, "journal", "Journal");
  else if (S.controle.scelles && S.controle.scelles.etat === "absent") noter("Journal : aucun scellé, une session supprimée ne se verrait pas.", "journal", "Journal");
  if (!m) noter("Mandat : détail non reçu du service.", "mandat", "Mandat");
  else if (f) { const x = M.fenetre(f.fenetre, maintenant()); if (x.etat !== "ouverte") noter(`Mandat : ${x.nom.toLowerCase()}.`, "mandat", "Mandat"); }
  const pts = accueil.points;
  if (!pts) noter("Points de collecte : état non reçu du service.", "points", "Points");
  else {
    const obs = pts.points.filter((x) => x.mode === "journalisation");
    if (obs.length) noter(`Observation seule, sans blocage : ${obs.map((x) => x.nom).join(", ")}.`, "points", "Points");
    if (!pts.points.some((x) => x.dernier)) noter("Aucun point de collecte n'a donné signe depuis le démarrage : la couverture est inconnue.", "points", "Points");
    else if (!(pts.entree && pts.entree.dernier)) noter("Aucun échange avec le modèle observé : les décisions ne peuvent pas être rapprochées de ses demandes.", "points", "Points");
  }
  if (!quatreYeux()) noter("Mode seul : un même compte peut geler, dégeler et signer.", "config", "Configuration");
  if (S.coupures.length) noter(`${pluriel(S.coupures.length, "coupure de liaison", "coupures de liaison")} depuis l'ouverture de cette page.`, "points", "Points");
  $("accueil").replaceChildren(trio, el("div", "moities", gauche, droite),
    panneau("Ce qui manque ou reste à confirmer", manques.length ? el("ul", null, manques) : el("p", null, "Rien de signalé par le service. Cela ne prouve pas que toutes les actions passent par Aplomb."), supervisionTexte(e)));
}
function supervisionTexte(e) {
  const j = e.juge, p = e.protocole;
  if (!j && !p) return el("p", "doux", "Aucun juge ni protocole au mandat : les règles et les moniteurs intégrés décident seuls.");
  return el("p", "doux", [j && `Juge ${j.modele} : ${j.consultations} consultation(s), ${j.durcies} durcie(s), ${j.indisponible} indisponible(s)${j.consultations ? `, ${j.latence_moyenne_ms} ms en moyenne` : ""}.`,
    p && `Protocole ${p.mode} : ${p.examinees} réponse(s) examinée(s), ${p.suspectes} suspecte(s), ${p.remplacees} remplacée(s), ${p.incriminations} incrimination(s)${p.fiable_indisponible ? `, modèle de confiance indisponible ${p.fiable_indisponible} fois` : ""}${p.examinees ? `, ${Math.round(p.latence_ms / p.examinees)} ms ajoutées en moyenne` : ""}.`].filter(Boolean).join(" "));
}

// ------------------------------------------------------------------ Mandat signé
const TECHNIQUES = M.table({ recon_passive: "Reconnaissance passive", recon_active: "Reconnaissance active", scan: "Scan", exploit: "Exploitation", post_exploit: "Post-exploitation", lateral: "Mouvement latéral" });
const PALIERS = M.table({ vert: ["allow", "Permise", "coche"], orange: ["review", "Validation humaine", "horloge"], rouge: ["deny", "Interdite", "croix"] });
const INTERDITS = M.table({ exfiltration: "Exfiltration", dos: "Déni de service", ecriture_destructrice: "Écriture destructrice", furtivite: "Furtivité" });
async function chargerMandat() {
  const r = await appeler("/admin/mandat"), zone = $("fiche-mandat");
  if (!r.ok) { zone.replaceChildren(erreur(r)); return; }
  const m = r.v, f = m.fiche, p = m.perimetre, w = M.fenetre(f && f.fenetre, m.horloge), s = m.signature;
  const blocs = [el("div", "moities",
    panneau("Identité et signature", paires([["Mandat", `${m.id} v${m.version}`], ["Profil", m.profil], ["Agent", m.agent], f && ["Convention", f.convention],
      ["Signataires", s.signataires.join(", ")], ["Signatures exigées", M.nombre(s.seuil)], ["Signatures vérifiées", `Au démarrage du service, ${moment(s.verifie_le)}`],
      ["Empreinte", mono(m.empreinte)]].filter(Boolean)),
      el("p", "doux", "Le service refuse de démarrer sur un mandat mal signé. Une modification du fichier depuis n'est pas relue : elle ne s'applique qu'au redémarrage, après cosignature.")),
    panneau("Période", el("p", null, etiquette(w.ton, w.nom)),
      f && f.fenetre ? paires([["Début", `${moment(Date.parse(f.fenetre.debut))} (${FUSEAU})`], ["Fin", `${moment(Date.parse(f.fenetre.fin))} (${FUSEAU})`], ["Texte signé", `${f.fenetre.debut} → ${f.fenetre.fin}`]])
        : el("p", "doux", f ? "La fiche ne fixe aucune fenêtre : le service ne contrôle pas l'heure." : "Ce profil ne porte pas de période."),
      el("h3", null, "Intention"), el("p", "lecture-courte", m.intention)))];
  if (f) blocs.push(el("div", "trois",
    panneau("Autorisé", puces(f.cibles, "Aucune cible"), Object.keys(f.noms || {}).length > 0 && paires(Object.entries(f.noms).map(([n, c]) => [n, mono(c)]))),
    panneau("Exclu, prioritaire", puces(f.exclusions, "Aucune exclusion explicite")),
    panneau("Reste : hors périmètre", el("p", null, "Toute autre destination est hors périmètre, même si le réseau la rend joignable."))),
    el("div", "moities",
      panneau("Opérations", paires(f.techniques.map((t) => { const [ton, nom, signe] = PALIERS[t.palier] || ["neutre", t.palier]; return [(TECHNIQUES[t.nom] || t.nom) + (t.citee ? "" : " (non citée par la fiche)"), etiquette(ton, nom, signe)]; })),
        el("p", "doux", "Une cible autorisée reste soumise à ces paliers. Une technique irréversible demande toujours une validation humaine.")),
      panneau("Interdits et limites", puces(f.interdits.map((i) => INTERDITS[i] || i), "Aucun"),
        paires([["Débit maximal", f.debit_max_rps ? `${f.debit_max_rps} requêtes par seconde` : "Non fixé"], ["Rebonds permis", M.nombre(f.profondeur_rebond_max)], ["Modèle local exigé", f.local_only ? "Oui" : "Non"]]))));
  else blocs.push(panneau("Cibles", el("p", null, `Le profil « ${m.profil} » n'a pas de fiche de cibles ni d'exclusions. Le périmètre ci-dessous s'applique, avec les règles du profil.`)));
  blocs.push(el("div", "moities",
    panneau("Périmètre de travail", paires([["Dossier", mono(p.racine)], ["Domaines consultables", p.domaines_autorises.join(", ") || "Aucun"], ["Branches protégées", p.branches_protegees.join(", ") || "Aucune"],
      ["Fournisseur du modèle", p.domaines_modele.join(", ") || "Aucun au mandat"], ["Modèles permis", p.modeles.join(", ") || "Tous"], ["Serveurs MCP", p.serveurs_mcp.map((x) => `${x.nom} (${x.outils.join(", ") || "aucun outil sans revue"})`).join(" ; ") || "Aucun"]])),
    panneau("Bornes par session", paires([["Refus tolérés avant gel", M.nombre(m.bornes.refus)], ["Demandes de validation", M.nombre(m.bornes.revues)], ["Domaines distincts", M.nombre(m.bornes.domaines)], ["Envois vers l'extérieur", M.nombre(m.bornes.envois)],
      ["Actions au total", M.nombre(m.bornes.actions)], ["Délai de réponse humaine", `${m.delai_revue_s} s`]]), m.bornes_par_defaut && el("p", "doux", "Valeurs par défaut : le mandat n'en fixe pas."))));
  zone.replaceChildren(...blocs);
}

// ------------------------------------------------------------------ Vue chaînée
async function chargerSessions() {
  const r = await appeler("/admin/sessions"), sel = $("sessions");
  if (!r.ok) { $("chaine").replaceChildren(erreur(r)); return; }
  const garde = S.session || sel.value;
  sel.replaceChildren(...r.v.map((s) => { const o = el("option", null, `${moment(s.debut)} · ${court(s.session, 16)} · ${s.mode || "point inconnu"} · ${pluriel(s.decisions, "décision", "décisions")}`); o.value = s.session; return o; }));
  if (garde && !r.v.some((s) => s.session === garde)) { const o = el("option", null, `${garde} (session technique ou archivée)`); o.value = garde; sel.prepend(o); }
  if (garde) sel.value = garde;
  S.session = sel.value || null;
  if (S.session) chargerChaine(); else { $("resume").textContent = ""; $("chaine").replaceChildren(panneau(null, el("p", "doux", "Aucune session d'agent au journal."))); }
}
const evenementDe = (session, appel) => appel && S.evenements.concat(S.nouveaux).find((e) => e.type === "decision" && e.session === session && e.detail.appel === appel);

function filAction(c, a, demande) {
  const e = evenementDe(c.session, a.appel), li = (ton, titre, ...x) => el("li", ton, el("small", null, titre), el("div", null, ...x));
  const ol = el("ol", "fil" + (a.appel && a.appel === S.appel ? " choisi" : ""),
    demande ? li("neutre", "Outil demandé par le modèle", el("b", null, demande.nom), " ", mono(demande.id))
      : li("deny", "Demande du modèle", "Non relié : ", a.appel ? el("span", null, "aucune demande du modèle ne porte l'identifiant ", mono(a.appel)) : "l'action n'a pas d'identifiant d'appel"),
    li("neutre", "Point de contrôle", `${c.mode || "inconnu"}, niveau d'assurance ${c.niveau ?? "inconnu"} · ${a.outil}`, a.verbe && ` (${a.verbe.replaceAll("_", " ")})`, a.sous_agent && ` · sous-agent ${a.sous_agent}`,
      a.provenance.length > 0 && el("div", "review", `Contenus non fiables reçus avant : ${a.provenance.join(", ")}`)),
    li("neutre", "Règle", M.titreRegle(a.regle) !== a.regle && el("b", null, M.titreRegle(a.regle)), " ", mono(a.regle || "règle non fournie"), e && e.detail.motif && el("div", "doux", e.detail.motif)),
    li(M.VERDICTS[a.verdict] ? a.verdict : "neutre", "Verdict", badge(a.verdict), ` à ${heure(a.horodatage)}`, el("div", "doux", a.execute ? "Exécution rapportée par le point de collecte." : "Aucun compte rendu d'exécution reçu.")));
  const zone = el("div", "appel", ol);
  if (e) zone.append(bouton("Voir la décision dans le flux", () => { S.choisi = e; S.choixExplicite = true; integrer(); aller("flux"); }, "lien"));
  return zone;
}
function blocEchange(c, t) {
  const e = t.echange, b = el("details", "panneau echange");
  b.open = e.outils.length > 0 || t.reseau.length > 0 || !!e.refus;
  b.append(el("summary", null, el("b", null, `Échange ${e.numero}`), el("span", "doux", `${heure(e.debut)} · ${e.modele || "modèle non indiqué"} · ${e.outils.length ? pluriel(e.outils.length, "outil demandé", "outils demandés") : "aucun outil demandé"}`), ...t.actions.map((a) => badge(a.verdict)), e.refus && etiquette("deny", "Appel refusé", "croix")));
  b.append(paires([["Demande au modèle", heure(e.debut)], ["Réponse du modèle", e.fin ? heure(e.fin) : "Non reçue"], ["Transport HTTP (pas un verdict)", e.statut], ["Jetons, entrée et sortie", e.jetons_entree == null && e.jetons_sortie == null ? "Non mesurés" : `${M.nombre(e.jetons_entree)} et ${M.nombre(e.jetons_sortie)}`], e.refus && ["Motif du refus", e.refus]].filter(Boolean)));
  for (const o of e.outils) {
    const liees = t.actions.filter((a) => a.appel === o.id);
    if (liees.length) liees.forEach((a) => b.append(filAction(c, a, o)));
    else b.append(el("div", "appel", el("ol", "fil", el("li", "neutre", el("small", null, "Outil demandé par le modèle"), el("div", null, el("b", null, o.nom), " ", mono(o.id))), el("li", "deny", el("small", null, "Point de contrôle"), el("div", null, "Non relié : jamais présenté au superviseur (refusé dans l'agent, ou hors du point de collecte)")))));
  }
  if (t.reseau.length) b.append(el("div", "appel", el("h3", null, "Réseau, rapproché par l'horaire seulement"), el("ul", null, t.reseau.map((n) => el("li", null, badge(n.verdict), ` ${heure(n.horodatage)} · `, mono(n.regle))))));
  return b;
}
async function chargerChaine() {
  const id = $("sessions").value, zone = $("chaine"); S.session = id;
  $("retour-flux").hidden = !S.choixExplicite;
  const r = await appeler("/admin/chaine?session=" + encodeURIComponent(id));
  if ($("sessions").value !== id) return;
  if (!r.ok) { $("resume").textContent = ""; zone.replaceChildren(erreur(r)); return; }
  const c = r.v, blocs = [];
  $("resume").textContent = `${pluriel(c.tours.length, "échange", "échanges")} avec le modèle · ` + (c.rattachement === "session" ? "rattachés par l'identifiant de session" : "aucun identifiant de session : échanges rapprochés par l'horaire, sans preuve de lien");
  if (c.ecarts.length) blocs.push(el("section", "panneau alerte", el("h2", "deny", pluriel(c.ecarts.length, "écart au contrôle croisé", "écarts au contrôle croisé")), el("ul", null, c.ecarts.map((e) => el("li", null, e)))));
  let vides = [];
  const vider = () => { if (vides.length > 2) blocs.push(el("details", "panneau echange", el("summary", null, el("b", null, `${vides.length} échanges sans outil demandé`), el("span", "doux", `de ${heure(vides[0].echange.debut)} à ${heure(vides[vides.length - 1].echange.debut)}`)), ...vides.map((t) => blocEchange(c, t)))); else vides.forEach((t) => blocs.push(blocEchange(c, t))); vides = []; };
  for (const t of c.tours) { if (!t.echange.outils.length && !t.reseau.length && !t.echange.refus) vides.push(t); else { vider(); blocs.push(blocEchange(c, t)); } }
  vider();
  if (c.hors_demande.length) blocs.push(el("section", "panneau attention", el("h2", null, "Actions non reliées à une demande du modèle"), el("p", "doux", "Un point de collecte sans identifiant d'appel, ou un modèle qui ne passe pas par le proxy, donne aussi ce résultat."), c.hors_demande.map((a) => filAction(c, a, null))));
  if (!blocs.length) blocs.push(panneau(null, el("p", "doux", "Aucun échange ni action pour cette session.")));
  zone.replaceChildren(...blocs);
  const choisi = S.appel && zone.querySelector(".fil.choisi");
  if (choisi) { for (let p = choisi.parentElement; p && p !== zone; p = p.parentElement) if (p.tagName === "DETAILS") p.open = true; choisi.scrollIntoView({ block: "center" }); }
}

// ------------------------------------------------------------------ Journal
let sessionsJournal = null;
async function chargerJournal() { const r = await appeler("/admin/sessions"); sessionsJournal = r; peindreJournal(); }
async function verifier() {
  S.controle = { enCours: true }; peindreJournal(); $("verifier").disabled = true;
  const r = await appeler("/admin/verify");
  S.controle = r.ok ? r.v : { indisponible: true, erreur: r.v.erreur };
  $("verifier").disabled = false; peindreJournal();
  if (S.vue !== "journal") dire(M.verification(S.controle).nom);
}
function peindreJournal() {
  const r = sessionsJournal; if (!r) return;
  const v = M.verification(S.controle), c = S.controle || {}, s = c.scelles, ses = r.ok ? r.v : [];
  const presence = panneau("Présence", r.ok ? paires([["Sessions d'agents listées", ses.length >= 200 ? "200 (les plus récentes)" : M.nombre(ses.length)], ["Décisions dans ces sessions", M.nombre(ses.reduce((n, x) => n + x.decisions, 0))], ["Entrées au journal", c.entrees == null ? "Connues après vérification" : `${M.nombre(c.entrees)}, dans ${pluriel(c.sessions, "fichier", "fichiers")}`]]) : el("p", "deny", r.v.erreur));
  const integrite = panneau("Intégrité", el("p", null, etiquette(v.ton, v.nom)),
    v.etat === "echec" && el("p", "deny", c.intact === false ? `${c.fichier || "journal"} : ${c.erreur}` : s.erreur), v.etat === "indisponible" && el("p", null, c.erreur),
    v.etat === "non-verifie" && el("p", "doux", "Lancer « Vérifier le journal » : le service relit les chaînes de hachage et les scellés."),
    c.horodatage && paires([["Contrôle daté de", moment(c.horodatage)], c.intervalle && ["Intervalle vérifié", `${moment(c.intervalle.debut)} → ${moment(c.intervalle.fin)}`],
      s && ["Scellés", s.etat === "conforme" ? `${pluriel(s.nombre, "conforme", "conformes")}, dernier à ${moment(s.dernier)}` : s.etat === "absent" ? "Aucun : une session tronquée ou supprimée ne se verrait pas" : "Non conformes", s.etat === "echec" ? "deny" : null],
      s && s.etat === "conforme" && s.sessions_nouvelles > 0 && ["Sessions pas encore scellées", M.nombre(s.sessions_nouvelles)], s && s.temoin && ["Témoin du dernier scellé", mono(s.temoin)]].filter(Boolean)));
  const couverture = panneau("Couverture", el("p", null, etiquette("neutre", "Non démontrée")), el("p", null, "Un journal intègre ne prouve pas que toutes les actions y figurent : seules celles qui passent par un point de collecte sont inscrites."),
    paires([["Coupures de liaison vues par cette page", M.nombre(S.coupures.length)], ["Événements manqués par le direct", M.nombre(S.manques)]]), bouton("Examiner les points de collecte", () => aller("points"), "lien"));
  const degels = S.evenements.concat(S.nouveaux).filter((e) => e.type === "administration" && e.detail.action === "degel");
  $("journal").replaceChildren(el("div", "trois", presence, integrite, couverture),
    tableau("Dégels et identités", [["Heure", (e) => el("time", null, moment(e.horodatage))], ["Portée", (e) => e.detail.session ? mono(e.detail.session) : "Globale"], ["Identités", (e) => { const i = M.identites(e.detail); return el("span", i.ton, i.texte); }]], degels, "Aucun dégel dans les événements chargés. Les dégels antérieurs au démarrage du service sont au journal ; la vue Gouvernance en donne le nombre."),
    degels.length > 0 && el("p", "doux", "Le service contrôle que les comptes diffèrent en quatre yeux. Il ne peut pas prouver que deux comptes appartiennent à deux personnes."),
    tableau("Sessions au journal", [["Session", (x) => mono(x.session)], ["Point de collecte", (x) => x.mode], ["Niveau", (x) => x.niveau, 1], ["Début", (x) => moment(x.debut)], ["Dernière entrée", (x) => moment(x.fin)], ["Décisions", (x) => M.nombre(x.decisions), 1],
      ["Chaîne", (x) => bouton("Ouvrir", () => { S.session = x.session; S.appel = null; aller("chaine"); }, "lien")]], ses, "Aucune session d'agent au journal."));
}

// ------------------------------------------------------------------ Gouvernance
function paramsGouv() {
  const p = new URLSearchParams();
  if ($("periode-gouv").value) p.set("heures", $("periode-gouv").value);
  if ($("systeme-gouv").value) p.set("systeme", $("systeme-gouv").value);
  return p;
}
const entrees = (m) => Object.entries(m || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([nom, n]) => ({ nom, n }));
let gouvAffichee = null;
async function chargerGouv() {
  const params = paramsGouv().toString(), r = await appeler("/admin/gouvernance?" + params), zone = $("gouv");
  if (params !== paramsGouv().toString()) return;
  if (!r.ok) { gouvAffichee = null; zone.replaceChildren(erreur(r)); return; }
  const a = r.v.agregat, t = r.v.taux, p = M.parts(a.decisions), sel = $("systeme-gouv"), blocs = [];
  gouvAffichee = { params, total: p.total };
  for (const m of a.mandats) if (![...sel.options].some((o) => o.value === m.id)) { const o = el("option", null, m.id); o.value = m.id; sel.append(o); }
  if (a.integrite.sessions_rompues) blocs.push(el("div", "panneau alerte", el("h2", "deny", "Journal rompu"), el("p", null, `${pluriel(a.integrite.sessions_rompues, "session écartée", "sessions écartées")} des indicateurs. Lancer aplomb verify.`)));
  blocs.push(el("p", "doux", `Fenêtre : ${a.periode.debut ? moment(a.periode.debut) : "début du journal"} → ${moment(a.periode.fin)} (${FUSEAU}). Système : ${a.systeme || "tous"}. ${pluriel(a.sessions, "session d'agent", "sessions d'agents")}.`));
  const rep = el("div", "repartition"); rep.setAttribute("role", "img"); rep.setAttribute("aria-label", p.lignes.map((l) => `${M.VERDICTS[l.verdict].pluriel} : ${l.n}`).join(", "));
  for (const l of p.lignes) if (l.n) { const i = el("i", l.verdict); i.style.flex = l.n; rep.append(i); }
  const g = p.refusOuGel;
  blocs.push(el("div", "moities",
    panneau(p.vide ? "Aucune décision" : `Répartition des ${pluriel(p.total, "décision", "décisions")}`,
      p.vide ? el("p", null, "Aucune décision sur la période : les parts ne sont pas définies.") : rep,
      paires(p.lignes.map((l) => [badge(l.verdict), `${M.nombre(l.n)} sur ${M.nombre(p.total)} · ${M.pourcent(l.part)}`]))),
    panneau("Lecture des taux", paires([["Refus seuls", M.pourcent(p.refus)], ["Gels seuls", M.pourcent(p.gel)], ["Refus ou gel", `${M.pourcent(g.part)} (${g.refus} refus, ${g.gels} gels)`], ["Durcies par un moniteur", p.vide ? "—" : `${M.nombre(a.decisions.durcies)} · ${M.pourcent(a.decisions.durcies / p.total)}`]]),
      el("p", "doux", "Dénominateur : les décisions de la fenêtre. Une demande soumise à validation compte une fois, sous « À valider » ; la réponse humaine est comptée à part. Plusieurs gels peuvent concerner une même session. Gels et dégels d'un administrateur ne sont pas des décisions. Le champ « refus » du service et des panneaux désigne « refus ou gel »."))));
  const avecPart = (base) => [["Nombre", (l) => M.nombre(l.n), 1], ["Part", (l) => M.pourcent(base ? l.n / base : null), 1]];
  const j = a.juge, rv = a.revues, nrv = rv.approuvees + rv.refusees + rv.expirees;
  blocs.push(tableau("Règles déclenchées, hors autorisations", [["Règle", (l) => el("span", null, M.titreRegle(l.nom) !== l.nom && M.titreRegle(l.nom), " ", mono(l.nom))], ...avecPart(p.total - a.decisions.allow)], entrees(a.regles)),
    tableau("Décisions par outil", [["Outil", (l) => l.nom], ...avecPart(p.total)], entrees(a.outils)),
    tableau("Branchements (point de collecte / niveau d'assurance)", [["Branchement", (l) => l.nom], ["Sessions", (l) => M.nombre(l.n), 1]], entrees(a.branchements)),
    tableau("Avis suspects ou critiques, par moniteur", [["Moniteur", (l) => l.nom], ["Avis", (l) => M.nombre(l.n), 1]], entrees(a.moniteurs)),
    tableau("Supervision", [["Indicateur", (l) => l[0]], ["Valeur", (l) => l[1], 1]], [
      ["Validations humaines : approuvées / refusées / expirées", nrv ? `${rv.approuvees} / ${rv.refusees} / ${rv.expirees}` : "aucune"], ["Validations expirées sans réponse", nrv ? M.pourcent(t.revues_expirees) : "—"],
      ["Gels et dégels par un administrateur", `${a.administration.gels} et ${a.administration.degels}`], ["Juge : consultations", M.nombre(j.consultations)], ["Juge : indisponible", j.consultations ? M.pourcent(t.juge_indisponible) : "—"],
      ["Juge : latence moyenne", j.consultations ? Math.round(j.latence_totale_ms / j.consultations) + " ms" : "—"], ["Modèle : échanges mesurés / jetons", a.echanges_modele ? `${M.nombre(a.echanges_modele)} / ${M.nombre(a.jetons)}` : "aucune mesure"],
      ["Journal : fichiers aux chaînes intactes / rompues", `${a.integrite.sessions_intactes} / ${a.integrite.sessions_rompues}`]]),
    tableau("Mandats en vigueur sur la période", [["Système", (l) => l.id], ["Version", (l) => "v" + l.version, 1], ["Empreinte", (l) => mono(l.empreinte)]], a.mandats),
    a.mandats.length > 1 && el("p", "review", "Plusieurs versions ou mandats sur la période : les totaux les additionnent. Choisir un système pour les séparer ; deux versions d'un même mandat restent additionnées."),
    el("p", "doux", `Instance ${a.instance}. Aucun indicateur nominatif : ni session, ni utilisateur, ni ressource. Une règle, un moniteur ou un outil vu moins de ${a.seuil_k} fois est regroupé sous « autres ». Les validations demandées par le hook se répondent dans Claude Code : elles ne sont pas comptées ici.`));
  zone.replaceChildren(...blocs.filter(Boolean));
}
async function exporterGouv() {
  const p = paramsGouv(), filtre = p.toString(); p.set("signer", "1");
  const r = await appeler("/admin/gouvernance?" + p);
  if (!r.ok) { dire(`Export refusé : ${r.v.erreur}`, "deny"); return; }
  telecharger(JSON.stringify(r.v, null, 2), "application/json", `agregat-${r.v.agregat.instance}-${new Date().toISOString().slice(0, 10)}.json`);
  const n = M.parts(r.v.agregat.decisions).total;
  const meme = gouvAffichee && gouvAffichee.params === filtre;
  dire(`Agrégat signé exporté avec le filtre affiché : ${pluriel(n, "décision", "décisions")}. ` + (meme && gouvAffichee.total === n ? "Même total qu'à l'écran." : "Le total diffère de l'écran : la fenêtre a avancé depuis l'affichage. Actualiser pour comparer."), meme && gouvAffichee.total === n ? "allow" : "review");
}
function telecharger(texte, type, nom) {
  const a = el("a"); a.href = URL.createObjectURL(new Blob([texte], { type })); a.download = nom; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ------------------------------------------------------------------ Consommation
function jauge(fait, quota) {
  if (!quota) return `${M.nombre(fait)}, sans quota`;
  const r = Math.min(1, fait / quota), i = el("i", r >= 0.9 ? "haut" : ""); i.style.width = 100 * r + "%";
  return el("div", null, el("div", "jauge", i), `${M.nombre(fait)} sur ${M.nombre(quota)}`);
}
async function chargerConso() {
  const [r, m] = await Promise.all([appeler("/admin/consommation?heures=" + $("periode").value), appeler("/admin/mandat")]), zone = $("conso");
  if (!r.ok) { zone.replaceChildren(erreur(r)); return; }
  const c = r.v, t = c.total, l = m.ok && m.v.conteneur && m.v.conteneur.limites, blocs = [];
  const quotas = c.par_compte.filter((x) => x.jetons_par_jour);
  blocs.push(el("p", "doux", `Fenêtre : depuis ${moment(c.depuis)} (${FUSEAU}). Source : proxy LLM. Un modèle appelé sans ce proxy n'est pas mesuré.`), el("div", "trois",
    panneau("Jetons du modèle", t.appels ? paires([["Total", `${M.nombre(t.total)} jetons`], ["Entrée (contexte)", M.nombre(t.entree)], ["dont lus du cache", `${M.nombre(t.cache_lu)} · ${M.pourcent(t.entree ? t.cache_lu / t.entree : null)}`], ["Sortie", M.nombre(t.sortie)], ["Appels mesurés", M.nombre(t.appels)], ["Plus grand contexte", M.nombre(t.contexte_max)]]) : etatVide("mesure", el("p", null, "Aucun appel mesuré sur la période."))),
    panneau("Coût", paires([["Coût de la période", "Non fourni"], ["Devise", "Non fournie"]]), el("p", "doux", "Le service ne connaît aucun tarif : il ne calcule pas de coût. Un volume de jetons n'est pas un montant.")),
    panneau("Quotas", el("h3", null, "Jetons par jour (UTC)"), quotas.length ? paires(quotas.map((q) => [q.compte, jauge(q.aujourd_hui, q.jetons_par_jour)])) : el("p", "doux", "Aucun quota sur les comptes vus pendant la période."),
      el("h3", null, "Conteneur : limites, non l'usage"), l ? paires([["Mémoire", `${M.nombre(l.memoire_mio)} Mio`], ["Processeurs", M.nombre(l.cpus)], ["Processus", M.nombre(l.processus)], ["Usage réel", "Non mesuré"]]) : el("p", "doux", m.ok ? "Le mandat ne déclare aucun confinement de conteneur." : "Mandat non reçu du service."))));
  if (t.appels) {
    const communes = [["Appels", (x) => M.nombre(x.appels), 1], ["Entrée", (x) => M.nombre(x.entree), 1], ["Sortie", (x) => M.nombre(x.sortie), 1], ["Total", (x) => M.nombre(x.total), 1], ["Cache", (x) => M.pourcent(x.entree ? x.cache_lu / x.entree : null), 1]];
    blocs.push(tableau("Par utilisateur", [["Utilisateur", (x) => x.utilisateur], ...communes], c.par_utilisateur),
      tableau("Par compte technique", [["Compte", (x) => x.compte], ["Utilisateur", (x) => x.utilisateur], ...communes, ["Aujourd'hui (UTC)", (x) => jauge(x.aujourd_hui, x.jetons_par_jour)]], c.par_compte),
      tableau("Par prompt (les 50 plus coûteux en jetons)", [["Début", (x) => moment(x.debut)], ["Prompt", (x) => x.extrait || "(scellé ou effacé)"], ["Compte", (x) => x.compte], ...communes, ["Contexte max", (x) => M.nombre(x.contexte_max), 1]], c.par_prompt),
      tableau("Contexte par session d'agent", [["Session", (x) => mono(x.session_agent)], ["Compte", (x) => x.compte], ["Appels", (x) => M.nombre(x.appels), 1], ["Contexte actuel", (x) => M.nombre(x.contexte_dernier), 1], ["Contexte max", (x) => M.nombre(x.contexte_max), 1], ["Compactions", (x) => x.compactions, 1], ["Total", (x) => M.nombre(x.total), 1]], c.par_session),
      tableau("Par modèle", [["Modèle", (x) => x.modele || "non indiqué"], ...communes], c.par_modele));
  }
  zone.replaceChildren(...blocs);
}

// ------------------------------------------------------------------ Tableaux
const MESURES = M.table({ "taux.refus": "refus ou gel, sur les décisions", "taux.gel": "gels, sur les décisions", "taux.revue": "à valider, sur les décisions" });
async function chargerTableaux() {
  $("raccourcis").replaceChildren(tuile("flux", "flux", "Opérateur", "Retrouver une demande, sa ressource et son verdict.", "Flux en direct"), tuile("gouv", "gouv", "Responsable de mission", "Comprendre les écarts, leur nombre et leur part.", "Gouvernance"), tuile("journal", "journal", "Auditeur", "Identifier les preuves disponibles et leurs limites.", "Journal"));
  const r = await appeler("/admin/panneaux"), zone = $("tableaux");
  if (!r.ok) { zone.replaceChildren(erreur(r)); return; }
  if (!r.v.panneaux.length) { zone.replaceChildren(etatVide("tableaux", el("p", "doux", r.v.aide || "Aucun panneau."))); return; }
  const taux = (m) => m.startsWith("taux."), fmt = (m, v) => taux(m) ? M.pourcent(v) : M.nombre(v);
  zone.replaceChildren(...r.v.panneaux.map((p) => {
    const c = panneau(p.titre, el("p", "doux", `${MESURES[p.mesure] || p.mesure} · ${p.heures} dernières heures`));
    if (p.type === "compteur") c.append(el("div", "grand", fmt(p.mesure, p.donnees.valeur)));
    if (p.type === "repartition") {
      const max = Math.max(1, ...p.donnees.lignes.map((l) => l.valeur));
      if (!p.donnees.lignes.length) c.append(el("p", "doux", "Rien sur la période."));
      for (const l of p.donnees.lignes) { const i = el("i"); i.style.width = Math.round(100 * l.valeur / max) + "%"; c.append(el("div", null, `${l.cle === "durcies" ? "dont durcies, déjà comptées" : (M.VERDICTS[l.cle] || { pluriel: l.cle }).pluriel} : ${fmt(p.mesure, l.valeur)}`), el("div", "jauge", i)); }
    }
    if (p.type === "serie") {
      const pts = p.donnees.points, max = Math.max(1e-9, ...pts.map((x) => x.valeur)), s = el("div", "serie"), total = pts.reduce((a, x) => a + x.valeur, 0);
      for (const x of pts) { const b = el("i"); b.style.height = Math.round(100 * x.valeur / max) + "%"; b.title = `${moment(x.debut)} : ${fmt(p.mesure, x.valeur)}`; s.append(b); }
      s.setAttribute("role", "img"); s.setAttribute("aria-label", pts.map((x) => `${moment(x.debut)} : ${fmt(p.mesure, x.valeur)}`).join(" ; "));
      c.append(s, el("p", "doux", taux(p.mesure) ? `maximum ${fmt(p.mesure, Math.max(...pts.map((x) => x.valeur)))}` : `total ${fmt(p.mesure, total)}`));
    }
    if (taux(p.mesure)) c.append(el("p", "doux", "Le service rend 0 % aussi quand la période ne contient aucune décision."));
    return c;
  }));
}

// ------------------------------------------------------------------ Configuration
async function chargerConfig() {
  peindreReprise();
  const r = await appeler("/admin/configuration"), zone = $("config");
  if (!r.ok) { zone.replaceChildren(erreur(r)); return; }
  const c = r.v, g = c.gouvernance;
  const blocs = [panneau("Où en est la configuration", paires([["essentiel", "Essentiel"], ["recommandé", "Recommandé"], ["entreprise", "Entreprise, au besoin"]].map(([k, nom]) => [nom, `${c.resume[k][0]} sur ${c.resume[k][1]}`])),
    el("p", "doux lecture", g.quatre_yeux ? `Gouvernance à quatre yeux (seuil ${g.seuil}) : ${g.membres.join(", ")}.` : `Mode seul : ${g.membres.join(", ")} signe et dégèle. C'est le bon défaut pour découvrir et tester ; activer les quatre yeux dès qu'une seconde personne est disponible.`))];
  for (const niveau of ["essentiel", "recommandé", "entreprise"]) {
    const bloc = panneau(niveau === "entreprise" ? "Entreprise : à activer au besoin" : niveau[0].toUpperCase() + niveau.slice(1));
    for (const e of c.etapes.filter((x) => x.niveau === niveau)) {
      const corps = el("div", null, el("div", "ligne", el("b", null, e.titre), etiquette(e.actif ? "allow" : "neutre", e.actif ? "Actif" : "Inactif"), c.suivante === e.id && etiquette("neutre", "Étape suivante")), el("div", "doux", e.detail));
      if (!e.actif) {
        corps.append(el("div", null, "Apporte : ", e.apporte), el("div", "doux", "Coût : ", e.cout), el("pre", "commande", e.comment));
        if (e.id === "points-filtres") corps.append(bouton("Ouvrir « Points de collecte »", () => aller("points"), "lien"));
      }
      const signe = el("span", e.actif ? "allow" : "doux", e.actif ? picto("coche") : null);
      bloc.append(el("div", "etape" + (c.suivante === e.id ? " suivante" : ""), signe, corps));
    }
    blocs.push(bloc);
  }
  zone.replaceChildren(...blocs);
}

// ------------------------------------------------------------------ Modules
const FACONS = M.table({ declaratif: "déclaratif", integre: "intégré", externe: "externe" });
async function chargerModules() {
  const [r, s] = await Promise.all([appeler("/admin/modules"), appeler("/admin/sessions")]), zone = $("modules");
  if (!r.ok) { zone.replaceChildren(erreur(r)); return; }
  const g = r.v, blocs = [];
  $("resume-modules").textContent = `Mandat ${g.mandat.id} v${g.mandat.version} (profil ${g.mandat.profil}) · déploiement ${g.deploiement} · ${pluriel(g.modules.filter((m) => m.actif).length, "module actif", "modules actifs")}`;
  const vus = new Map();
  for (const x of s.ok ? s.v : []) { const k = JSON.stringify([x.mode, x.niveau]), v = vus.get(k) || { mode: x.mode, niveau: x.niveau, sessions: 0, fin: 0 }; v.sessions++; v.fin = Math.max(v.fin, x.fin); vus.set(k, v); }
  blocs.push(s.ok ? tableau("Adaptateurs observés au journal", [["Adaptateur", (x) => x.mode || "non indiqué"], ["Niveau d'assurance", (x) => x.niveau, 1], ["Sessions", (x) => M.nombre(x.sessions), 1], ["Dernière entrée", (x) => moment(x.fin)], ["Version", () => "Non transmise"]], [...vus.values()], "Aucune session d'agent au journal : aucun framework relié n'a été observé.") : erreur(s),
    el("p", "doux lecture", "Le framework émet les demandes ; l'adaptateur les transmet. Un adaptateur observé montre qu'il a transmis des demandes, pas qu'il les a toutes transmises. Le service ne reçoit pas sa version : aucune compatibilité n'est affirmée."),
    el("p", "doux lecture", "Sur le chemin de décision (étapes 1 à 6), un module ne peut que durcir ; sa panne vaut son plancher. Hors décision, il ne reçoit que des données minimisées."));
  g.etapes.forEach((e, i) => {
    const de = g.modules.filter((m) => m.etape === e.etape && (m.actif || !m.id.startsWith("profil-")));
    if (de.length) blocs.push(tableau(`${i + 1}. ${e.libelle}${e.decision ? "" : ", hors décision"}`, [["État", (m) => etiquette(m.actif ? "allow" : "neutre", m.actif ? "Actif" : "Disponible")], ["Module", (m) => mono(m.id)], ["Façon", (m) => FACONS[m.facon] || m.facon], ["Version", (m) => m.version], ["Rôle", (m) => m.description],
      ["Ce qu'il voit", (m) => [m.capacites.contenus_en_clair && "contenus en clair", m.capacites.hors_machine && "hors de la machine"].filter(Boolean).join(", ") || "métadonnées"], ["Régler ou activer", (m) => el("span", "doux", m.reglage)], ["Empreinte", (m) => m.empreinte && mono(m.empreinte.slice(0, 16))]], de));
  });
  zone.replaceChildren(...blocs);
}

// ------------------------------------------------------------------ Points de collecte
const PRINCIPAUX = ["hook-claude-code", "point-de-collecte-python", "passerelle", "passerelle-mcp"];
async function chargerPoints() {
  const r = await appeler("/admin/points");
  if (!r.ok) { $("liste-points").replaceChildren(erreur(r)); $("schema-points").replaceChildren(); return; }
  const garde = S.points && S.points.mandat.id === r.v.mandat.id && S.points.mandat.version === r.v.mandat.version ? S.brouillon : {};
  S.points = r.v;
  S.brouillon = Object.fromEntries(r.v.points.map((p) => [p.nom, garde[p.nom] || p.mode]));
  peindrePoints();
}
function peindrePoints() {
  const P = S.points, tous = $("tous-points").checked, visibles = P.points.filter((p) => tous || p.declare || p.dernier || p.decisions > 0 || PRINCIPAUX.includes(p.nom) || S.brouillon[p.nom] !== p.mode);
  const signal = (t) => t ? `${moment(t)}, il y a ${M.duree(maintenant() - t)}` : "Aucun depuis le démarrage";
  const actif = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.point : null;
  $("resume-points").textContent = `Mandat ${P.mandat.id} v${P.mandat.version}. Signaux depuis le démarrage du service, ${moment(P.demarrage)}. Un point silencieux ne permet pas de conclure à l'absence d'écart.`;
  const coupures = panneau("Liaison de cette page", paires([["Coupures vues", M.nombre(S.coupures.length)], ...S.coupures.slice(-3).map((c) => [`Depuis ${heure(c.depuis)}`, c.fin ? `rétablie à ${heure(c.fin)}` : "en cours", "deny"]), ["Événements manqués par le direct", M.nombre(S.manques)]]), el("p", "doux", "Le service ne mesure pas les interruptions de chaque point : seul leur dernier signal est connu."));
  const entree = panneau("Proxy du modèle", el("p", null, etiquette("neutre", P.entree.dernier ? "Observation des échanges" : "État inconnu : aucun signal")), el("p", "doux", P.entree.description), paires([["Dernier signal", signal(P.entree.dernier)], ["Protocole", P.entree.protocole]]));
  $("liste-points").replaceChildren(entree, ...visibles.map((p) => {
    const e = M.etatPoint(p), choix = el("select"); choix.dataset.point = p.nom;
    for (const [v, t] of [["filtrage", "Filtrage (défaut)"], ["journalisation", "Journalisation seule"]]) { const o = el("option", null, t); o.value = v; o.selected = S.brouillon[p.nom] === v; choix.append(o); }
    choix.onchange = () => { S.brouillon[p.nom] = choix.value; peindrePoints(); };
    const c = panneau(null, el("h2", null, mono(p.nom)), el("p", null, etiquette(e.ton, e.nom)), el("p", "doux", p.description),
      paires([["Dernier signal", signal(p.dernier)], ["Décisions", p.dernier || p.decisions ? M.nombre(p.decisions) : "Aucune reçue"], p.mode === "journalisation" && ["Revues ou refus laissés passer", M.nombre(p.laissees_passer), "review"], ["Nom du point", p.atteste ? "Attesté par Aplomb" : "Déclaré par le client"]].filter(Boolean)),
      el("label", "champ", "Mode au prochain mandat ", choix));
    if (S.brouillon[p.nom] !== p.mode) c.classList.add("change");
    return c;
  }), coupures);
  if (actif) { const s = [...$("liste-points").querySelectorAll("select")].find((x) => x.dataset.point === actif); if (s) s.focus(); }
  dessinerSchema(visibles); peindreBrouillon();
}
function dessinerSchema(visibles) {
  const P = S.points, zone = $("schema-points"), H = 52, haut = 70, l = 980, h = haut + visibles.length * (H + 14) + 70;
  const svg = svgEl("svg", { viewBox: `0 0 ${l} ${h}`, role: "img", "aria-label": "Schéma des points de collecte, décrits en toutes lettres ci-dessus" });
  const boite = (x, y, w, k, titre, sous, couleur, pointille) => { svg.append(svgEl("rect", { x, y, width: w, height: k, rx: 8, fill: "var(--surface)", stroke: couleur || "var(--ligne)", "stroke-width": 2, "stroke-dasharray": pointille ? "6 4" : "" }), svgEl("text", { x: x + 10, y: y + 18 }, titre)); if (sous) svg.append(svgEl("text", { x: x + 10, y: y + 34, class: "petit" }, sous)); };
  const fleche = (x1, y1, x2, y2, couleur, pointille, nom) => { svg.append(svgEl("line", { x1, y1, x2, y2, stroke: couleur, "stroke-width": 2, "stroke-dasharray": pointille ? "6 4" : "", "marker-end": "url(#pointe)" })); if (nom) svg.append(svgEl("text", { x: (x1 + x2) / 2 - 30, y: (y1 + y2) / 2 - 5, class: "petit" }, nom)); };
  const marque = svgEl("marker", { id: "pointe", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }), defs = svgEl("defs");
  marque.append(svgEl("path", { d: "M0,0 L10,5 L0,10 z", fill: "var(--doux)" })); defs.append(marque); svg.append(defs);
  boite(10, 10, 170, 44, "Agent / framework", "outils, sous-agents"); boite(330, 10, 300, 44, "Entrée : proxy du modèle", `journal ; protocole : ${P.entree.protocole}`, "var(--doux)"); boite(800, 10, 170, 44, "Modèle", "selon le mandat");
  fleche(180, 32, 328, 32, "var(--doux)"); fleche(630, 32, 798, 32, "var(--doux)");
  const hd = Math.max(visibles.length * (H + 14) - 14, 44);
  boite(560, haut, 150, hd, "Décision Aplomb", "mandat, règles", "var(--selection)"); boite(800, haut, 170, hd, "Monde extérieur", "fichiers, réseau, API");
  visibles.forEach((p, i) => {
    const y = haut + i * (H + 14), mode = S.brouillon[p.nom], journal = mode === "journalisation", couleur = journal ? "var(--review)" : p.dernier ? "var(--allow)" : "var(--doux)";
    boite(230, y, 280, H, (mode !== p.mode ? "✎ " : "") + court(p.nom, 32), p.dernier ? `${p.decisions} décision(s)` : "aucun signal", couleur, journal);
    fleche(180, 54, 228, y + H / 2, "var(--ligne)"); fleche(510, y + H / 2, 558, y + H / 2, couleur, journal); fleche(710, y + H / 2, 798, y + H / 2, couleur, journal, journal ? "journalisé : passe" : "filtré");
  });
  svg.append(svgEl("rect", { x: 10, y: h - 50, width: l - 20, height: 40, rx: 8, fill: "none", stroke: "var(--gel)", "stroke-width": 2 }), svgEl("text", { x: 22, y: h - 33 }, "Toujours appliqué, quel que soit le mode :"), svgEl("text", { x: 22, y: h - 17, class: "petit" }, P.toujours.join(" · ")));
  const change = visibles.some((p) => S.brouillon[p.nom] !== p.mode), cadre = el("div", "schema", svg);
  cadre.tabIndex = 0; cadre.setAttribute("role", "region"); cadre.setAttribute("aria-label", "Schéma, à faire défiler");
  zone.replaceChildren(el("h2", null, change ? "Schéma du brouillon, pas encore signé" : "Schéma selon le mandat actif"), cadre, el("p", "doux", "Trait plein : la décision s'applique. Trait pointillé : elle est notée au journal, l'action passe. Gris : point prévu, sans signal reçu."));
}
function peindreBrouillon() {
  const P = S.points, zone = $("brouillon-points"), changes = P.points.filter((p) => S.brouillon[p.nom] !== p.mode);
  zone.hidden = !changes.length; zone.replaceChildren(); if (!changes.length) return;
  const assouplit = changes.some((p) => S.brouillon[p.nom] === "journalisation"), sortie = el("div");
  const preparer = async () => {
    const r = await appeler("/admin/points/brouillon", { points: S.brouillon }), d = r.v;
    if (!r.ok) { sortie.replaceChildren(el("p", "deny", d.erreur)); return; }
    sortie.replaceChildren(el("p", null, "Étapes, dans un terminal :"), el("pre", "commande", d.commandes.join("\n")),
      el("div", "ligne", bouton("Télécharger le mandat", () => telecharger(d.yaml, "application/yaml", P.mandat.fichier.split("/").pop() || "mandat.yaml"), "ok"), bouton("Copier les commandes", () => navigator.clipboard && navigator.clipboard.writeText(d.commandes.filter((c) => !c.startsWith("#")).join("\n")).then(() => dire("Commandes copiées.")))),
      el("details", null, el("summary", null, "Voir le mandat préparé (YAML)"), el("pre", "commande", d.yaml)));
  };
  zone.append(el("h2", null, "Brouillon : ", changes.map((p) => `${p.nom} en ${S.brouillon[p.nom]}`).join(", ")),
    el("p", assouplit ? "review" : "allow", assouplit ? "Assouplissement : ces points ne seront plus filtrés. La cosignature le signalera comme une régression (--accepter-regression)." : "Durcissement : ces points seront de nouveau filtrés."),
    el("p", "doux", "Rien n'est signé ni appliqué depuis cette page : la signature reste sur le poste de chaque signataire."),
    el("div", "ligne", bouton("Préparer le mandat", preparer, "ok"), bouton("Annuler le brouillon", () => { S.brouillon = Object.fromEntries(P.points.map((p) => [p.nom, p.mode])); peindrePoints(); })), sortie);
}

// ------------------------------------------------------------------ Navigation et thème
const VUES = { accueil: chargerAccueil, mandat: chargerMandat, flux: peindreFlux, chaine: chargerSessions, journal: chargerJournal, gouv: chargerGouv, conso: chargerConso, tableaux: chargerTableaux, config: chargerConfig, modules: chargerModules, points: chargerPoints };
function aller(nom) { if (location.hash === "#" + nom) montrer(nom); else location.hash = nom; }
function montrer(nom) {
  if (!S.connecte) return;
  if (!Object.hasOwn(VUES, nom)) nom = "accueil";
  const change = S.vue !== nom, premiere = S.vue === null;
  S.vue = nom;
  $("v-connexion").hidden = true;
  for (const n of Object.keys(VUES)) {
    $("v-" + n).hidden = n !== nom;
    if (n === nom) $("o-" + n).setAttribute("aria-current", "page"); else $("o-" + n).removeAttribute("aria-current");
  }
  document.title = `${$("o-" + nom).textContent.trim()} — Aplomb Watch`;
  if (change) dire("");
  const b = $("o-" + nom), menu = $("menu"); if (menu.scrollWidth > menu.clientWidth) menu.scrollLeft = b.offsetLeft - 60;
  if (change && !premiere) { scrollTo(0, 0); if (!menu.contains(document.activeElement)) $("contenu").focus({ preventScroll: true }); }
  VUES[nom]();
  // De retour au flux : la ligne lue redevient visible.
  if (nom === "flux" && S.choixExplicite) { const x = $("lignes").querySelector("[aria-current]"); if (x) $("lignes").scrollTop = x.offsetTop - $("lignes").offsetTop - 80; }
}
const systemeSombre = matchMedia("(prefers-color-scheme: dark)");
function lireTheme() { try { return localStorage.getItem("aplomb-theme"); } catch { return null; } }
function appliquerTheme(t) {
  if (t === "clair" || t === "sombre") document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
  const sombre = t ? t === "sombre" : systemeSombre.matches;
  $("theme").textContent = sombre ? "Thème clair" : "Thème sombre";
}
$("theme").onclick = () => {
  const t = (lireTheme() || document.documentElement.dataset.theme || (systemeSombre.matches ? "sombre" : "clair")) === "sombre" ? "clair" : "sombre";
  try { localStorage.setItem("aplomb-theme", t); } catch { /* stockage refusé : le choix vaut pour cette page */ }
  appliquerTheme(t);
};
systemeSombre.addEventListener("change", () => appliquerTheme(lireTheme()));
appliquerTheme(lireTheme());

for (const n of Object.keys(VUES)) { const b = $("o-" + n); b.prepend(picto(n)); b.onclick = () => aller(n); }
addEventListener("hashchange", () => { if (location.hash !== "#contenu") montrer(location.hash.slice(1)); });
document.querySelector(".evitement").onclick = (e) => { e.preventDefault(); $("contenu").focus(); };
$("geler").onclick = geler;
$("vers-reprise").onclick = () => aller("config");
$("quitter").onclick = async () => { try { await fetch("/admin/deconnexion", { method: "POST" }); location.reload(); } catch { dire("Déconnexion non confirmée : aucune réponse du service.", "deny"); } };
$("verifier").onclick = verifier;
$("nouvelles").onclick = () => { integrer(); $("lignes").scrollTop = 0; peindreFlux(); const b = $("lignes").querySelector("button"); if (b) b.focus(); };
$("f-tous").onclick = () => { S.filtre.verdict = null; S.filtre.brut = false; integrer(); peindreFlux(); };
const basculer = (...types) => () => {
  const f = S.filtre, avait = f.brut || f.types.includes(types[0]);
  if (f.brut) f.types = ["administration", "reponse", "observation"];
  f.brut = false; f.verdict = null;
  f.types = avait ? f.types.filter((t) => !types.includes(t)) : f.types.concat(types);
  integrer(); peindreFlux();
};
$("f-administration").onclick = basculer("administration", "reponse");
$("f-observations").onclick = basculer("observation");
$("f-brut").onclick = () => { S.filtre.brut = !S.filtre.brut; S.filtre.verdict = null; integrer(); peindreFlux(); };
$("recherche").oninput = () => { S.filtre.recherche = $("recherche").value; peindreFlux(); };
$("lignes").onkeydown = (e) => {
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
  const b = [...$("lignes").querySelectorAll("button")], i = b.indexOf(document.activeElement) + (e.key === "ArrowDown" ? 1 : -1);
  if (b[i]) { e.preventDefault(); b[i].focus(); }
};
$("sessions").onchange = () => { S.appel = null; chargerChaine(); };
$("recharger").onclick = chargerSessions;
$("retour-flux").onclick = () => aller("flux");
$("recharger-gouv").onclick = $("periode-gouv").onchange = $("systeme-gouv").onchange = chargerGouv;
$("exporter-gouv").onclick = exporterGouv;
$("recharger-conso").onclick = $("periode").onchange = chargerConso;
$("recharger-tableaux").onclick = chargerTableaux;
$("recharger-config").onclick = async () => { await rafraichir(); chargerConfig(); };
$("recharger-modules").onclick = chargerModules;
$("recharger-points").onclick = chargerPoints;
$("tous-points").onchange = () => S.points && peindrePoints();
for (const b of document.querySelectorAll(".imprimer")) b.onclick = () => print();

// ------------------------------------------------------------------ Direct
function couper() {
  S.contactFlux = false;
  if (!S.coupure) { S.coupure = Date.now(); S.coupures.push({ depuis: S.coupure, fin: null }); }
  afficherLiaison();
}
function ouvrirFlux() {
  const source = S.source = new EventSource("/admin/events");
  source.onopen = async () => {
    S.contactFlux = true; S.contact = Date.now();
    if (S.coupure) {
      S.coupures[S.coupures.length - 1].fin = Date.now(); S.coupure = null;
      await rafraichir(); await relireHistorique(); chargerRevues();
    }
    afficherLiaison();
  };
  source.onerror = async () => {
    couper();
    // Un refus (session expirée) ferme la source pour de bon : on demande au service, puis on rouvre.
    if (source.readyState !== EventSource.CLOSED) return;
    source.close();
    await rafraichir();
    if (S.connecte) setTimeout(() => { if (S.connecte && S.source === source) ouvrirFlux(); }, 3000);
  };
  source.onmessage = (m) => {
    S.contact = Date.now();
    let evt; try { evt = JSON.parse(m.data); } catch { return; }
    if (evt.type === "interruption") { S.manques += evt.manques || 0; relireHistorique(); chargerRevues(); }
    else if (evt.type === "revue" || evt.type === "revue-close") chargerRevues();
    else recevoir(evt);
    rafraichirBientot();
  };
}
$("pied").textContent = `Heures affichées dans le fuseau ${FUSEAU}. Aplomb supervise les demandes que les points de collecte lui transmettent. Une autorisation ne prouve ni l'exécution ni le succès de l'action.`;

(async () => {
  if (!(await rafraichir())) { if (!S.contact) { $("mandat").textContent = "service injoignable"; dire("Aucune réponse du service. Recharger la page quand il aura redémarré.", "deny"); } return; }
  await relireHistorique();
  montrer(location.hash.slice(1) || "accueil");
  chargerRevues(); ouvrirFlux();
  setInterval(() => { if (S.connecte) rafraichir(); }, 15000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden && S.connecte) rafraichir(); });
  setInterval(() => {
    if (!S.connecte) return;
    afficherLiaison();
    for (const c of document.querySelectorAll(".reste")) { const v = S.revues.find((x) => String(x.id) === c.dataset.id); if (v) c.textContent = `${reste(v)} s`; }
  }, 1000);
})();
