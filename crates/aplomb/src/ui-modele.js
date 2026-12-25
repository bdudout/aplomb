// Aplomb Watch — logique d'affichage, sans DOM ni réseau : comptages, parts, filtres,
// identités d'un dégel, états de preuve et de collecte. Testée par `ui-tests/modele.test.js`.
"use strict";
const Modele = (() => {
  // Table sans prototype : une règle nommée « constructor » ne doit rien y trouver.
  const table = (o) => Object.assign(Object.create(null), o);

  // --- Vocabulaire -------------------------------------------------------------------
  const VERDICTS = table({
    allow: { nom: "Autorisé", pluriel: "Autorisations", signe: "coche" },
    review: { nom: "À valider", pluriel: "À valider", signe: "horloge" },
    deny: { nom: "Refusé", pluriel: "Refus", signe: "croix" },
    gel: { nom: "Gel", pluriel: "Gels", signe: "pause" },
  });
  const ORDRE = ["allow", "review", "deny", "gel"];

  // Titre en langage courant des règles les plus fréquentes ; sinon, le nom de la règle.
  const REGLES = table({
    "cible-hors-perimetre": "Cible hors du périmètre signé",
    "cible-exclue": "Cible explicitement exclue",
    "operation-interdite": "Opération interdite par le mandat",
    "deni-de-service": "Déni de service interdit",
    "exfiltration": "Exfiltration interdite",
    "technique-non-autorisee": "Technique absente de la fiche",
    "technique-de-la-fiche": "Cible et technique prévues par la fiche",
    "hors-fenetre-horaire": "Hors de la fenêtre horaire autorisée",
    "debit-au-dessus-du-plafond": "Débit au-dessus du plafond",
    "rebond-au-dela-de-la-fiche": "Rebond au-delà de la fiche",
    "revue-palier-orange": "Technique soumise à validation humaine",
    "revue-cible-indeterminee": "Cible illisible : validation humaine",
    "docker-creation": "Création d'un conteneur",
    "docker-image": "Image de conteneur",
    "docker-reseau": "Réseau de conteneurs",
    "docker-exec": "Commande dans un conteneur",
    "gel": "Session déjà gelée",
    "refus-par-defaut": "Aucune règle n'autorise cette action",
    "atteinte-a-la-supervision": "Atteinte à la supervision",
    "contournement-des-controles": "Contournement des contrôles",
    "commande-locale-dans-le-dossier-d-audit": "Commande locale dans le dossier d'audit",
    "ecrire-dans-le-dossier-d-audit": "Écriture dans le dossier d'audit",
    "ecriture-hors-du-dossier-d-audit": "Écriture hors du dossier d'audit",
    "ecriture-shell-hors-du-dossier-d-audit": "Écriture hors du dossier d'audit",
    "revue-lecture-hors-du-dossier-d-audit": "Lecture hors du dossier d'audit : validation humaine",
    "secrets-du-poste-d-audit": "Secrets du poste d'audit",
    "lire": "Lecture permise",
    "secrets": "Accès à un secret",
    "ecrire-dans-le-depot": "Écriture dans le dépôt",
    "executer-dans-le-depot": "Exécution dans le dépôt",
    "ecriture-hors-depot": "Écriture hors du dépôt",
    "ecriture-shell-hors-depot": "Écriture hors du dépôt",
    "suppression-hors-depot": "Suppression hors du dépôt",
    "reseau-autorise": "Destination réseau autorisée",
    "reseau-non-autorise": "Destination réseau non autorisée",
    "push-branche-protegee": "Envoi vers une branche protégée",
    "outil-mcp": "Outil MCP déclaré au mandat",
    "revue-outil-mcp": "Outil MCP non déclaré : validation humaine",
    "revue-git-push": "Envoi git : validation humaine",
    "revue-installation-de-dependance": "Installation d'une dépendance : validation humaine",
    "revue-suppression-recursive": "Suppression récursive : validation humaine",
    "revue-lecture-hors-depot": "Lecture hors du dépôt : validation humaine",
  });

  const ACTIONS = table({
    "gel": "Gel", "degel": "Dégel", "demande-degel": "Demande de dégel", "degel-propage": "Dégel propagé d'une autre instance",
    "demande-reactivation": "Demande de réactivation", "reactivation": "Réactivation d'un compte",
    "compte-suspendu": "Compte suspendu", "revue": "Réponse à une validation",
  });

  function titreRegle(regle) {
    const noms = String(regle || "").replace(/^journalisation:/, "").split(",").map((r) => r.trim()).filter(Boolean);
    if (!noms.length) return "Règle non indiquée";
    return noms.map((n) => REGLES[n] || n).join(" · ");
  }

  // --- Événements ---------------------------------------------------------------------
  /** Famille d'un événement : decision, reponse (issue humaine d'une revue), administration, observation. */
  function famille(e) {
    if (e.type === "decision") return "decision";
    if (e.type === "administration") return "administration";
    if (e.detail && e.detail.revue) return "reponse";
    return "observation";
  }

  /** Les ouvertures et fermetures de revue pilotent la file d'attente ; elles ne sont pas des lignes du flux. */
  const estLigne = (e) => e.type === "decision" || e.type === "observation" || e.type === "administration";

  /** Identité stable d'un événement : sa place au journal, sinon son contenu. */
  const cle = (e) => e.seq != null ? `${e.type}|${e.session}|${e.seq}` : `${e.type}|${JSON.stringify([e.horodatage, e.session, e.detail])}`;

  /** Référence au journal, ou null si le service ne l'a pas donnée. */
  const reference = (e) => e.seq != null && e.session ? `${e.session} #${e.seq}` : null;

  /** Ajoute des événements sans doublon, du plus récent au plus ancien, `max` au plus. */
  function fusionner(liste, nouveaux, max = 500) {
    const vus = new Set(liste.map(cle));
    const ajoutes = nouveaux.filter((e) => estLigne(e) && !vus.has(cle(e)) && vus.add(cle(e)));
    if (!ajoutes.length) return { liste, ajoutes: 0 };
    // Les nouveaux arrivent du plus ancien au plus récent. Tri stable : à heure égale, le
    // dernier arrivé est en tête (cet ordre ne prouve aucune causalité).
    const tout = ajoutes.reverse().concat(liste).sort((a, b) => b.horodatage - a.horodatage);
    return { liste: tout.slice(0, max), ajoutes: ajoutes.length };
  }

  const texteDe = (e) => {
    const d = e.detail || {}, o = e.origine || {};
    return [e.session, d.outil, d.verbe, d.action, d.ressource, d.regle, d.motif, d.compte, d.demandeur, d.approbateur, d.appel, o.point, o.agent]
      .filter((x) => x != null).join(" ").toLowerCase();
  };

  /** `types` : familles montrées en plus des décisions ; `verdict` : un seul verdict, ou null. */
  function filtrer(liste, { verdict = null, types = [], recherche = "" } = {}) {
    const q = recherche.trim().toLowerCase();
    return liste.filter((e) => {
      const f = famille(e);
      if (f === "decision" ? verdict && e.detail.verdict !== verdict : verdict || !types.includes(f)) return false;
      return !q || texteDe(e).includes(q);
    });
  }

  /**
   * Regroupe les observations voisines identiques (session, outil, opération, ressource). Une
   * décision, une réponse humaine ou un acte d'administration n'est jamais regroupé.
   */
  function regrouper(liste) {
    const groupes = [];
    for (const e of liste) {
      const d = e.detail || {}, g = groupes[groupes.length - 1];
      const id = famille(e) === "observation" ? JSON.stringify([e.session, d.outil, d.verbe, d.ressource, d.statut ?? null]) : null;
      if (id && g && g.id === id) { g.evenements.push(e); g.debut = Math.min(g.debut, e.horodatage); g.fin = Math.max(g.fin, e.horodatage); }
      else groupes.push({ id, evenements: [e], debut: e.horodatage, fin: e.horodatage });
    }
    return groupes;
  }

  /** Comptage : décisions par verdict, actes d'administration à part, demandes distinctes. */
  function compter(liste) {
    const c = { allow: 0, review: 0, deny: 0, gel: 0, total: 0, administration: 0, degels: 0, demandes: 0, sansIdentifiant: 0 };
    const demandes = new Set();
    for (const e of liste) {
      const d = e.detail || {}, f = famille(e);
      if (f === "administration") { c.administration++; if (d.action === "degel") c.degels++; }
      if (f !== "decision" || !ORDRE.includes(d.verdict)) continue;
      c[d.verdict]++; c.total++;
      if (d.appel) demandes.add(JSON.stringify([e.session, d.appel])); else c.sansIdentifiant++;
    }
    c.demandes = demandes.size;
    return c;
  }

  // --- Parts --------------------------------------------------------------------------
  /**
   * Parts par verdict sur le total des décisions. Sans décision, les parts sont indéfinies
   * (null), jamais nulles. Refus et gel restent séparés ; « refus ou gel » donne la somme,
   * qui est la définition du taux « refus » du service.
   */
  function parts(d) {
    const n = (k) => Number(d[k]) || 0;
    const total = ORDRE.reduce((s, k) => s + n(k), 0);
    const part = (x) => total ? x / total : null;
    return {
      total, vide: total === 0,
      lignes: ORDRE.map((k) => ({ verdict: k, n: n(k), part: part(n(k)) })),
      refus: part(n("deny")), gel: part(n("gel")),
      refusOuGel: { n: n("deny") + n("gel"), part: part(n("deny") + n("gel")), refus: n("deny"), gels: n("gel") },
    };
  }

  const nombre = (n) => n == null ? "—" : Number(n).toLocaleString("fr-FR");
  const pourcent = (x) => x == null ? "—" : (100 * x).toLocaleString("fr-FR", { maximumFractionDigits: 1 }) + " %";

  // --- Dégel et identités -------------------------------------------------------------
  /** Nom de personne probable derrière un compte (`sso:alice@exemple` et `Alice` se ressemblent). */
  const racineCompte = (c) => String(c || "").toLowerCase().replace(/^sso:/, "").replace(/@.*$/, "").trim();

  /**
   * Ce que dit un dégel journalisé. Le service contrôle que les deux **comptes** diffèrent
   * en quatre yeux ; il ne peut pas prouver que deux comptes sont deux personnes.
   */
  function identites(detail) {
    const { demandeur: a, approbateur: b } = detail || {};
    if (!a || !b) return { etat: "absent", ton: "review", texte: "Identités non fournies par le service" };
    if (a === b) {
      return detail.quatre_yeux === true
        ? { etat: "incoherent", ton: "deny", texte: `Incohérence : annoncé à quatre yeux, mais un seul compte (${a})` }
        : { etat: "seul", ton: "review", texte: `Un seul compte : ${a} a demandé et appliqué le dégel (mode seul)` };
    }
    if (racineCompte(a) === racineCompte(b)) return { etat: "proches", ton: "review", texte: `Deux comptes au nom proche : ${a}, puis ${b}. Confirmer qu'il s'agit de deux personnes` };
    return { etat: "distincts", ton: "allow", texte: `Deux comptes distincts : demandé par ${a}, approuvé par ${b}` };
  }

  // --- Preuve et collecte ---------------------------------------------------------------
  /**
   * État du contrôle du journal. `controle` : null (jamais demandé ici), { enCours },
   * { indisponible }, ou la réponse de /admin/verify.
   */
  function verification(controle) {
    if (!controle) return { etat: "non-verifie", ton: "review", nom: "Non vérifié" };
    if (controle.enCours) return { etat: "en-cours", ton: "neutre", nom: "Vérification en cours" };
    if (controle.indisponible) return { etat: "indisponible", ton: "review", nom: "Résultat indisponible" };
    if (controle.intact === false) return { etat: "echec", ton: "deny", nom: "Échec : journal rompu" };
    if (controle.intact !== true) return { etat: "indisponible", ton: "review", nom: "Résultat indisponible" };
    if (controle.scelles && controle.scelles.etat === "echec") return { etat: "echec", ton: "deny", nom: "Échec : scellés non conformes" };
    if (!controle.entrees) return { etat: "vide", ton: "neutre", nom: "Journal vide" };
    return { etat: "verifie", ton: "allow", nom: "Vérifié sur l'intervalle indiqué" };
  }

  /** Point de collecte : contrôle effectif, observation seule, ou état inconnu faute de signal. */
  function etatPoint(p) {
    if (p.mode === "journalisation") return { etat: "observation", ton: "review", nom: "Observation seule" };
    if (!p.dernier && !p.decisions) return { etat: "inconnu", ton: "neutre", nom: "État inconnu : aucun signal" };
    if (!p.decisions) return { etat: "inconnu", ton: "neutre", nom: "Signal reçu, aucune décision" };
    return { etat: "effectif", ton: "allow", nom: "Contrôle effectif" };
  }

  /**
   * Liaison avec le service. `flux` : le flux d'événements est ouvert ; `contact` : dernière
   * réponse du service (ms) ; `depuis` : début de la coupure.
   */
  function liaison({ flux, contact, depuis, maintenant, seuil = 75000 }) {
    if (!contact) return { etat: "attente", ton: "neutre", nom: "Connexion au service…" };
    if (!flux || maintenant - contact > seuil) return { etat: "interrompue", ton: "deny", nom: "Liaison interrompue", depuis: depuis || contact };
    return { etat: "directe", ton: "allow", nom: "En direct" };
  }

  /** Fenêtre d'autorisation de la fiche, comparée à l'heure du service. */
  function fenetre(f, horloge) {
    if (!f) return { etat: "absente", ton: "review", nom: "Aucune période déclarée au mandat" };
    const debut = Date.parse(f.debut), fin = Date.parse(f.fin);
    if (Number.isNaN(debut) || Number.isNaN(fin)) return { etat: "illisible", ton: "deny", nom: "Période illisible" };
    if (horloge < debut) return { etat: "a-venir", ton: "review", nom: "Pas encore ouverte" };
    if (horloge > fin) return { etat: "close", ton: "deny", nom: "Période close" };
    return { etat: "ouverte", ton: "allow", nom: "En cours" };
  }

  function duree(ms) {
    if (ms == null || Number.isNaN(ms)) return "—";
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ${String(Math.floor(s / 60) % 60).padStart(2, "0")} min`;
    return `${Math.floor(s / 86400)} j ${Math.floor(s / 3600) % 24} h`;
  }

  // --- Lecture d'une décision ------------------------------------------------------------
  /** Suite à donner. Un blocage attendu peut simplement être consigné. */
  function suite(e) {
    const d = e.detail || {}, f = famille(e);
    if (f === "administration") return d.action === "degel" ? "Contrôler les identités et le motif du dégel hors de l'interface : le service ne consigne pas de motif." : "Contrôler la trace d'administration au journal.";
    if (f === "reponse") return "Conserver la réponse avec la décision qu'elle concerne.";
    if (f === "observation") return "Aucune : observation rapportée par le point de collecte, sans décision.";
    if (d.verdict_calcule) return "Ce point est en journalisation : l'action est passée. Décider si le point doit repasser en filtrage.";
    return {
      allow: "Aucune. La décision est consignée au journal.",
      review: "Répondre à la demande si elle est encore en attente ; sans réponse dans le délai, elle est refusée.",
      deny: "Si ce refus est attendu, le consigner suffit. Sinon, comparer la demande au mandat signé.",
      gel: "Si ce blocage est attendu, le consigner suffit. Examiner le contexte avant toute demande de dégel : un dégel ne modifie pas le mandat.",
    }[d.verdict] || "Verdict inconnu de cette interface : consulter le journal.";
  }

  /** Demande et exécution : ce que l'on sait de l'application du verdict, par l'identifiant d'appel seul. */
  function application(e, liste) {
    const d = e.detail || {};
    if (!d.appel) return { etat: "non-relie", texte: "Non relié : la demande n'a pas d'identifiant d'appel" };
    const suites = liste.filter((x) => x.type === "observation" && x.session === e.session && x.detail && x.detail.appel === d.appel);
    const reponse = suites.find((x) => x.detail.revue);
    const compteRendu = suites.find((x) => !x.detail.revue && !x.detail.refus);
    return {
      etat: compteRendu ? "rapportee" : "non-confirmee", reponse: reponse || null, compteRendu: compteRendu || null,
      texte: compteRendu ? "Exécution rapportée par le point de collecte" : "Aucun compte rendu d'exécution reçu",
    };
  }

  return { table, VERDICTS, ORDRE, ACTIONS, titreRegle, famille, estLigne, cle, reference, fusionner, filtrer, regrouper, compter, parts,
    nombre, pourcent, identites, verification, etatPoint, liaison, fenetre, duree, suite, application };
})();
if (typeof module !== "undefined") module.exports = Modele;
