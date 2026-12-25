# Refonte d'Aplomb Watch : note de migration

L'interface garde son adresse, ses liens de connexion, ses comptes et ses rôles. Aucune règle de
décision, signature ou écriture au journal ne change. Rien n'est à migrer : recompiler et relancer
`aplomb serve` suffit.

## Ce qui change à l'écran

| Vue | Changement |
|---|---|
| Vue d'ensemble | Nouvelle, vue d'accueil. Dernière décision et état courant séparés ; liste de ce qui manque |
| Mandat signé | Nouvelle. Autorisé, exclu et hors périmètre séparés ; paliers effectifs ; période en heure locale et texte signé |
| Flux en direct | Filtre par verdict ; administration et observations à part ; observations identiques et voisines regroupées, « Chronologie intégrale » les déplie ; fiche d'audit dans un volet |
| Vue chaînée | Une étape par ligne ; « Non relié » écrit en toutes lettres ; code HTTP nommé « transport » |
| Journal | Nouvelle. Présence, intégrité et couverture séparées ; identités des dégels |
| Gouvernance | Nombre et part ; refus, gel et « refus ou gel » séparés ; l'export est comparé au total affiché |
| Consommation | Jetons, coût, quotas et limites du conteneur séparés |
| Tableaux | Trois raccourcis de lecture ; ils ne changent aucun droit |
| Configuration | Le dégel y est. Les demandes en attente d'un second compte y figurent |
| Modules | Adaptateurs observés au journal, en plus du catalogue |
| Points de collecte | Trois états : contrôle effectif, observation seule, inconnu, avec dernier signal et délai ; schéma et brouillon conservés |

« Geler tout » et les demandes à valider restent visibles dans toutes les vues. Le bouton « Vérifier
le journal » est dans la vue Journal, le dégel dans Configuration.

## Décisions de conception

- **Valeurs hostiles.** Ressources, motifs et noms viennent d'un agent. Ils n'entrent dans la page que
  par `textContent`. La CSP interdit désormais les scripts en ligne (`script-src 'self'`) : d'où trois
  fichiers à part, embarqués dans le binaire. Les styles en ligne restent permis.
- **Pas d'état optimiste.** Un gel s'affiche quand le service l'a confirmé. Sans réponse, l'état
  précédent reste, avec son heure.
- **Lecture sans saut.** Quand une ligne est choisie ou la liste défilée, les arrivées attendent
  derrière « N nouvelles lignes ».
- **Demandes et décisions.** Une demande soumise à validation compte une fois, « À valider ». La
  réponse humaine est comptée à part. Un dégel n'est pas une décision.
- **Période vide.** Les parts sont « — », jamais 0 %.
- **Illustration.** Une seule, la paroi, dans le détail d'un gel : 2 Ko, embarquée dans la feuille de style.
- **Thème.** Celui du système à la première visite, puis le choix, gardé dans le navigateur.

## Ajouts au service (lecture seule, session exigée)

| Route | Ajout |
|---|---|
| `GET /admin/mandat` | Nouvelle : fiche du mandat actif |
| `GET /admin/verify` | `horodatage`, `intervalle`, `scelles` |
| `GET /admin/points` | `dernier` signal par point, `demarrage`, `horloge` ; l'API Docker filtrée est comptée |
| `GET /admin/etat` | `demarrage`, `horloge`, `historique_max` |
| `GET /admin/events` | `origine` de chaque décision ; `interruption` quand le direct a perdu des événements |

`/ui.css`, `/ui.js` et `/ui-modele.js` sont servis sans session, comme la page : ils ne contiennent
aucune donnée. Un proxy inverse qui filtre les chemins doit les laisser passer.

Défaut corrigé : dans la vue chaînée, une validation refusée ou expirée était marquée « exécutée ».

## Points de vocabulaire à trancher

- **Taux « refus ».** Le champ `taux.refus` du service, donc aussi la mesure `taux.refus` des panneaux
  et des agrégats signés, vaut (refus + gels) / décisions. C'est pourquoi un taux de 50 % peut
  s'afficher sans aucun refus strict. La définition est inchangée ; l'interface l'appelle « refus ou
  gel » et montre les deux parts. Le renommer dans l'API toucherait les agrégats déjà signés.
- **Même compte deux fois au dégel.** En quatre yeux, le service refuse que le demandeur approuve (403).
  En mode seul, un même compte apparaît deux fois : c'est la règle de ce mode, et la vue l'écrit.
  Le service compare des comptes, pas des personnes : une personne qui a deux comptes signés passe le
  contrôle. La vue signale les identifiants très proches ; seule la revue des comptes peut trancher.

## Tests

- `cargo test --workspace` : totaux du jeu synthétique (10 décisions, 5 dégels à part), scellés,
  paliers du mandat, absence d'insertion de HTML et d'adresse externe dans l'interface.
- `node --test crates/aplomb/ui-tests/modele.test.js` : les mêmes totaux côté écran, période vide,
  validation en attente, télémétrie interrompue, identités, journal non vérifié. `cargo test` le
  lance si Node est installé ; il est exigé en intégration continue.
- `scripts/banc.sh` : interface servie, CSP, fiche du mandat refusée sans session, contrôle du journal.
- À la main, sur une instance jetable : onze vues à 360, 720 (zoom de 200 % sur 1 440), 768, 1 024 et
  1 440 px, en clair et en sombre, sans débordement ; contrastes d'au moins 4,5:1 (mesurés à 1 440 px) ; clavier,
  valeur contenant du HTML, coupure et reprise. Ces parcours ne sont pas automatisés dans le dépôt.

## Limites et besoins côté service

| Manque | Effet dans l'interface | Besoin |
|---|---|---|
| Motif d'un gel ou d'un dégel | Dit qu'il n'est pas consigné | Champ `motif` signé, écrit au journal |
| Coûts | « Non fourni » | Tarifs datés, avec devise et source |
| Usage réel du conteneur | « Non mesuré » | Mesure au point de collecte |
| Interruptions par point | Seul le dernier signal est connu | Battement régulier de chaque point |
| Version des adaptateurs | « Non transmise » | Version envoyée à l'ouverture de session |
| Effet sur la cible | Compte rendu du point de collecte seulement | Preuve d'application indépendante |
| Compteurs et liste du flux | Repartent au démarrage ; 500 événements au plus | Lecture paginée du journal |
| Fil dans la vue chaînée | Absent ; il figure dans le flux | Champ `fil` dans `/admin/chaine` |

Autres limites : les signatures du mandat sont vérifiées au démarrage, pas en continu ; l'ancrage hors
ligne se contrôle avec `aplomb verify` ; après un redémarrage du service, il faut se reconnecter.
La capture `docs/img/watch-flux.png` du README montre encore l'ancienne interface.
