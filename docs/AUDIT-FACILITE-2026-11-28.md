# Audit de facilité d'usage : un seul administrateur par défaut

28 novembre 2026. Objectif fixé par le porteur : l'application doit être facile à
installer, découvrir et tester **par une seule personne**. Les options à plusieurs
administrateurs (double regard) doivent être **optionnelles** et activables plus tard,
avec un guide pour durcir.

## Constat avant correction

Une seule cause : la gouvernance imposait **deux personnes partout**.

| Où | Ce qui était imposé |
|---|---|
| `aplomb-core/src/gouvernance.rs` | `SEUIL_MIN = 2` : un fichier de confiance au seuil 1 était refusé, donc `serve` ne démarrait pas. |
| `aplomb init` | Refus à moins de deux `--membre` ; seuil 2 écrit en dur. |
| `aplomb-core/src/autorite.rs` | Dégel et réactivation **toujours** à deux comptes, sans réglage. Avec un compte seul, une session gelée **ne pouvait plus jamais être dégelée** (sauf redémarrage sans état partagé). |
| Messages | Hook, `admin`, aide de la CLI, Aplomb Watch : « deux comptes » partout. |
| Documentation | README (installation, administration, état du MVP), IDENTITE.md, et d'autres pages. |

Un utilisateur seul devait donc inventer une seconde identité (`--membre alice --membre bob`)
et garder les deux clés sur le même poste. C'est un double regard de façade, plus compliqué,
et pas plus sûr.

## Ce qui a changé

**Un seul réglage : le seuil du fichier de confiance.**
- **Seuil 1, mode seul**, le défaut d'`aplomb init` (sans option, le compte prend le nom
  d'utilisateur du poste). Une personne, opératrice et approbatrice, signe, gèle et dégèle.
- **Seuil 2 ou plus, quatre yeux.** Signer un mandat, dégeler et réactiver un compte
  demandent deux comptes distincts, comme avant. Durcir (geler) reste à une personne.

**Durcir en une commande** : `aplomb gouvernance quatre-yeux --membre bob`.
- Crée le compte de bob (approbateur), passe le seuil à 2.
- Recosigne les comptes et les mandats par les deux personnes.
- Dit de redémarrer `serve`, et de déplacer la clé de bob sur son poste.

**Guide dans Aplomb Watch : onglet « Configuration ».**
- Chaque option a son état, ce qu'elle apporte, ce qu'elle coûte et la commande à lancer.
- Les options sont classées en trois niveaux :
  - **essentiel** : points de collecte tous filtrés ;
  - **recommandé** : quatre yeux, juge, second facteur, notification des revues ;
  - **entreprise** : revue des comptes, SSO, SIEM, état partagé.
- L'« étape suivante » est mise en avant.
- En mode seul, l'en-tête affiche « Mode seul · durcir → », qui mène à ce panneau.

**Onglet « Points de collecte »** (option A).
- Schéma construit depuis le mandat actif : agent, chaque point, décision, monde extérieur.
  Chaque point est marqué filtré (trait plein) ou journalisé (pointillé), avec le nombre de
  décisions et de refus laissés passer.
- On bascule un point dans un brouillon et le schéma se redessine.
- « Préparer le mandat » rend le mandat modifié, à télécharger, et les commandes pour le
  cosigner, avec `--accepter-regression` si le brouillon assouplit.
- Rien n'est signé ni écrit depuis la page : les clés restent sur le poste des signataires.

**Le reste suit le seuil** : messages du hook et de `admin`, bouton « Dégeler », journal du
dégel (`quatre_yeux: false` quand la même personne dégèle seule), annonce au démarrage de
`serve`.

## Ce qui ne change pas, volontairement

- **Le dossier de preuves AI Act** ne déclare l'art. 14 (contrôle humain) « couvert » qu'à
  quatre yeux. Il reste « partiel » en mode seul, ce qui est la vérité. Les rapports
  DORA, ISO 42001 et NIS 2 suivent la même règle.
- **L'agent ne peut toujours pas signer** : le profil de code bloque `aplomb cosigner`,
  `init`, `admin`… En mode seul, c'est la principale barrière. Elle existait déjà : `init`
  mettait de toute façon les deux clés sur le même poste.
- **Repasser en mode seul** n'a pas de commande. Il faut modifier le fichier de confiance à
  la main, hors bande, ce qui est l'ancre de la gouvernance. `serve` annonce le mode à
  chaque démarrage.

## Restant

| Point | Statut |
|---|---|
| Docs secondaires (ETAT-PARTAGE, MODULES, ARCHITECTURES, ARCHITECTURE-MVP, AGENTS, SONDE, IDENTITE, FRAMEWORKS, site/index.html) | Mises à jour ; les audits antérieurs restent tels quels (historiques) |
| La skill `controle-alignement-ia-locale` dit encore « quatre yeux pour assouplir » | À mettre à jour par le porteur |
| Activer une option entreprise depuis Watch (aujourd'hui : la commande à lancer) | Volontaire : ces options se cosignent, donc pas depuis le navigateur |
| Le banc garde un scénario principal à deux membres (alice, bob) pour tester le double regard ; le mode seul a sa propre section | VÉRIFIÉ |
