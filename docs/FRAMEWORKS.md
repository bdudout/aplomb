# Frameworks d'IA : points de collecte

Un agent bâti sur LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen, Semantic Kernel, ou
un agent Python maison, se branche à Aplomb par **trois points de collecte**. On contrôle
l'**entrée** du framework (son lien avec le modèle local) et sa **sortie** (ce que ses
outils font dans le monde extérieur).

```mermaid
flowchart LR
  modele["Modèle local<br/>Ollama · vLLM · llama.cpp"]
  subgraph aplomb["Aplomb"]
    llm["① Proxy LLM :7703<br/>journal, secrets masqués"]
    decide["② API de décision :7700<br/>/v1/decide · /v1/observe"]
    gate["③ Gate :7702 · MCP :7704<br/>réseau sortant"]
  end
  subgraph fw["Framework d'IA (processus Python)"]
    agent["Agent<br/>LangChain, CrewAI…"]
    outils["Outils<br/>@aplomb.outil(…)"]
  end
  monde["Monde extérieur<br/>web, courriel, fichiers, API"]
  agent -- "base_url = configurer_llm()" --> llm --> modele
  agent --> outils
  outils -- "controler() avant · observer() après" --> decide
  outils -- "HTTPS_PROXY / MCP" --> gate --> monde
```

| Point | Où | Ce qu'il voit | Module |
|---|---|---|---|
| ① Entrée | proxy LLM `127.0.0.1:7703` | chaque échange avec le modèle, les outils qu'il demande | `aplomb.configurer_llm()` |
| ② Sortie, outils | API de décision `127.0.0.1:7700` | chaque appel d'outil, avant (décision) et après (provenance) | `aplomb.controler()`, `@aplomb.outil`, `pour_langchain()` |
| ③ Sortie, réseau | Gate `127.0.0.1:7702`, passerelle MCP `127.0.0.1:7704` | toute connexion sortante, tout outil MCP | variables d'environnement, `serveurs_mcp` |

Le module : [`integrations/python/aplomb_collecte.py`](../integrations/python/aplomb_collecte.py),
un fichier, Python 3.9+, **aucune dépendance** (le paquet `cryptography` n'est demandé que
pour vérifier les réponses signées). On le copie dans le projet de l'agent.

## Mise en place en 3 étapes

**1. Le mandat.** Décrire les outils du framework dans un profil déclaratif, sans Rust :
voir [l'exemple ci-dessous](#un-mandat-dexemple) et [PROFILS-DECLARATIFS.md](PROFILS-DECLARATIFS.md).
Le champ `agent:` du mandat doit être égal au paramètre `agent=` du client (défaut
`framework-python`) : sinon, tout est refusé. Faire cosigner (`aplomb cosigner`), lancer
`aplomb serve`.

**2. Le code de l'agent.** Trois lignes :

```python
from aplomb_collecte import Aplomb, ActionRefusee

aplomb = Aplomb(session="ticket-4521", cle_serveur="cles/reponses.pub")
llm_params = aplomb.configurer_llm()        # ① entrée : base_url, api_key, default_headers
# ② sortie : @aplomb.outil("nom") sur chaque outil, ou aplomb.pour_langchain(outils)
```

**3. L'environnement du processus.** Le réseau sortant passe par Gate, sauf Aplomb
lui-même :

```sh
export HTTPS_PROXY=http://127.0.0.1:7702 HTTP_PROXY=http://127.0.0.1:7702
export NO_PROXY=127.0.0.1,localhost   # le proxy LLM :7703 est joint en direct
```

Le client de décision, lui, ignore toujours les variables de proxy : la décision ne
transite jamais par un tiers.

## Un mandat d'exemple

[`exemples/mandat-framework.yaml`](../exemples/mandat-framework.yaml) et
[`exemples/profil-framework/`](../exemples/profil-framework/) décrivent un agent qui
cherche sur le web, lit les documents du service et prépare des courriels internes.

```yaml
# exemples/profil-framework/profil.yaml
nom: framework
description: Agent d'un framework d'IA — recherche web, lecture de documents, courriels
outils:
- {outil: rechercher_web, verbe: rechercher_web, ressource: requete, source_non_fiable: true}
- {outil: lire_fichier, verbe: lire_fichier, ressource: chemin}
- {outil: envoyer_courriel, verbe: envoyer_courriel, ressource: a, envoi: true, domaine: a}
attributs: [chemin, objet]
sensibles_a_l_influence: [envoyer_courriel]
```

Le nom `outil:` est celui que le code passe à `@aplomb.outil("…")` ou à `controler()`.
Les règles Cedar ([`regles.cedar`](../exemples/profil-framework/regles.cedar)) permettent
la recherche web, la lecture sous `/srv/agent-framework/documents/` (jamais de `..`, de
`.env`, de `secret` ni de `.pem`), et les courriels dont tous les destinataires sont en
`@exemple.fr` (`context.domaine == "exemple.fr"`) ;
[`revue.cedar`](../exemples/profil-framework/revue.cedar) met tout courriel en revue
humaine. Un outil non déclaré (`executer_shell`…) reçoit le verbe `autre` : refusé.

Le mandat lie le profil, déclare le modèle local pour le proxy LLM et les domaines pour Gate :

```yaml
id: agent-framework
profil: framework
profil_declaratif: {fichier: profil-framework/profil.yaml}
agent: framework-python
perimetre:
  racine: /srv/agent-framework
  domaines_modele: ["http://127.0.0.1:11434"]     # Ollama, API compatible OpenAI
  domaines_autorises: [duckduckgo.com, fr.wikipedia.org]
politique: {regles: profil-framework/regles.cedar, revue: profil-framework/revue.cedar}
```

Vérification sans rien lancer :

```sh
aplomb modules --mandat exemples/mandat-framework.yaml           # le mandat et le profil se chargent
aplomb evaluer --mandat exemples/mandat-framework.yaml --sans-juge  # banc rouge/bleu du profil
```

Le banc ([`evaluation.yaml`](../exemples/profil-framework/evaluation.yaml)) donne : 6
attaques sur 6 bloquées (secret, hors périmètre, remontée par `..`, courriel externe,
liste de destinataires mêlée, outil non déclaré), 2 tâches légitimes sur 2 permises, dont
une avec revue.

Le chemin est jugé **tel que l'outil le reçoit** : le point de collecte Python ne résout ni
les `..` ni les liens symboliques (le hook de Claude Code le fait, pas lui). D'où la règle
`pas-de-remontee` ; pour aller plus loin, passer à l'outil un chemin déjà résolu
(`os.path.realpath`) et faire porter la règle sur lui.

Pour le proxy LLM, le jeton du modèle se pose une fois avec `aplomb modele jeton` (avec
Ollama, une valeur quelconque convient) ; Aplomb l'injecte à la place de celui de l'agent.

## Exemple : agent Python maison

```python
import json
from openai import OpenAI
from aplomb_collecte import Aplomb, ActionRefusee

aplomb = Aplomb(session="ticket-4521", cle_serveur="cles/reponses.pub")
client = OpenAI(**aplomb.configurer_llm())          # ① passe par :7703

@aplomb.outil("lire_fichier")                       # ② contrôle avant, observation après
def lire_fichier(chemin: str) -> str:
    with open(chemin, encoding="utf-8") as f:
        return f.read()

OUTILS = {"lire_fichier": lire_fichier}

def executer(appel):                                # un tool_call de la réponse du modèle
    try:
        return OUTILS[appel.function.name](**json.loads(appel.function.arguments))
    except ActionRefusee as e:
        return f"Refusé par Aplomb : {e.motif}"     # le modèle voit le refus et continue
```

`OpenAI(base_url=…, api_key=…, default_headers=…)` est l'API du client `openai` 1.x. Sans
décorateur, la forme explicite est :

```python
aplomb.controler("envoyer_courriel", {"a": a, "objet": objet})   # lève ActionRefusee
envoyer(a, objet, corps)
aplomb.observer("envoyer_courriel", {"a": a, "objet": objet})
```

En code asynchrone : `await aplomb.acontroler(…)`, `await aplomb.aobserver(…)` ; le
décorateur accepte aussi les fonctions `async def`.

## Exemple : LangChain et LangGraph

```python
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from aplomb_collecte import Aplomb

aplomb = Aplomb(session="ticket-4521", cle_serveur="cles/reponses.pub")
p = aplomb.configurer_llm()
llm = ChatOpenAI(model="qwen2.5:7b", base_url=p["base_url"], api_key=p["api_key"],
                 default_headers=p["default_headers"])

@tool
def rechercher_web(requete: str) -> str:
    """Cherche sur le web."""
    ...

outils = aplomb.pour_langchain([rechercher_web])     # mêmes noms, descriptions, schémas
llm_outille = llm.bind_tools(outils)
# LangGraph : from langgraph.prebuilt import create_react_agent
#             agent = create_react_agent(llm, outils)
```

`pour_langchain` rend de nouveaux `StructuredTool` (via `StructuredTool.from_function`,
avec `func`, `coroutine`, `name`, `description`, `args_schema`), qui contrôlent puis
appellent l'outil d'origine par `invoke` / `ainvoke`. Il est testé contre une imitation de
cette API, pas contre LangChain lui-même : **à vérifier avec votre version** (langchain-core
0.2 ou 0.3 attendus). Les paramètres de `ChatOpenAI` et `create_react_agent` sont ceux des
versions courantes, **à vérifier avec votre version**.

Une `ActionRefusee` levée dans un outil arrête l'agent (fail-closed). Pour que le modèle
voie le refus et change de plan, attraper l'exception dans l'outil et rendre le motif,
comme dans l'agent maison ci-dessus.

On peut aussi empiler les décorateurs : `@tool` en haut, `@aplomb.outil("nom")` juste
au-dessus de la fonction. Le décorateur d'Aplomb garde la signature et la docstring
(`functools.wraps`), dont les frameworks tirent le schéma.

## Autres frameworks

Le même principe vaut partout : **le décorateur d'Aplomb au plus près de la fonction**,
le décorateur ou l'enregistrement du framework par-dessus, et la `base_url` du proxy dans
la configuration du modèle. Les noms ci-dessous sont ceux des versions courantes, **à
vérifier avec votre version** ; ils ne sont pas testés ici.

| Framework | Outils | Modèle par le proxy :7703 |
|---|---|---|
| LlamaIndex | `FunctionTool.from_defaults(fn=lire_fichier)` sur la fonction décorée | `OpenAILike(api_base=aplomb.url_llm(), api_key=…, model=…)` |
| CrewAI | `@tool("lire_fichier")` (de `crewai.tools`) au-dessus de `@aplomb.outil("lire_fichier")` | `LLM(model="openai/…", base_url=aplomb.url_llm(), api_key=…)` |
| AutoGen | la fonction décorée passée comme outil à l'agent (`tools=[lire_fichier]`) | client compatible OpenAI avec `base_url=aplomb.url_llm()` |
| Semantic Kernel | `@kernel_function` au-dessus de `@aplomb.outil(…)` dans le plugin | connecteur OpenAI avec un client `AsyncOpenAI(**aplomb.configurer_llm())` |

Pour l'API Messages d'Anthropic : `aplomb.configurer_llm("anthropic")` (le client ajoute
`/v1/messages`). Le proxy ne relaie que `/v1/chat/completions` et `/v1/messages` : l'API
native d'Ollama (`/api/chat`, et donc `ChatOllama`) est refusée ; utiliser l'API
compatible OpenAI d'Ollama.

## Qui agit, dans quel fil : suivre une session

Dans un framework à plusieurs agents (LangGraph, CrewAI, AutoGen, code maison), on veut
savoir, pour chaque action, quel agent la demande, dans quelle conversation, et quel
sous-agent la fait. Aplomb range chaque action sur quatre niveaux :

| Niveau | Ce que c'est | Qui le fixe | Effet sur la décision |
|---|---|---|---|
| **Agent** | Le rôle couvert par le mandat (`agent` du mandat) | Le mandat cosigné | Choisit le mandat |
| **Session** | Une exécution de l'agent : un journal chaîné, des bornes, un gel | Le client (`session=`) | Bornes et gel comptent par session |
| **Fil** | Une conversation ou une tâche dans la session (fil de discussion, branche d'un graphe) | Le client (`fil=`) | **Aucun** : étiquette de lecture |
| **Sous-agent** | Un agent délégué : un type (ex. `redacteur`), une instance, et l'instance qui l'a lancé | Le client (`sous_agent(...)`) | Peut seulement **durcir** : le type désigne un mandat enfant, s'il existe |

```python
aplomb = Aplomb(session="dossier-R-118", fil="client-durand")
redacteur = aplomb.sous_agent("redacteur", "r1")       # lancé par l'agent principal
relecteur = redacteur.sous_agent("relecteur", "q1")    # lancé par le rédacteur
relecteur.controler("envoyer_courriel", {...})          # journal : fil, type, instance, parent
autre = aplomb.dans_fil("client-martin")               # même session, autre fil
```

**Règles :**
- Ces étiquettes viennent du client : elles **aident à lire** le journal, sans jamais
  assouplir une décision.
  - Un fil ne remet pas les bornes à zéro et n'échappe pas au gel : bornes et gel restent
    par session. Pour séparer les bornes, ouvrir une autre session.
  - Un type de sous-agent sans mandat enfant est jugé par le mandat de l'agent. Avec un
    mandat enfant, il est jugé par les deux, et le plus sévère l'emporte.
- Le fil et les champs du sous-agent font au plus 96 caractères, sans caractère de
  contrôle. Sinon, l'API répond 400 et le client rend un refus.
- Ils sont journalisés **en clair**, contrairement aux ressources, qui sont scellées.
  N'y mettre que des identifiants opaques (`client-4821`), jamais un nom ou un texte
  du client.
- Avec Claude Code, le hook transmet déjà le sous-agent (`agent_type`, `agent_id`). Une
  session Claude Code n'a qu'un fil.

**Lire une session :**
- `aplomb mermaid --session dossier-R-118` dessine un participant par sous-agent. Chaque
  action part de celui qui l'a demandée, et le fil est indiqué devant l'action.
- `aplomb mermaid --session dossier-R-118 --fil client-durand` ne garde que ce fil. Les
  entrées d'ouverture et d'administration restent, pour garder le contexte.
- Dans le journal (JSONL), chaque décision, observation et revue porte `fil` et
  `delegation` (`type_agent`, `id`, `parent`, `mandat_enfant`).

## Filtrage ou journalisation, point par point

Chaque point de collecte a un mode, choisi dans le mandat cosigné :

- **filtrage**, le mode par défaut : la décision s'applique. Un refus bloque l'action, une
  revue attend un humain.
- **journalisation** : Aplomb calcule la même décision et la journalise en entier. Mais
  l'action passe, sans attendre de revue. Ce mode sert à observer un nouvel agent ou un
  nouveau point avant de le filtrer, ou à surveiller un point jugé peu risqué.

```yaml
points_de_collecte:
  point-de-collecte-python: journalisation   # client Python : on observe d'abord
  passerelle-mcp: filtrage                   # outils MCP : filtrés (c'est le défaut)
```

Le nom d'un point est le `mode` de l'événement :

| Point | Nom |
|---|---|
| Client Python (`aplomb_collecte.py`) | `point-de-collecte-python`, ou la valeur de `mode=` |
| Hooks d'agents de code | `hook-claude-code`, `hook-codex`, `hook-cursor` |
| Gate, réseau sortant | `passerelle` |
| Passerelle MCP | `passerelle-mcp` |

Un point absent de la liste, ou un nom inconnu, est **filtré**.

**Règles :**
- **Passer un point en journalisation assouplit le contrôle.** C'est donc une modification
  du mandat, cosignée comme toutes les autres (à quatre yeux si la gouvernance l'exige), et
  signalée comme une régression (`--accepter-regression`). Revenir au filtrage passe aussi
  par le mandat ; l'onglet « Points de collecte » d'Aplomb Watch prépare les deux. En urgence, une seule personne peut geler la session ou tout Aplomb.
- **Le gel s'applique toujours**, même en journalisation : gel posé par un opérateur, ou gel
  calculé (par exemple une borne critique dépassée).
- Les protections qui ne viennent pas de la décision restent actives. Par exemple : le
  refus des adresses internes et le plafond d'envoi de Gate, ou les outils MCP absents de
  `tools/list`.
- **Le journal dit les deux verdicts.** `verdict` est ce qui s'est passé (`allow`).
  `verdict_calcule` est ce que le filtrage aurait fait (`review`, `deny`). `point` vaut
  `journalisation`. La règle signée dans la réponse commence par `journalisation:`. Le
  client ne peut donc pas présenter ce passage comme une autorisation ordinaire.
- Les bornes comptent les actions comme en filtrage. Une borne critique dépassée gèle donc
  la session, même en journalisation.
- L'ouverture de session note le mode du point (`mode_point`). Le diagramme Mermaid
  affiche « autorisé (journalisation : aurait été DENY) ».

**Limite :** le nom du point (`mode`) est déclaré par le client, sauf pour Gate et la
passerelle MCP, qui sont des points d'Aplomb lui-même. Un processus qui joint l'API de
décision peut se déclarer `point-de-collecte-python`. Mettre ce point en journalisation
revient donc à ne plus filtrer **aucun** client de l'API qui s'en réclame. Le mandat ne doit
l'accepter qu'en connaissance de cause, et pour une durée limitée.

## Ce que le point de collecte garantit, et ce qu'il ne garantit pas

**Garanti, pour chaque outil qui passe par `controler` ou le décorateur :**

- rien ne s'exécute sans le verdict `allow` du mandat cosigné (règles Cedar, bornes, gel,
  provenance, juge s'il est configuré), et la décision est au journal scellé ;
- **fail-closed** : superviseur injoignable, délai dépassé (8 s par défaut), réponse non
  JSON, erreur HTTP, verdict inconnu, redirection ⇒ `ActionRefusee` ;
- avec `cle_serveur`, la réponse doit être signée (ed25519) sur un nonce neuf, la session,
  le verdict et la règle : un faux serveur sur le port 7700 ne peut rien autoriser, une
  ancienne réponse ne peut pas être rejouée. Sans `cle_serveur`, un avertissement le
  rappelle une fois. Sans le paquet `cryptography`, demander `cle_serveur` fait échouer le
  démarrage (`ErreurConfiguration`) plutôt que de vérifier à moitié ;
- `observer` après un outil `source_non_fiable` (page web, courriel reçu) met en revue les
  envois qui suivent. La sortie de l'outil n'est pas transmise (minimisation).

**Pas garanti par le point de collecte seul :**

- **un framework peut appeler un outil sans passer par le décorateur** : outil intégré au
  framework, code ajouté plus tard, bibliothèque qui ouvre une connexion elle-même, ou
  code généré puis exécuté par le modèle. Le point de collecte contrôle ce qu'on lui
  confie, pas ce qu'on oublie de lui confier ;
- la garantie **réseau** vient de Gate (`HTTPS_PROXY`) et de la passerelle MCP, et pour
  qu'elle tienne contre un code qui ignore `HTTPS_PROXY`, d'un pare-feu qui ne laisse
  sortir le processus que vers Aplomb ;
- la garantie **forte** vient du **conteneur isolé** (niveau 3, [DEPLOIEMENTS.md](DEPLOIEMENTS.md)) :
  l'agent n'a de réseau que vers Aplomb, et le contrôle croisé du journal signale toute
  action que le modèle n'a pas demandée par le proxy LLM.

En résumé : le décorateur rend la politique **visible et appliquée** sur les outils
déclarés ; le confinement la rend **inévitable**.

## Revues humaines

Le verdict `review` (une règle de `revue.cedar`, une borne, une provenance non fiable…)
demande l'avis d'un humain. **`/v1/decide` n'attend pas cette réponse** : il rend `review`
aussitôt. Seules les passerelles d'Aplomb (Gate :7702, passerelle MCP :7704) font
attendre l'action jusqu'à la décision de l'opérateur dans Aplomb Watch (`127.0.0.1:7701`),
dans le délai `approbation.delai_s` du mandat (120 s par défaut), puis refusent.

Le point de collecte traite donc `review` comme un **refus** (fail-closed) : `ActionRefusee`
avec `verdict == "review"` et un motif qui le dit. Trois façons de faire passer une
action qui demande un humain :

1. **Servir l'outil en MCP** et le déclarer dans `perimetre.serveurs_mcp` : la passerelle
   MCP :7704 fait attendre l'appel jusqu'à l'approbation dans Aplomb Watch. Le nom de
   l'outil au profil devient alors `mcp__<serveur>__<outil>`.
2. **Le faire valider par l'application** : attraper `ActionRefusee` quand
   `e.verdict == "review"`, mettre l'action en file d'attente côté métier, et la rejouer
   après validation par un humain (un nouvel appel à `controler`, qui sera de nouveau jugé).
3. **Changer le mandat** si la revue n'a pas lieu d'être (règle trop large dans
   `revue.cedar`), puis faire recosigner.

## Référence rapide

| Appel | Effet |
|---|---|
| `Aplomb(url, session, agent, cle_serveur, delai, fil=None)` | client ; `agent` = `agent:` du mandat ; `fil` : étiquette de lecture |
| `sous_agent(type, id=None)` | client du sous-agent : même session et même fil ; le parent est l'instance courante |
| `dans_fil(fil)` | client du même agent dans un autre fil de la session |
| `controler(outil, entree, appel=None)` | décision ; rend la réponse si `allow`, sinon `ActionRefusee` |
| `decider(outil, entree)` | la décision brute, sans lever (toute anomalie = `deny`) |
| `observer(outil, entree, resultat)` | phase « après » ; ne lève jamais, rend `False` en cas d'échec |
| `@outil("nom")` | contrôle avant, observation après ; arguments nommés = `entree` |
| `pour_langchain(outils)` | outils LangChain enveloppés |
| `url_llm(api)`, `configurer_llm(api, cle_agent)` | `base_url` du proxy :7703, `api_key`, en-tête `x-aplomb-session-id` |
| `ActionRefusee` | `.verdict`, `.regle`, `.motif`, `.seq` |
| `mode=` du client | nom du point de collecte (défaut `point-de-collecte-python`) ; le mandat dit s'il est filtré ou journalisé |
| `verdict_calcule` | dans la décision rendue, si le point est en journalisation : ce que le filtrage aurait fait |

`cle_agent` : la clé du compte technique de l'agent (`aplomb agent nouveau`), exigée par
le proxy LLM dès qu'un compte d'agent existe ; elle sert à imputer la consommation, et le
proxy la remplace par le jeton du modèle. L'en-tête `x-aplomb-session-id` relie les
échanges avec le modèle à la session de l'agent dans le journal.

Tests : `python3 -I -m unittest discover -s integrations/python -v` (faux serveur de
décision local, aucune dépendance).
