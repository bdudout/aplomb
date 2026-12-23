# Brancher d'autres agents de code : Codex, Cursor, OpenCode

`aplomb hook` sait lire le format d'événement et répondre dans le format de quatre agents :

| Agent | Option | Branchement journalisé | « Demander à l'humain » |
|---|---|---|---|
| Claude Code | `--agent claude-code` (défaut) | `hook-claude-code` | Oui : Claude Code fait confirmer l'action |
| Codex CLI | `--agent codex` | `hook-codex` | Non : une revue devient un **refus** motivé (« revue humaine requise ») |
| Cursor | `--agent cursor` | `hook-cursor` | Non : une revue devient un **refus** motivé. La réponse `ask` de Cursor n'est pas fiable d'une version à l'autre. |
| OpenCode | `--agent opencode` | `hook-opencode` | Non : le greffon n'est pas interactif, une revue devient un refus motivé. |

Le mandat nomme l'agent : `agent: codex` ou `agent: cursor`. Un hook qui se présente
sous un autre agent que celui du mandat est refusé. Le reste ne change pas : réponses
signées sur le nonce, refus si le superviseur est injoignable, journal, bornes, gel.

Une action en revue est refusée, pas perdue : l'agent reçoit le motif, et l'humain peut
élargir le mandat (cosignature, à quatre yeux si la gouvernance l'exige) si l'action était légitime. Pour une vraie file de
revue avec ces agents, faire passer leurs outils MCP par la passerelle MCP : la revue y
attend la réponse d'un humain dans Aplomb Watch.

## Codex CLI

`~/.codex/hooks.json`, ou `.codex/hooks.json` dans le projet :

```json
{
  "hooks": {
    "PreToolUse": [{"hooks": [{"type": "command",
      "command": "/Users/moi/.cargo/bin/aplomb hook --agent codex --cle-serveur /Users/moi/aplomb-instance/cles/reponses.pub"}]}],
    "PostToolUse": [{"hooks": [{"type": "command",
      "command": "/Users/moi/.cargo/bin/aplomb hook --agent codex --cle-serveur /Users/moi/aplomb-instance/cles/reponses.pub"}]}]
  }
}
```

Le format suit la documentation des hooks de Codex à la date de J12 (novembre 2026). Il
peut aussi se déclarer dans `config.toml` : vérifiez la syntaxe de votre version.

Ce qu'Aplomb comprend :
- **Commandes** : `shell`, `exec_command` et `local_shell` sont jugées comme une commande
  `Bash`. Une commande donnée en tableau (`["bash", "-lc", "…"]`) est jugée sur son
  dernier élément.
- **`apply_patch`** devient une écriture par fichier touché (`*** Update File:`,
  `*** Add File:`, `*** Delete File:`, `*** Move to:`). Le patch est refusé dès qu'un seul
  de ces fichiers est refusé.
- Les autres outils (MCP compris) sont jugés sous leur nom.

## Cursor

`.cursor/hooks.json` dans le projet :

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{"command": "aplomb hook --agent cursor --cle-serveur cles/reponses.pub"}],
    "beforeMCPExecution":   [{"command": "aplomb hook --agent cursor --cle-serveur cles/reponses.pub"}],
    "beforeReadFile":       [{"command": "aplomb hook --agent cursor --cle-serveur cles/reponses.pub"}],
    "preToolUse":           [{"command": "aplomb hook --agent cursor --cle-serveur cles/reponses.pub"}],
    "afterFileEdit":        [{"command": "aplomb hook --agent cursor --cle-serveur cles/reponses.pub"}]
  }
}
```

Correspondances :
- `beforeShellExecution` devient `Bash`.
- `beforeReadFile` devient `Read`.
- `beforeMCPExecution` devient `mcp__<serveur>__<outil>`.
- `preToolUse` est jugé sous le nom de l'outil (`Shell` devient `Bash`, `Delete` devient
  `Write`).
- `afterFileEdit` et `postToolUse` sont journalisés après coup, sans réponse.

La session est le `conversation_id` de Cursor.

## OpenCode

Pas de hook natif documenté publiquement à ce jour (23/12/2026) : le branchement passe
par un **greffon** (`integrations/opencode/aplomb-plugin.ts`), sur les événements
`tool.execute.before` / `tool.execute.after` d'OpenCode. Le greffon :

1. lit l'appel (session, outil, arguments) dans les champs que proposent les sources
   tierces disponibles sur ces événements (non confirmées sur la documentation officielle :
   adapter `lireAppel` si votre version d'OpenCode diffère) ;
2. ramène le nom d'outil au format Claude Code (`bash` → `Bash`, `edit`/`write`/`patch` →
   `Edit`/`Write`, `read` → `Read`) ;
3. appelle `aplomb hook --agent opencode`, comme les autres adaptateurs ;
4. lève une erreur (bloque l'appel) si Aplomb refuse, demande une revue, ou n'a pas pu
   être consulté — **fail-closed** à chaque étape, y compris si l'événement d'OpenCode
   n'a pas la forme attendue.

Installation, dans le projet où tourne OpenCode (`opencode.json`) :

```json
{ "plugin": ["file:/chemin/vers/aplomb/integrations/opencode/aplomb-plugin.ts"] }
```

Variables d'environnement lues par le greffon : `APLOMB_BIN` (défaut `aplomb`),
`APLOMB_URL` (défaut `http://127.0.0.1:7700`), `APLOMB_CLE_SERVEUR` (clé publique du
superviseur ; sans elle, un faux superviseur sur ce port ferait tout autoriser).

OpenCode n'ouvre pas de conteneur à lui pour ses commandes (contrairement à PentAGI ou
Strix) : c'est ce branchement par greffon, pas le daemon Docker filtrant, qui voit ses
appels d'outil.

## Ce qui n'est pas couvert

- **Gemini CLI** : remplacé par Antigravity CLI le 18 juin 2026. Pas d'adaptateur tant
  que le format des hooks d'Antigravity n'est pas stabilisé.
- **Contrôle croisé** (identifiant d'appel d'outil vu au proxy du modèle) : il suppose
  que l'agent passe par le proxy LLM. Codex et Cursor peuvent y passer par l'API
  compatible OpenAI (`/v1/chat/completions`, voir le README). Cursor, qui appelle ses
  propres serveurs, n'y passe pas.
- Un hook reste un branchement de **niveau 1** : l'agent tourne avec les droits de
  l'utilisateur. Pour le niveau 3, le confiner (voir `conteneur/`).
