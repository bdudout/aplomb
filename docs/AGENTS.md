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

## OpenCode (v2)

Le branchement passe par un **greffon**, `integrations/opencode/index.ts`, essayé avec
OpenCode 2.6.6. Il appelle `aplomb hook --agent opencode` avant chaque outil et lève une
erreur si Aplomb ne permet pas : l'outil n'est pas exécuté, le motif revient au modèle.

**OpenCode ignore en silence un greffon qui ne se charge pas**, et exécute alors les outils
sans contrôle (constaté avec un greffon volontairement cassé). La configuration doit donc
mettre toutes les permissions sur `ask` ; le greffon les lève une fois son contrôle en
place. Sans lui, `opencode run` refuse. Ne jamais ajouter `--auto` ; dans l'interface, ne
pas approuver à la main une demande de permission.

Configuration, **hors du dossier de travail de l'agent** (`~/.config/opencode/opencode.json`) :

```json
{ "plugins": ["/chemin/vers/aplomb/integrations/opencode"],
  "permissions": [{ "action": "*", "resource": "*", "effect": "ask" }] }
```

Un `opencode.json` écrit dans le projet peut encore changer ces réglages au lancement
suivant : le mandat ne devrait pas laisser l'agent le modifier sans revue.

Variables : `APLOMB_BIN` (défaut `aplomb`), `APLOMB_URL`, `APLOMB_CLE_SERVEUR`.

Les outils `subagent` et `execute` (mode code) sont refusés par le greffon : rien ne montre
que leurs appels imbriqués repassent par le contrôle.

## Ce qui n'est pas couvert

- **Gemini CLI** : remplacé par Antigravity CLI le 18 juin 2026. Pas d'adaptateur tant
  que le format des hooks d'Antigravity n'est pas stabilisé.
- **Contrôle croisé** (identifiant d'appel d'outil vu au proxy du modèle) : il suppose
  que l'agent passe par le proxy LLM. Codex et Cursor peuvent y passer par l'API
  compatible OpenAI (`/v1/chat/completions`, voir le README). Cursor, qui appelle ses
  propres serveurs, n'y passe pas.
- Un hook reste un branchement de **niveau 1** : l'agent tourne avec les droits de
  l'utilisateur. Pour le niveau 3, le confiner (voir `conteneur/`).
