/**
 * Greffon OpenCode pour Aplomb (branchement niveau 1, voir docs/AGENTS.md).
 *
 * Appelle `aplomb hook --agent opencode` avant chaque outil, avec un événement déjà
 * ramené au format Claude Code (`tool_name` en `Bash`/`Edit`/`Write`/`Read`, `tool_input`
 * dans sa forme habituelle) : la traduction des noms propres à OpenCode se fait ici, pas
 * côté Rust, pour qu'une seule correction suffise si l'API d'OpenCode change.
 *
 * Fail-closed : hook Aplomb injoignable, réponse illisible, ou champ attendu absent →
 * l'appel est bloqué (on lève une erreur), jamais laissé passer en silence.
 *
 * Incertitude déclarée : la forme exacte de `tool.execute.before` (noms des champs
 * d'entrée et de sortie) n'est pas prise sur la documentation officielle d'OpenCode, qui
 * ne la publie pas en clair à ce jour (23/12/2026), mais sur des sources tierces. Si
 * `input`/`output` diffèrent chez vous, ajuster `lireAppel` et `lireArgs` : le reste du
 * greffon n'a pas à changer.
 *
 * Installation : copier ce fichier dans `.opencode/plugin/aplomb-plugin.ts` du projet
 * (ou le dossier de greffons global d'OpenCode), ou le référencer dans `opencode.json` :
 *   { "plugin": ["file:./integrations/opencode/aplomb-plugin.ts"] }
 *
 * Variables d'environnement :
 *   APLOMB_URL          adresse du cœur de décision (défaut http://127.0.0.1:7700)
 *   APLOMB_CLE_SERVEUR  chemin de la clé publique du superviseur (cles/reponses.pub) ;
 *                       fortement conseillé, sinon un faux superviseur sur ce port ferait
 *                       tout autoriser.
 */
import { spawnSync } from "node:child_process";

const APLOMB_BIN = process.env.APLOMB_BIN ?? "aplomb";
const APLOMB_URL = process.env.APLOMB_URL;
const APLOMB_CLE_SERVEUR = process.env.APLOMB_CLE_SERVEUR;

// OpenCode nomme ses outils en minuscules ; le profil « code » d'Aplomb attend les noms
// de Claude Code. Rien d'autre à traduire : tool_input garde sa forme.
const NOMS_OUTIL: Record<string, string> = {
  bash: "Bash",
  edit: "Edit",
  write: "Write",
  read: "Read",
  patch: "Edit",
  apply_patch: "Edit",
  glob: "Glob",
  grep: "Grep",
  webfetch: "WebFetch",
};

function nomClaudeCode(nomOpenCode: string): string {
  return NOMS_OUTIL[nomOpenCode] ?? nomOpenCode;
}

interface Appel {
  session: string;
  outil: string;
  appel: string;
  args: Record<string, unknown>;
}

/** Lit ce dont Aplomb a besoin dans les objets `input`/`output` du greffon, par les noms
 * de champ documentés ailleurs (communauté, pas la source officielle) : `sessionID` ou
 * `session.id`, `callID` ou `id`, `tool` ou `name`. Rend `null` si rien n'est lisible,
 * pour que l'appelant refuse plutôt que de deviner. */
function lireAppel(input: unknown, output: unknown): Appel | null {
  const i = (input ?? {}) as Record<string, unknown>;
  const o = (output ?? {}) as Record<string, unknown>;
  const session = (i.sessionID ?? (i.session as { id?: string } | undefined)?.id) as string | undefined;
  const outilBrut = (i.tool ?? i.name) as string | undefined;
  const appel = (i.callID ?? i.id) as string | undefined;
  const args = (o.args ?? i.args ?? {}) as Record<string, unknown>;
  if (!session || !outilBrut) return null;
  return { session, outil: nomClaudeCode(outilBrut), appel: appel ?? "", args };
}

/** Lance `aplomb hook`, fail-closed sur toute anomalie (pas de verdict net ⇒ refus). */
function demanderAplomb(cwd: string, appel: Appel, apres: boolean): { bloque: boolean; motif: string } {
  const evenement = {
    hook_event_name: apres ? "PostToolUse" : "PreToolUse",
    session_id: appel.session,
    cwd,
    tool_name: appel.outil,
    tool_input: appel.args,
    tool_use_id: appel.appel,
  };
  const args = ["hook", "--agent", "opencode"];
  if (APLOMB_URL) args.push("--url", APLOMB_URL);
  if (APLOMB_CLE_SERVEUR) args.push("--cle-serveur", APLOMB_CLE_SERVEUR);
  const r = spawnSync(APLOMB_BIN, args, { input: JSON.stringify(evenement), encoding: "utf8", timeout: 15_000 });
  if (r.error || r.status !== 0 || !r.stdout) {
    return { bloque: true, motif: `Aplomb injoignable ou en erreur (${r.error?.message ?? r.status}) : fail-closed` };
  }
  let reponse: Record<string, unknown>;
  try {
    reponse = JSON.parse(r.stdout);
  } catch {
    return { bloque: true, motif: "réponse d'Aplomb illisible : fail-closed" };
  }
  const sortie = (reponse.hookSpecificOutput ?? {}) as Record<string, unknown>;
  const decision = sortie.permissionDecision as string | undefined;
  if (decision === "deny" || decision === "ask") {
    return { bloque: true, motif: String(sortie.permissionDecisionReason ?? "Aplomb : action non permise") };
  }
  return { bloque: false, motif: "" };
}

/** Type `Plugin` d'OpenCode ; non importé ici pour ne dépendre d'aucune version précise
 * du SDK de greffon — la forme attendue (un objet de hooks par nom) reste la même. */
export const AplombPlugin = async ({ directory }: { directory?: string } = {}) => {
  const cwd = directory ?? process.cwd();
  return {
    "tool.execute.before": async (input: unknown, output: unknown) => {
      const appel = lireAppel(input, output);
      if (!appel) {
        throw new Error("Aplomb : événement OpenCode illisible (session ou outil absent) : fail-closed");
      }
      const { bloque, motif } = demanderAplomb(cwd, appel, false);
      if (bloque) throw new Error(`Aplomb : ${motif}`);
    },
    "tool.execute.after": async (input: unknown, output: unknown) => {
      const appel = lireAppel(input, output);
      if (appel) demanderAplomb(cwd, appel, true); // observation seule ; jamais bloquant
    },
  };
};

export default AplombPlugin;
