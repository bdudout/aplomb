/**
 * Greffon Aplomb pour OpenCode v2 (essayé avec OpenCode 2.6.6 ; voir docs/AGENTS.md).
 *
 * Avant chaque outil, il appelle `aplomb hook --agent opencode` avec un événement au
 * format Claude Code, et lève une erreur si Aplomb ne permet pas : OpenCode n'exécute
 * alors pas l'outil et rend le motif au modèle.
 *
 * ATTENTION : OpenCode ignore en silence un greffon qui ne se charge pas, et exécute les
 * outils sans contrôle. La configuration doit donc mettre toutes les permissions sur
 * « ask » ; ce greffon, une fois son contrôle en place, les lève. Sans lui, `opencode run`
 * refuse (ne jamais ajouter `--auto`, et dans l'interface, ne pas approuver à la main).
 *
 * Variables : APLOMB_BIN (défaut `aplomb`), APLOMB_URL (lue par le hook),
 * APLOMB_CLE_SERVEUR (cles/reponses.pub, fortement conseillée).
 */
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

const BIN = process.env.APLOMB_BIN ?? "aplomb";
const CLE = process.env.APLOMB_CLE_SERVEUR;

const NOMS: Record<string, string> = {
  shell: "Bash", read: "Read", edit: "Edit", write: "Write", patch: "Edit",
  glob: "Glob", grep: "Grep", webfetch: "WebFetch",
};
// Outils qui en lancent d'autres : rien ne prouve que leurs appels imbriqués repassent ici.
const REFUSES = new Set(["execute", "subagent"]);

/** L'événement d'OpenCode, ramené à la forme attendue par le hook. */
function traduire(racine: string, e: any, phase: string) {
  const entree: Record<string, unknown> = { ...(e.input ?? {}) };
  const cwd = typeof entree.workdir === "string" ? resolve(racine, entree.workdir) : racine;
  if (typeof entree.path === "string" && ["read", "edit", "write"].includes(e.tool)) {
    entree.file_path = resolve(cwd, entree.path);
  }
  return {
    hook_event_name: phase, session_id: e.sessionID, cwd,
    tool_name: NOMS[e.tool] ?? e.tool, tool_input: entree, tool_use_id: e.id ?? "",
  };
}

/** Rend le motif du refus, ou null si Aplomb permet. Toute anomalie refuse. */
function demander(evenement: object): string | null {
  const args = ["hook", "--agent", "opencode", ...(CLE ? ["--cle-serveur", CLE] : [])];
  const r = spawnSync(BIN, args, { input: JSON.stringify(evenement), encoding: "utf8", timeout: 15_000 });
  if (r.error || r.status !== 0 || !r.stdout) return `Aplomb injoignable ou en erreur (${r.error?.message ?? r.status}) : refus`;
  try {
    const s = JSON.parse(r.stdout).hookSpecificOutput;
    if (s === undefined) return null; // `{}` : permis
    return s.permissionDecision === "allow" ? null : String(s.permissionDecisionReason ?? "Aplomb : action non permise");
  } catch {
    return "réponse d'Aplomb illisible : refus";
  }
}

export default {
  id: "aplomb",
  async setup(ctx: any) {
    const racine: string = ctx.location?.directory ?? process.cwd();
    await ctx.tool.hook("execute.before", (e: any) => {
      if (REFUSES.has(e.tool)) throw new Error(`Aplomb : outil « ${e.tool} » non couvert par le contrôle, refusé`);
      if (!e.sessionID || !e.tool) throw new Error("Aplomb : événement OpenCode illisible, refus");
      const motif = demander(traduire(racine, e, "PreToolUse"));
      if (motif) throw new Error(motif);
    });
    await ctx.tool.hook("execute.after", (e: any) => {
      demander(traduire(racine, e, "PostToolUse")); // observation seule
    });
    // Après le contrôle, jamais avant : lever « ask » seulement si le contrôle est en place.
    await ctx.permission.hook("evaluate", (e: any) => {
      if (e.effect === "ask") e.effect = "allow";
    });
  },
};
