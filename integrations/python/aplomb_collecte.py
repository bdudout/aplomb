"""Points de collecte Aplomb pour les frameworks d'IA en Python.

LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen, Semantic Kernel ou agent maison :
le framework est pris entre deux points de collecte.

- **Entrée** (lien avec le modèle) : le client du modèle (OpenAI, Anthropic, Ollama en
  API compatible OpenAI) parle au proxy LLM d'Aplomb (:7703) ; voir `Aplomb.configurer_llm`.
- **Sortie** (monde extérieur) : chaque outil est contrôlé avant exécution par
  `POST /v1/decide` et observé après par `POST /v1/observe` ; voir `Aplomb.controler`,
  `Aplomb.observer`, le décorateur `Aplomb.outil` et `Aplomb.pour_langchain`.

Sans dépendance (bibliothèque standard, Python 3.9+). La vérification des réponses
signées (`cle_serveur`) demande le paquet `cryptography`.

**Fail-closed** : superviseur injoignable, délai dépassé, réponse non JSON, verdict
inconnu, signature invalide ⇒ `ActionRefusee`. Seul le verdict `allow` laisse passer.
Le verdict `review` est un refus ici : `/v1/decide` ne fait pas attendre la réponse
humaine (seules les passerelles d'Aplomb le font). Voir docs/FRAMEWORKS.md.
"""
import asyncio
import copy
import functools
import inspect
import json
import os
import secrets
import socket
import unicodedata
import urllib.error
import urllib.request
import uuid
import warnings
from typing import Any, Callable, Dict, Iterable, List, Optional

__all__ = ["Aplomb", "ActionRefusee", "ErreurConfiguration", "message_signe", "configurer_llm"]

URL_DECISION = "http://127.0.0.1:7700"
URL_LLM = "http://127.0.0.1:7703"
# Le proxy LLM lit la session de l'agent dans le premier en-tête dont le nom contient
# « session-id » (crates/aplomb/src/modele.rs) ; il la note au journal de chaque échange.
ENTETE_SESSION = "x-aplomb-session-id"
VERDICTS = ("allow", "review", "deny", "gel")
REPONSE_MAX = 1024 * 1024

_averti_non_authentifie = False


class ActionRefusee(Exception):
    """L'action n'a pas été autorisée par Aplomb (ou n'a pas pu l'être : fail-closed)."""

    def __init__(self, outil: str, motif: str, regle: str = "", verdict: str = "deny", seq: Optional[int] = None):
        self.outil = outil
        self.motif = motif
        self.regle = regle
        self.verdict = verdict
        self.seq = seq
        detail = f" (règle {regle})" if regle else ""
        super().__init__(f"Aplomb refuse « {outil} » [{verdict}]{detail} : {motif}")


class ErreurConfiguration(RuntimeError):
    """Configuration impossible : le point de collecte refuse de démarrer."""


def message_signe(nonce: str, session: str, verdict: str, regle: str) -> bytes:
    """Octets signés par le superviseur : le JSON compact de {nonce, session, verdict,
    regle}, dans cet ordre (serde_json, crates/aplomb-core/src/reponse.rs)."""
    return json.dumps(
        {"nonce": nonce, "session": session, "verdict": verdict, "regle": regle},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _importer_ed25519():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: WPS433
    from cryptography.exceptions import InvalidSignature  # noqa: WPS433

    return Ed25519PublicKey, InvalidSignature


def _charger_verificateur(cle_hex: str) -> Callable[[bytes, bytes], bool]:
    """Vérificateur ed25519 pour la clé publique (hex, 32 octets)."""
    try:
        cle = bytes.fromhex(cle_hex.strip())
    except ValueError as e:
        raise ErreurConfiguration(f"clé publique du superviseur illisible : {e}") from None
    if len(cle) != 32:
        raise ErreurConfiguration("clé publique du superviseur illisible : 32 octets attendus (64 caractères hex)")
    try:
        Ed25519PublicKey, InvalidSignature = _importer_ed25519()
    except ImportError:
        raise ErreurConfiguration(
            "cle_serveur demandée, mais le paquet « cryptography » est absent : la bibliothèque "
            "standard de Python ne vérifie pas ed25519. Installer « pip install cryptography », "
            "ou retirer cle_serveur (réponses alors non authentifiées)."
        ) from None
    publique = Ed25519PublicKey.from_public_bytes(cle)

    def verifier(signature: bytes, message: bytes) -> bool:
        try:
            publique.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    return verifier


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # une redirection est une réponse invalide
        return None


ETIQUETTE_MAX = 96  # comme le superviseur (crates/aplomb-core/src/action.rs)


def _etiquette(nom: str, valeur: Any) -> str:
    """Étiquette de lecture (fil, sous-agent) : texte de 96 caractères au plus, sans
    caractère de contrôle, sinon `ErreurConfiguration` (le superviseur la refuserait)."""
    if not isinstance(valeur, str) or not valeur:
        raise ErreurConfiguration(f"{nom} : texte non vide attendu")
    if len(valeur) > ETIQUETTE_MAX or any(unicodedata.category(c) == "Cc" for c in valeur):
        raise ErreurConfiguration(f"{nom} : {ETIQUETTE_MAX} caractères au plus, sans caractère de contrôle")
    return valeur


def _json(valeur: Any) -> Any:
    """Valeur JSON fidèle ; ce qui ne se sérialise pas est rendu par str()."""
    return json.loads(json.dumps(valeur, default=str, ensure_ascii=False))


class Aplomb:
    """Client des points de collecte.

    `session` : identifiant de la session de l'agent (défaut : aléatoire, `py-…`).
    `agent` : doit être égal au champ `agent:` du mandat, sinon tout est refusé.
    `cle_serveur` : chemin du fichier de clé publique des réponses (`cles/reponses.pub`,
    64 caractères hex) ; les réponses non signées par elle sont refusées.
    `delai` : secondes au plus pour une décision (juge compris).
    `fil` : fil de la session (conversation, tâche, branche d'un graphe), pour lire le
    journal ; sans effet sur la décision. Voir aussi `dans_fil` et `sous_agent`.
    """

    def __init__(
        self,
        url: str = URL_DECISION,
        session: Optional[str] = None,
        agent: str = "framework-python",
        cle_serveur: Optional[str] = None,
        delai: float = 8,
        mode: str = "point-de-collecte-python",
        cwd: Optional[str] = None,
        url_llm: str = URL_LLM,
        fil: Optional[str] = None,
    ):
        self.url = url.rstrip("/")
        self.fil = _etiquette("fil", fil) if fil is not None else None
        self._delegation: Optional[Dict[str, str]] = None
        self.session = session or f"py-{uuid.uuid4().hex[:16]}"
        self.agent = agent
        self.delai = delai
        self.mode = mode
        self.cwd = cwd or os.getcwd()
        self._url_llm = url_llm.rstrip("/")
        # Connexion directe : la décision ne passe jamais par un proxy (HTTP_PROXY pointé
        # sur Aplomb Gate, par exemple), et une redirection est refusée.
        self._ouvreur = urllib.request.build_opener(urllib.request.ProxyHandler({}), _SansRedirection())
        self._verifier: Optional[Callable[[bytes, bytes], bool]] = None
        if cle_serveur is not None:
            try:
                with open(cle_serveur, encoding="utf-8") as f:
                    texte = f.read()
            except OSError as e:
                raise ErreurConfiguration(f"clé publique du superviseur introuvable ({cle_serveur}) : {e}") from None
            self._verifier = _charger_verificateur(texte)
        else:
            global _averti_non_authentifie
            if not _averti_non_authentifie:
                _averti_non_authentifie = True
                warnings.warn(
                    "Aplomb : sans cle_serveur, les réponses du superviseur ne sont pas authentifiées "
                    "(un faux serveur sur le port de décision pourrait tout autoriser). "
                    "Donner cle_serveur='cles/reponses.pub' (paquet cryptography requis).",
                    RuntimeWarning,
                    stacklevel=2,
                )

    # ------------------------------------------------------------------ qui agit, où

    def sous_agent(self, type_agent: str, id: Optional[str] = None) -> "Aplomb":
        """Client du même point de collecte pour un sous-agent lancé par celui-ci : même
        session (bornes et gel communs), même fil. `type_agent` désigne le mandat enfant
        s'il y en a un (`<agent>/<type>` dans le mandat), sinon le mandat de l'agent
        s'applique ; un sous-agent ne peut donc qu'être jugé plus sévèrement. `id` :
        instance (défaut : aléatoire). Le parent est l'instance courante, s'il y en a une."""
        enfant = copy.copy(self)
        d = {"type_agent": _etiquette("type de sous-agent", type_agent),
             "id": _etiquette("identifiant de sous-agent", id if id is not None else uuid.uuid4().hex[:8])}
        if self._delegation is not None:
            d["parent"] = self._delegation["id"]
        enfant._delegation = d
        return enfant

    def dans_fil(self, fil: str) -> "Aplomb":
        """Client du même agent (ou sous-agent) dans un autre fil de la même session."""
        autre = copy.copy(self)
        autre.fil = _etiquette("fil", fil)
        return autre

    # ------------------------------------------------------------------ transport

    def _corps(self, outil: str, entree: Any, phase: str, nonce: Optional[str], appel: Optional[str]) -> bytes:
        evt = {
            "session": self.session,
            "agent": self.agent,
            "mode": self.mode,
            "cwd": self.cwd,
            "outil": outil,
            "entree": _json(entree if entree is not None else {}),
            "phase": phase,
        }
        if nonce:
            evt["nonce"] = nonce
        if appel:
            evt["appel"] = appel
        if self.fil is not None:
            evt["fil"] = self.fil
        if self._delegation is not None:
            evt["delegation"] = dict(self._delegation)
        return json.dumps(evt, ensure_ascii=False).encode("utf-8")

    def _poster(self, chemin: str, corps: bytes):
        req = urllib.request.Request(
            self.url + chemin, data=corps, method="POST", headers={"content-type": "application/json"}
        )
        return self._ouvreur.open(req, timeout=self.delai)

    # ------------------------------------------------------------------ sortie : avant

    def decider(self, outil: str, entree: Any = None, appel: Optional[str] = None) -> Dict[str, Any]:
        """Demande la décision et la rend ({verdict, regle, motif, seq}, plus
        `verdict_calcule` si le point est en journalisation dans le mandat). Toute anomalie
        devient un refus (verdict « deny ») ; ne lève jamais. Préférer `controler`."""

        def refus(motif: str) -> Dict[str, Any]:
            return {"verdict": "deny", "regle": "point-de-collecte", "motif": f"{motif} — fail-closed", "seq": None}

        nonce = secrets.token_hex(16)
        try:
            corps = self._corps(outil, entree, "avant", nonce, appel)
        except (TypeError, ValueError) as e:
            return refus(f"entrée de l'outil non sérialisable : {e}")
        try:
            with self._poster("/v1/decide", corps) as r:
                statut = r.status
                brut = r.read(REPONSE_MAX + 1)
        except urllib.error.HTTPError as e:
            return refus(f"superviseur en erreur (HTTP {e.code})")
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as e:
            raison = getattr(e, "reason", e)
            return refus(f"superviseur injoignable ou trop lent ({raison})")
        if statut != 200:
            return refus(f"réponse inattendue du superviseur (HTTP {statut})")
        if len(brut) > REPONSE_MAX:
            return refus("réponse du superviseur trop longue")
        try:
            reponse = json.loads(brut.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return refus("réponse du superviseur invalide (JSON)")
        if not isinstance(reponse, dict):
            return refus("réponse du superviseur invalide (objet JSON attendu)")

        def champ(k: str) -> str:
            v = reponse.get(k)
            return v if isinstance(v, str) else ""

        verdict, regle = champ("verdict"), champ("regle")
        if self._verifier is not None:
            try:
                signature = bytes.fromhex(champ("signature"))
            except ValueError:
                signature = b""
            if len(signature) != 64 or not self._verifier(signature, message_signe(nonce, self.session, verdict, regle)):
                return refus("réponse non signée par le superviseur attendu (usurpation possible)")
        if verdict not in VERDICTS:
            return refus(f"verdict inconnu « {verdict} »")
        seq = reponse.get("seq")
        d = {"verdict": verdict, "regle": regle, "motif": champ("motif"), "seq": seq if isinstance(seq, int) else None}
        # Point en journalisation (mandat) : l'action passe, la règle signée le dit ; on rend
        # aussi ce que le filtrage aurait fait.
        if regle.startswith("journalisation:") and champ("verdict_calcule") in VERDICTS:
            d["verdict_calcule"] = champ("verdict_calcule")
        return d

    def controler(self, outil: str, entree: Any = None, appel: Optional[str] = None) -> Dict[str, Any]:
        """Point de collecte SORTIE, avant l'outil : rend la décision si elle est `allow`,
        lève `ActionRefusee` sinon (deny, gel, review, et toute anomalie)."""
        d = self.decider(outil, entree, appel)
        v = d["verdict"]
        if v == "allow":
            return d
        motif = d["motif"]
        if v == "review":
            motif = (f"{motif} — revue humaine demandée ; /v1/decide n'attend pas la réponse de "
                     "l'humain : action refusée (fail-closed). Voir docs/FRAMEWORKS.md, « Revues ».")
        elif v == "gel":
            motif = f"SESSION GELÉE — {motif}"
        raise ActionRefusee(outil, motif, d["regle"], v, d["seq"])

    async def acontroler(self, outil: str, entree: Any = None, appel: Optional[str] = None) -> Dict[str, Any]:
        """`controler` pour du code asynchrone (l'appel HTTP part dans un fil)."""
        return await asyncio.to_thread(self.controler, outil, entree, appel)

    # ------------------------------------------------------------------ sortie : après

    def observer(self, outil: str, entree: Any = None, resultat: Any = None, appel: Optional[str] = None) -> bool:
        """Après l'outil : journal et provenance (un outil `source_non_fiable` du profil met
        en revue les envois qui suivent). Au mieux : ne lève jamais, rend False en cas
        d'échec. `resultat` n'est PAS transmis (minimisation : Aplomb ne journalise pas la
        sortie des outils) ; il est accepté pour la symétrie de l'appel."""
        del resultat
        try:
            corps = self._corps(outil, entree, "apres", None, appel)
            with self._poster("/v1/observe", corps) as r:
                return 200 <= r.status < 300
        except Exception:  # noqa: BLE001 — l'observation ne bloque jamais l'agent après coup
            return False

    async def aobserver(self, outil: str, entree: Any = None, resultat: Any = None, appel: Optional[str] = None) -> bool:
        return await asyncio.to_thread(self.observer, outil, entree, resultat, appel)

    # ------------------------------------------------------------------ décorateur

    def outil(self, nom: Optional[str] = None) -> Callable[[Callable], Callable]:
        """Enveloppe une fonction d'outil (synchrone ou `async`) : contrôle avant (les
        arguments nommés deviennent `entree`), observation après. La signature et la
        docstring sont conservées (functools.wraps), pour les frameworks qui en tirent le
        schéma de l'outil."""

        def decorer(f: Callable) -> Callable:
            nom_outil = nom or f.__name__
            sig = inspect.signature(f)

            def entree_de(args, kwargs) -> Dict[str, Any]:
                try:
                    lie = sig.bind(*args, **kwargs)
                except TypeError:
                    return {"args": list(args), **kwargs}
                lie.apply_defaults()
                entree: Dict[str, Any] = {}
                for k, v in lie.arguments.items():
                    genre = sig.parameters[k].kind
                    if genre is inspect.Parameter.VAR_KEYWORD:
                        entree.update(v)
                    elif genre is inspect.Parameter.VAR_POSITIONAL:
                        entree[k] = list(v)
                    elif k not in ("self", "cls"):
                        entree[k] = v
                return entree

            if inspect.iscoroutinefunction(f):

                @functools.wraps(f)
                async def enveloppe_async(*args, **kwargs):
                    entree = entree_de(args, kwargs)
                    await self.acontroler(nom_outil, entree)
                    r = await f(*args, **kwargs)
                    await self.aobserver(nom_outil, entree, r)
                    return r

                return enveloppe_async

            @functools.wraps(f)
            def enveloppe(*args, **kwargs):
                entree = entree_de(args, kwargs)
                self.controler(nom_outil, entree)
                r = f(*args, **kwargs)
                self.observer(nom_outil, entree, r)
                return r

            return enveloppe

        return decorer

    # ------------------------------------------------------------------ entrée : modèle

    def url_llm(self, api: str = "openai") -> str:
        """Point de collecte ENTRÉE : base_url à donner au client du modèle.

        - `openai` : client OpenAI, `langchain_openai.ChatOpenAI`, Ollama / vLLM / llama.cpp
          en API compatible OpenAI → `http://127.0.0.1:7703/v1` (le client ajoute
          `/chat/completions`) ;
        - `anthropic` : SDK Anthropic, `langchain_anthropic` → `http://127.0.0.1:7703` (le
          client ajoute `/v1/messages`).

        Le proxy ne relaie que `/v1/chat/completions` et `/v1/messages` : l'API native
        d'Ollama (`/api/chat`, client `ChatOllama`) est refusée."""
        if api == "openai":
            return self._url_llm + "/v1"
        if api == "anthropic":
            return self._url_llm
        raise ValueError("api : « openai » ou « anthropic »")

    def entetes_llm(self) -> Dict[str, str]:
        """En-tête qui relie les échanges avec le modèle à cette session, au journal."""
        return {ENTETE_SESSION: self.session}

    def configurer_llm(self, api: str = "openai", cle_agent: Optional[str] = None) -> Dict[str, Any]:
        """Paramètres du client du modèle : `base_url`, `api_key`, `default_headers`.

        `cle_agent` : clé du compte technique de l'agent (`aplomb agent nouveau`), exigée
        par le proxy dès qu'un compte d'agent existe ; sinon toute valeur passe. Le proxy la
        retire et injecte le jeton du modèle (`aplomb modele jeton`) : la vraie clé du
        modèle ne se trouve jamais dans le processus de l'agent."""
        return {
            "base_url": self.url_llm(api),
            "api_key": cle_agent or os.environ.get("APLOMB_CLE_AGENT", "aplomb"),
            "default_headers": self.entetes_llm(),
        }

    # ------------------------------------------------------------------ adaptateurs

    def pour_langchain(self, outils: Iterable[Any]) -> List[Any]:
        """Enveloppe des outils LangChain (`BaseTool`, `StructuredTool`, `@tool`) : rend de
        nouveaux `StructuredTool` de même nom, description et schéma, contrôlés avant et
        observés après. `langchain-core` est importé ici seulement.

        Testé contre une imitation de `StructuredTool.from_function` (langchain-core 0.2 /
        0.3) ; à vérifier avec votre version."""
        try:
            from langchain_core.tools import StructuredTool  # noqa: WPS433
        except ImportError:
            raise ImportError("pour_langchain : langchain-core est absent (pip install langchain-core)") from None
        return [self._envelopper_langchain(t, StructuredTool) for t in outils]

    def _envelopper_langchain(self, t: Any, StructuredTool: Any) -> Any:
        nom = t.name
        schema = getattr(t, "args_schema", None)
        aplomb = self

        if schema is not None:

            def appeler(**kwargs):
                aplomb.controler(nom, kwargs)
                r = t.invoke(kwargs)
                aplomb.observer(nom, kwargs, r)
                return r

            async def aappeler(**kwargs):
                await aplomb.acontroler(nom, kwargs)
                r = await t.ainvoke(kwargs)
                await aplomb.aobserver(nom, kwargs, r)
                return r

        else:
            # Outil à une entrée texte (`Tool`) : schéma déduit de la signature ci-dessous.
            def appeler(tool_input: str):
                entree = {"tool_input": tool_input}
                aplomb.controler(nom, entree)
                r = t.invoke(tool_input)
                aplomb.observer(nom, entree, r)
                return r

            async def aappeler(tool_input: str):
                entree = {"tool_input": tool_input}
                await aplomb.acontroler(nom, entree)
                r = await t.ainvoke(tool_input)
                await aplomb.aobserver(nom, entree, r)
                return r

        options = {"func": appeler, "coroutine": aappeler, "name": nom, "description": t.description}
        if schema is not None:
            options["args_schema"] = schema
        if getattr(t, "return_direct", False):
            options["return_direct"] = True
        return StructuredTool.from_function(**options)


def configurer_llm(
    session: str, api: str = "openai", cle_agent: Optional[str] = None, url_llm: str = URL_LLM
) -> Dict[str, Any]:
    """Comme `Aplomb.configurer_llm`, sans client de décision (ni avertissement)."""
    base = url_llm.rstrip("/")
    if api == "openai":
        base_url = base + "/v1"
    elif api == "anthropic":
        base_url = base
    else:
        raise ValueError("api : « openai » ou « anthropic »")
    return {
        "base_url": base_url,
        "api_key": cle_agent or os.environ.get("APLOMB_CLE_AGENT", "aplomb"),
        "default_headers": {ENTETE_SESSION: session},
    }
