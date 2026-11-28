"""Tests du point de collecte Python, contre un FAUX serveur de décision local.

    python3 -I -m unittest discover -s integrations/python -v

Le faux serveur imite /v1/decide et /v1/observe d'`aplomb serve`. Les réponses signées
sont produites par une implémentation ed25519 de référence (RFC 8032, §6) en Python pur,
propre aux tests ; le module, lui, vérifie avec le paquet `cryptography` quand il est
installé, sinon par le vérificateur de test injecté.
"""
import asyncio
import hashlib
import http.server
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
import warnings
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aplomb_collecte as ac  # noqa: E402

# --------------------------------------------------------------- ed25519 de référence (RFC 8032)
_p = 2**255 - 19
_q = 2**252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, _p - 2, _p)


_d = -121665 * _inv(121666) % _p
_SQRT_M1 = pow(2, (_p - 1) // 4, _p)


def _hq(s):
    return int.from_bytes(hashlib.sha512(s).digest(), "little") % _q


def _add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % _p, (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C, D = 2 * P[3] * Q[3] * _d % _p, 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _egal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _x(y, signe):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1) % _p
    if x2 == 0:
        return None if signe else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p:
        x = x * _SQRT_M1 % _p
    if (x * x - x2) % _p:
        return None
    if (x & 1) != signe:
        x = _p - x
    return x


_gy = 4 * _inv(5) % _p
_gx = _x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _comprimer(P):
    z = _inv(P[2])
    x, y = P[0] * z % _p, P[1] * z % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decomprimer(s):
    y = int.from_bytes(s, "little")
    signe = y >> 255
    y &= (1 << 255) - 1
    x = _x(y, signe)
    return None if x is None else (x, y, 1, x * y % _p)


def _etendre(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def publique(secret):
    return _comprimer(_mul(_etendre(secret)[0], _G))


def signer(secret, msg):
    a, prefixe = _etendre(secret)
    A = _comprimer(_mul(a, _G))
    r = _hq(prefixe + msg)
    Rs = _comprimer(_mul(r, _G))
    s = (r + _hq(Rs + A + msg) * a) % _q
    return Rs + int.to_bytes(s, 32, "little")


def verifier(pub, msg, sig):
    A, R = _decomprimer(pub), _decomprimer(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= _q:
        return False
    return _egal(_mul(s, _G), _add(R, _mul(_hq(sig[:32] + pub + msg), A)))


def verificateur_de_test(cle_hex):
    """Remplace ac._charger_verificateur quand `cryptography` est absent."""
    pub = bytes.fromhex(cle_hex.strip())
    return lambda sig, msg: verifier(pub, msg, sig)


try:
    ac._importer_ed25519()
    CRYPTOGRAPHY = True
except ImportError:
    CRYPTOGRAPHY = False

SECRET = bytes(range(32))
AUTRE_SECRET = bytes(range(1, 33))


# --------------------------------------------------------------- faux serveur de décision
class FauxServeur:
    """Verdict choisi par le nom de l'outil : allow, deny, gel, review ; « bizarre »
    (verdict inconnu), « casse » (JSON invalide), « erreur » (HTTP 500), « lent »
    (au-delà du délai), « usurpe » (signé par une autre clé)."""

    def __init__(self, secret=None):
        self.secret = secret
        self.requetes = []
        serveur = self

        class Gestionnaire(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                corps = json.loads(self.rfile.read(int(self.headers["content-length"])))
                serveur.requetes.append((self.path, corps))
                if self.path == "/v1/observe":
                    self.send_response(204)
                    self.end_headers()
                    return
                outil = corps["outil"]
                if outil == "lent":
                    time.sleep(1.5)
                if outil == "erreur":
                    self._envoyer(500, b'{"erreur":"journal indisponible"}')
                    return
                if outil == "casse":
                    self._envoyer(200, b"pas du json{")
                    return
                verdict = {"bizarre": "peut-etre"}.get(outil, outil if outil in ac.VERDICTS else "allow")
                regle = f"regle-{verdict}"
                reponse = {"verdict": verdict, "regle": regle, "motif": f"motif {verdict}", "seq": 7}
                if outil in ("journalise", "faux-journalise"):
                    # Point en journalisation : le serveur laisse passer et le signe dans la règle.
                    regle = "journalisation:regle-deny" if outil == "journalise" else "regle-allow"
                    reponse.update(regle=regle, verdict_calcule="deny")
                cle = AUTRE_SECRET if outil == "usurpe" else serveur.secret
                if cle is not None and corps.get("nonce"):
                    msg = ac.message_signe(corps["nonce"], corps["session"], verdict, regle)
                    reponse["signature"] = signer(cle, msg).hex()
                self._envoyer(200, json.dumps(reponse).encode())

            def _envoyer(self, statut, octets):
                self.send_response(statut)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(octets)))
                self.end_headers()
                self.wfile.write(octets)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gestionnaire)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def fermer(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def client(url, **kw):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ac.Aplomb(url=url, session="s-test", delai=kw.pop("delai", 1), **kw)


class TestSortie(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = FauxServeur()

    @classmethod
    def tearDownClass(cls):
        cls.srv.fermer()

    def setUp(self):
        self.srv.requetes.clear()
        self.a = client(self.srv.url)

    def test_allow_passe(self):
        d = self.a.controler("allow", {"requete": "météo"})
        self.assertEqual(d["verdict"], "allow")
        chemin, corps = self.srv.requetes[-1]
        self.assertEqual(chemin, "/v1/decide")
        self.assertEqual(corps["phase"], "avant")
        self.assertEqual(corps["session"], "s-test")
        self.assertEqual(corps["agent"], "framework-python")
        self.assertEqual(corps["entree"], {"requete": "météo"})
        self.assertEqual(len(corps["nonce"]), 32)
        for k in ("mode", "cwd", "outil"):
            self.assertIn(k, corps)

    def test_fil_et_sous_agents(self):
        self.a.controler("allow", {})
        _, corps = self.srv.requetes[-1]
        self.assertNotIn("fil", corps)
        self.assertNotIn("delegation", corps)
        f = self.a.dans_fil("client-4821")
        redacteur = f.sous_agent("redacteur", "r1")
        relecteur = redacteur.sous_agent("relecteur", "q1")
        relecteur.controler("allow", {})
        _, corps = self.srv.requetes[-1]
        self.assertEqual(corps["session"], "s-test")
        self.assertEqual(corps["fil"], "client-4821")
        self.assertEqual(corps["delegation"], {"type_agent": "relecteur", "id": "q1", "parent": "r1"})
        redacteur.observer("allow", {})
        _, corps = self.srv.requetes[-1]
        self.assertEqual(corps["delegation"], {"type_agent": "redacteur", "id": "r1"})
        # Le client d'origine n'est pas modifié ; un identifiant est tiré s'il manque.
        self.assertIsNone(self.a.fil)
        self.assertEqual(len(self.a.sous_agent("x")._delegation["id"]), 8)
        # Étiquettes mal formées : refusées dès la configuration.
        for mauvais in ("a\nb", "x" * 97, ""):
            with self.assertRaises(ac.ErreurConfiguration):
                self.a.dans_fil(mauvais)
            with self.assertRaises(ac.ErreurConfiguration):
                self.a.sous_agent(mauvais)

    def test_point_en_journalisation(self):
        d = self.a.controler("journalise", {})
        self.assertEqual((d["verdict"], d["regle"], d["verdict_calcule"]), ("allow", "journalisation:regle-deny", "deny"))
        # Sans le préfixe signé, le champ n'est pas repris.
        self.assertNotIn("verdict_calcule", self.a.controler("faux-journalise", {}))

    def test_deny_gel_review_levent(self):
        for verdict in ("deny", "gel", "review"):
            with self.subTest(verdict=verdict):
                with self.assertRaises(ac.ActionRefusee) as c:
                    self.a.controler(verdict, {})
                self.assertEqual(c.exception.verdict, verdict)
                self.assertEqual(c.exception.regle, f"regle-{verdict}")
                self.assertIn(f"motif {verdict}", c.exception.motif)
                self.assertEqual(c.exception.seq, 7)
        with self.assertRaises(ac.ActionRefusee) as c:
            self.a.controler("review")
        self.assertIn("fail-closed", c.exception.motif)

    def test_verdict_inconnu_json_invalide_http500(self):
        for outil, attendu in (("bizarre", "verdict inconnu"), ("casse", "JSON"), ("erreur", "HTTP 500")):
            with self.subTest(outil=outil):
                with self.assertRaises(ac.ActionRefusee) as c:
                    self.a.controler(outil, {})
                self.assertIn(attendu, c.exception.motif)
                self.assertEqual(c.exception.verdict, "deny")

    def test_delai_depasse(self):
        a = client(self.srv.url, delai=0.3)
        with self.assertRaises(ac.ActionRefusee) as c:
            a.controler("lent", {})
        self.assertIn("fail-closed", c.exception.motif)

    def test_serveur_injoignable(self):
        srv = FauxServeur()
        url = srv.url
        srv.fermer()
        with self.assertRaises(ac.ActionRefusee) as c:
            client(url).controler("allow", {})
        self.assertIn("injoignable", c.exception.motif)

    def test_proxy_ignore(self):
        # HTTP_PROXY pointé ailleurs (Aplomb Gate) : la décision part quand même en direct.
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9", "NO_PROXY": "", "no_proxy": ""}):
            a = client(self.srv.url)
            self.assertEqual(a.controler("allow", {})["verdict"], "allow")

    def test_observer_phase_apres(self):
        self.assertTrue(self.a.observer("rechercher_web", {"requete": "x"}, resultat="page secrète"))
        chemin, corps = self.srv.requetes[-1]
        self.assertEqual(chemin, "/v1/observe")
        self.assertEqual(corps["phase"], "apres")
        self.assertNotIn("nonce", corps)
        self.assertNotIn("page secrète", json.dumps(corps, ensure_ascii=False))

    def test_observer_ne_leve_jamais(self):
        srv = FauxServeur()
        url = srv.url
        srv.fermer()
        self.assertFalse(client(url).observer("x", {}))

    def test_decorateur(self):
        appels = []

        @self.a.outil("allow")
        def rechercher(requete, limite=3):
            """Cherche sur le web."""
            appels.append(requete)
            return f"{limite} résultats"

        self.assertEqual(rechercher("tva"), "3 résultats")
        self.assertEqual(rechercher.__doc__, "Cherche sur le web.")
        self.assertEqual(list(__import__("inspect").signature(rechercher).parameters), ["requete", "limite"])
        (c1, e1), (c2, e2) = self.srv.requetes
        self.assertEqual((c1, e1["phase"], e1["entree"]), ("/v1/decide", "avant", {"requete": "tva", "limite": 3}))
        self.assertEqual((c2, e2["phase"], e2["entree"]), ("/v1/observe", "apres", {"requete": "tva", "limite": 3}))

        @self.a.outil("deny")
        def envoyer(a, corps):
            appels.append("ENVOYÉ")

        with self.assertRaises(ac.ActionRefusee):
            envoyer("x@y.fr", "bonjour")
        self.assertNotIn("ENVOYÉ", appels)  # la fonction n'a pas été appelée

    def test_decorateur_nom_par_defaut_et_async(self):
        @self.a.outil()
        async def allow(chemin):
            return chemin.upper()

        self.assertEqual(asyncio.run(allow("/srv/a")), "/SRV/A")
        self.assertEqual(self.srv.requetes[0][1]["outil"], "allow")

        @self.a.outil("gel")
        async def bloque():
            raise AssertionError("ne doit pas s'exécuter")

        with self.assertRaises(ac.ActionRefusee):
            asyncio.run(bloque())

    def test_entree_non_json(self):
        class Objet:
            def __str__(self):
                return "objet"

        self.a.controler("allow", {"o": Objet()})
        self.assertEqual(self.srv.requetes[-1][1]["entree"], {"o": "objet"})


class TestSignature(unittest.TestCase):
    def test_vecteur_rfc8032(self):
        # Contrôle de l'implémentation de test elle-même (RFC 8032, §7.1, test 1).
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        self.assertEqual(publique(sk).hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = signer(sk, b"")
        self.assertTrue(sig.hex().startswith("e5564300c360ac729086e2cc806e828a"))
        self.assertTrue(verifier(publique(sk), b"", sig))
        self.assertFalse(verifier(publique(sk), b"x", sig))

    def test_message_comme_serde(self):
        self.assertEqual(
            ac.message_signe("n1", "s", "deny", "secrets"),
            b'{"nonce":"n1","session":"s","verdict":"deny","regle":"secrets"}',
        )
        self.assertEqual(ac.message_signe("n", "é\"\n", "allow", ""), '{"nonce":"n","session":"é\\"\\n","verdict":"allow","regle":""}'.encode())

    def _cle(self, dossier, secret=SECRET):
        chemin = os.path.join(dossier, "reponses.pub")
        with open(chemin, "w") as f:
            f.write(publique(secret).hex() + "\n")
        return chemin

    def _avec_verificateur(self):
        if CRYPTOGRAPHY:
            return mock.patch.object(ac, "_charger_verificateur", ac._charger_verificateur)
        return mock.patch.object(ac, "_charger_verificateur", verificateur_de_test)

    def test_reponses_signees(self):
        for nom, signe_par in (("signée", SECRET), ("non signée", None)):
            with self.subTest(serveur=nom), tempfile.TemporaryDirectory() as d, self._avec_verificateur():
                srv = FauxServeur(secret=signe_par)
                try:
                    a = client(srv.url, cle_serveur=self._cle(d))
                    if signe_par:
                        self.assertEqual(a.controler("allow", {})["verdict"], "allow")
                        with self.assertRaises(ac.ActionRefusee) as c:
                            a.controler("deny", {})
                        self.assertEqual(c.exception.verdict, "deny")
                        with self.assertRaises(ac.ActionRefusee) as c:
                            a.controler("usurpe", {})  # autre clé : allow refusé
                        self.assertIn("usurpation", c.exception.motif)
                    else:
                        with self.assertRaises(ac.ActionRefusee) as c:
                            a.controler("allow", {})
                        self.assertIn("non signée", c.exception.motif)
                finally:
                    srv.fermer()

    def test_rejeu_refuse(self):
        # Une réponse signée pour un autre nonce (rejeu) ne vaut rien.
        with tempfile.TemporaryDirectory() as d, self._avec_verificateur():
            a = client("http://127.0.0.1:9", cle_serveur=self._cle(d))
            ancienne = {"verdict": "allow", "regle": "r", "motif": "", "seq": 1,
                        "signature": signer(SECRET, ac.message_signe("ancien", "s-test", "allow", "r")).hex()}

            class R:
                status = 200

                def read(self, n):
                    return json.dumps(ancienne).encode()

                def __enter__(self):
                    return self

                def __exit__(self, *e):
                    return False

            with mock.patch.object(a, "_poster", return_value=R()):
                with self.assertRaises(ac.ActionRefusee):
                    a.controler("allow", {})

    def test_sans_cryptography_refuse_de_demarrer(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(ac, "_importer_ed25519", side_effect=ImportError):
                with self.assertRaises(ac.ErreurConfiguration) as c:
                    ac.Aplomb(cle_serveur=self._cle(d))
                self.assertIn("cryptography", str(c.exception))

    def test_cle_illisible_ou_absente(self):
        with tempfile.TemporaryDirectory() as d:
            chemin = os.path.join(d, "mauvaise.pub")
            with open(chemin, "w") as f:
                f.write("zz")
            with self.assertRaises(ac.ErreurConfiguration):
                ac.Aplomb(cle_serveur=chemin)
            with self.assertRaises(ac.ErreurConfiguration):
                ac.Aplomb(cle_serveur=os.path.join(d, "absente.pub"))

    def test_avertissement_une_fois(self):
        with mock.patch.object(ac, "_averti_non_authentifie", False), warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            ac.Aplomb()
            ac.Aplomb()
        self.assertEqual(len([x for x in w if "authentifiées" in str(x.message)]), 1)


class TestEntree(unittest.TestCase):
    def test_url_llm(self):
        a = client("http://127.0.0.1:7700")
        self.assertEqual(a.url_llm(), "http://127.0.0.1:7703/v1")
        self.assertEqual(a.url_llm("anthropic"), "http://127.0.0.1:7703")
        with self.assertRaises(ValueError):
            a.url_llm("ollama-natif")
        c = a.configurer_llm()
        self.assertEqual(c["base_url"], "http://127.0.0.1:7703/v1")
        self.assertEqual(c["default_headers"], {"x-aplomb-session-id": "s-test"})
        self.assertIn("session-id", ac.ENTETE_SESSION)  # ce que cherche le proxy (modele.rs)
        self.assertEqual(a.configurer_llm("anthropic", cle_agent="k")["api_key"], "k")
        self.assertEqual(ac.configurer_llm("s2", url_llm="http://10.0.0.2:7703/")["base_url"], "http://10.0.0.2:7703/v1")


class TestLangChain(unittest.TestCase):
    """Contre une imitation minimale de langchain_core.tools (le vrai paquet n'est pas
    requis) : vérifie l'enveloppe, pas l'API réelle de LangChain."""

    def setUp(self):
        self.srv = FauxServeur()
        self.a = client(self.srv.url)

        class StructuredTool:
            def __init__(self, **kw):
                self.__dict__.update(kw)

            @classmethod
            def from_function(cls, func=None, coroutine=None, name=None, description=None, args_schema=None, return_direct=False):
                return cls(func=func, coroutine=coroutine, name=name, description=description, args_schema=args_schema, return_direct=return_direct)

        tools = types.ModuleType("langchain_core.tools")
        tools.StructuredTool = StructuredTool
        self.modules = mock.patch.dict(sys.modules, {"langchain_core": types.ModuleType("langchain_core"), "langchain_core.tools": tools})
        self.modules.start()

    def tearDown(self):
        self.modules.stop()
        self.srv.fermer()

    def test_enveloppe(self):
        class Outil:
            def __init__(self, name, schema):
                self.name, self.description, self.args_schema, self.return_direct = name, "desc", schema, False
                self.recus = []

            def invoke(self, x):
                self.recus.append(x)
                return "ok"

            async def ainvoke(self, x):
                return self.invoke(x)

        permis, refuse, simple = Outil("allow", object), Outil("deny", object), Outil("allow", None)
        e_permis, e_refuse, e_simple = self.a.pour_langchain([permis, refuse, simple])
        self.assertEqual((e_permis.name, e_permis.description, e_permis.args_schema), ("allow", "desc", object))
        self.assertEqual(e_permis.func(requete="x"), "ok")
        self.assertEqual(permis.recus, [{"requete": "x"}])
        self.assertEqual(asyncio.run(e_permis.coroutine(requete="y")), "ok")
        with self.assertRaises(ac.ActionRefusee):
            e_refuse.func(a="z")
        self.assertEqual(refuse.recus, [])
        self.assertEqual(e_simple.func("texte"), "ok")
        self.assertEqual(simple.recus, ["texte"])
        phases = [(c, e["phase"]) for c, e in self.srv.requetes]
        self.assertIn(("/v1/observe", "apres"), phases)

    def test_sans_langchain(self):
        with mock.patch.dict(sys.modules, {"langchain_core.tools": None}):
            with self.assertRaises(ImportError):
                self.a.pour_langchain([])


if __name__ == "__main__":
    unittest.main()
