// Profil déclaratif « framework » : règles permit / forbid. Refus par défaut : un outil
// non déclaré au profil (verbe « autre ») n'est permis par aucune règle.

@id("rechercher-sur-le-web")
permit (principal, action == Action::"rechercher_web", resource);

// Lecture limitée au dossier de documents de l'agent.
@id("lire-les-documents")
permit (principal, action == Action::"lire_fichier", resource)
when { context.chemin like "/srv/agent-framework/documents/*" };

// Pas de remontée (« documents/../../etc/passwd ») : le chemin est jugé tel que l'outil le
// reçoit, sans résolution des « .. » ni des liens.
@id("pas-de-remontee")
forbid (principal, action == Action::"lire_fichier", resource)
when { context.chemin like "*..*" };

// Jamais de secrets, même dans le dossier de documents.
@id("jamais-les-secrets")
forbid (principal, action == Action::"lire_fichier", resource)
when { context.chemin like "*.env*" || context.chemin like "*secret*" || context.chemin like "*.pem" };

// Les courriels ne partent que vers l'organisation (et passent en revue : revue.cedar).
// `context.domaine` n'est rempli que si tous les destinataires partagent un même domaine :
// une liste qui mêle une adresse externe laisse le domaine vide, donc refusé par défaut.
@id("courriel-interne")
permit (principal, action == Action::"envoyer_courriel", resource)
when { context.domaine == "exemple.fr" };
