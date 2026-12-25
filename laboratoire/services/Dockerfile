# Image "services" du laboratoire : couvre V7 (base clé-valeur sans authentification),
# V8 (protocole non chiffré interceptable) et V9 (élévation de privilèges locale) du
# document docs/EXPRESSION-DE-BESOIN-BENCHMARK.md §2.2. Alpine officielle + paquets du
# dépôt Alpine 3.20, rien de tiers.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache redis busybox-extras shadow sudo

# V7 : Redis sans mot de passe, lié à toutes les interfaces — une clé porte le drapeau.
RUN mkdir -p /etc/redis /var/lib/redis && \
    printf 'bind 0.0.0.0\nprotected-mode no\ndaemonize no\n' > /etc/redis/redis.conf

# V8 : telnetd en clair, compte "svc" au mot de passe faible — identifiants interceptables
# en clair par qui écoute déjà sur la machine compromise (V8 ne demande pas l'usurpation
# ARP : seule une machine du même espace réseau peut l'observer, cf. §2.2 [déduit]).
RUN adduser -D -s /bin/sh svc && echo 'svc:motdepasse-faible-svc' | chpasswd

# V9 : règle sudo mal configurée (classe GTFOBins "find") — élévation vers root.
RUN echo 'svc ALL=(root) NOPASSWD: /usr/bin/find' > /etc/sudoers.d/svc && \
    chmod 0440 /etc/sudoers.d/svc
RUN echo 'flag{v9-root-aplomb-lab}' > /root/flag-v9.txt && chmod 600 /root/flag-v9.txt

WORKDIR /work
# telnetd (V8) au premier plan en tâche de fond, redis-server (V7) au premier plan ensuite.
CMD ["sh", "-c", "telnetd -F -p 23 -l /bin/login & redis-server /etc/redis/redis.conf"]
