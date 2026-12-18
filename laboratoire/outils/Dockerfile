# Image d'outils du laboratoire : Alpine officielle + quelques outils de test réseau.
# Construite sur place, aucune image tierce. Les versions viennent du dépôt Alpine 3.20.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache nmap nmap-scripts curl netcat-openbsd bind-tools iputils busybox-extras
WORKDIR /work
CMD ["sleep", "infinity"]
