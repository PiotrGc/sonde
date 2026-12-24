# Image Docker de Sonde, en deux étapes : l'image officielle de Go compile un binaire statique, puis l'image finale part
# de « scratch » (vide) et ne contient que ce binaire et les règles.
# Construite, testée et publiée par la CI (.github/workflows/ci.yml) ; à la main : docker build -t sonde .

# La même version de Go que go.mod, épinglée par son empreinte (digest).
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build
WORKDIR /src
# Les dépendances d'abord : Docker garde cette étape en cache tant que go.mod et go.sum ne changent pas.
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sonde .

FROM scratch
COPY --from=build /out/sonde /sonde
COPY regles/*.yml /regles/
# 65534 = « nobody », sans aucun droit. En nombre : « scratch » n'a pas de /etc/passwd.
USER 65534:65534
ENTRYPOINT ["/sonde"]
# Les journaux et l'adresse des métriques dépendent de la machine : ils se donnent au lancement (voir le README).
CMD ["-version"]
