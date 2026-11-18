# syntax=docker/dockerfile:1
#
# Build : docker compose up --build   (depuis deploy/)
# Le service ecoute sur tcp/1337 ; socat fork un process par connexion.
# Contexte de build = racine du challenge (voir docker-compose.yml) afin que
# le Dockerfile voie src/ et deploy/.

FROM debian:12-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential binutils \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY src/ ./src/
RUN make -C src

FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 ctf
WORKDIR /app
COPY --from=build /build/src/ret2kart /app/ret2kart
COPY deploy/run.sh   /app/run.sh
COPY deploy/flag.txt /app/flag.txt
RUN chown -R ctf:ctf /app \
 && chmod 500 /app/ret2kart /app/run.sh \
 && chmod 400 /app/flag.txt
USER ctf
EXPOSE 1337
CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:/app/run.sh"]
