# syntax=docker/dockerfile:1

FROM debian:12-slim AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential binutils python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
RUN make

FROM debian:12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 ctf

WORKDIR /app
COPY --from=build /src/build/ret2kart /app/ret2kart
COPY --from=build /src/build/offsets.json /app/offsets.json
COPY --from=build /src/docker/run.sh /app/run.sh
COPY flag.txt /app/flag.txt

RUN chown -R ctf:ctf /app \
 && chmod 500 /app/ret2kart /app/run.sh \
 && chmod 400 /app/flag.txt

USER ctf
EXPOSE 1337

CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:/app/run.sh"]
