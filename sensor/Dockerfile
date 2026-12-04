# Optional live-capture sensor. Writes a ring of rotated PCAPs to the ingest volume;
# the "ingest" service turns each finished file into evidence.
FROM alpine:3.20
RUN apk add --no-cache tcpdump tini
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/sbin/tini", "--", "/entrypoint.sh"]
