FROM alpine:3.23 AS layout
RUN mkdir -p /state/private /etc/cloudssh && chmod 700 /state/private && touch /state/private/.keep /etc/cloudssh/config.json
FROM scratch
ARG TARGETARCH
LABEL org.opencontainers.image.title="GoSSH" \
      org.opencontainers.image.version="1.0.6" \
      org.opencontainers.image.source="https://github.com/xiaoyangou/GoSSH" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=layout /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=layout /etc/cloudssh/ /etc/cloudssh/
COPY --from=layout --chown=10001:10001 /state/ /state/
COPY bin/linux-${TARGETARCH}/cloudssh /usr/local/bin/gossh
COPY bin/linux-${TARGETARCH}/cloudsshctl /usr/local/bin/gosshctl
COPY LICENSE NOTICE VERSION COMMIT /usr/share/doc/gossh/
COPY LICENSES/ /usr/share/doc/gossh/LICENSES/
USER 10001:10001
VOLUME ["/state"]
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/gossh"]
CMD ["serve"]
