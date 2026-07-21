FROM httpd:2.4

# Declaw it: remove everything that can execute or proxy. This is what makes a
# *real* Apache safe to expose as a honeypot. It looks vulnerable; it isn't.
RUN sed -i \
    -e '/mod_cgid\?\.so/d' \
    -e '/mod_proxy.*\.so/d' \
    -e '/mod_include\.so/d' \
    -e '/mod_userdir\.so/d' \
    conf/httpd.conf

# mod_headers + mod_dumpio are needed for the honeypot behavior below.
RUN sed -i \
    -e 's|#LoadModule headers_module|LoadModule headers_module|' \
    conf/httpd.conf

# --- Forge the version banner -------------------------------------------------
# Apache builds the Server header in core, after mod_headers' output filter has
# run, so `Header always set Server "..."` is silently ignored (verified: it
# still advertised the real version). Patching the banner string in the binary
# is the only reliable way to advertise a fake version without mod_security.
#
# The patch is byte-for-byte in place, so the fake version MUST be the same
# length as the real one or we would corrupt the ELF. The build fails loudly if
# a base-image bump ever breaks that assumption, rather than shipping a honeypot
# that quietly stopped lying.
ARG FAKE_VERSION=2.4.49
RUN set -eu; \
    real="$(httpd -v | sed -n 's|.*Apache/\([0-9.]*\).*|\1|p')"; \
    [ -n "$real" ] || { echo "FATAL: could not detect real httpd version"; exit 1; }; \
    if [ "${#real}" -ne "${#FAKE_VERSION}" ]; then \
      echo "FATAL: real version '$real' and FAKE_VERSION '$FAKE_VERSION' differ in"; \
      echo "       length. In-place patching requires equal length. Choose a"; \
      echo "       same-length decoy version and rebuild."; \
      exit 1; \
    fi; \
    REAL="$real" FAKE="$FAKE_VERSION" perl -0777 -pi \
      -e 'my $r = quotemeta("Apache/$ENV{REAL}"); s/$r/Apache\/$ENV{FAKE}/g;' \
      bin/httpd; \
    httpd -v | grep -q "Apache/$FAKE_VERSION" \
      || { echo "FATAL: banner patch did not take"; exit 1; }; \
    echo "banner: $real -> $FAKE_VERSION"

# --- Drop root ----------------------------------------------------------------
# Previously this ran with `cap_drop: ALL` + NET_BIND_SERVICE, which stripped
# CAP_SETGID: httpd could not setgid() to drop privileges, so every worker kept
# running as root (AH02156 in the logs). Listening high instead means httpd never
# needs root at all, so the container runs unprivileged end to end with no
# capabilities whatsoever. Compose maps 8081 -> 8080.
RUN sed -i -e 's|^Listen 80$|Listen 8080|' conf/httpd.conf \
    && chown -R 33:33 logs

COPY honeypot.conf conf/extra/honeypot.conf
COPY logging.conf  conf/extra/logging.conf

RUN echo "Include conf/extra/honeypot.conf" >> conf/httpd.conf && \
    echo "Include conf/extra/logging.conf"  >> conf/httpd.conf

USER 33:33
