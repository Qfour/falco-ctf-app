# docs site image — MkDocs Material (participant + 運営 builds), served by nginx.
#
# Build context: **repo root** (so the canonical `challenges/` tree is reachable;
# gen-pages.py renders one page per challenge from it — no committed duplication).
#   docker build --platform linux/arm64 -t <reg>/docs:<tag> -f images/docs/Dockerfile .
# (linux/arm64 is the arch that ships: prod runs on Graviton; linux/amd64 builds too.)
#
# Supply chain (P12/#227): the serve stage's base was replaced by alpine-slim in app#442
# (see the comment above its FROM); the build stage's digest below was bumped 2026-08-28 (index
# digest re-resolved via `docker buildx imagetools inspect <image>:<tag>` — the
# tag itself did not move, but upstream re-published a new index digest under
# it, which is the mechanism that actually carries package-level CVE fixes
# such as libssl3/libcrypto3 3.5.7-r0 -> 3.5.8-r0, CVE-2026-63072..63076 /
# 54874 / 18798 / 14456 / 14457 / 75803 — see Issue #227).
FROM python:3.12-slim@sha256:09f7da3bc104798d0afb40bc08d23ab2da20a76130cec1f2ef170848f5d85217 AS build

RUN pip install --no-cache-dir "mkdocs-material==9.5.39"

WORKDIR /build
COPY challenges/ ./challenges/
COPY docs-site/ ./docs-site/

WORKDIR /build/docs-site
# Build twice from the same source. gen-pages.py decides what each page contains:
#   participant → /site        (brief only — no 想定解/解説)
#   admin       → /site-admin  (brief + 攻略と解説; 運営専用)
RUN for mode in participant admin; do \
        out=/site; name="Falco CTF — 課題ドキュメント"; \
        if [ "$mode" = admin ]; then out=/site-admin; name="Falco CTF — 課題ドキュメント (運営用)"; fi; \
        python3 gen-pages.py .. "$mode" \
     && DOCS_SITE_NAME="$name" mkdocs build --strict -d "$out" \
     && echo "[$mode] built -> $out"; \
    done

# ── serve ───────────────────────────────────────────────────────────
# nginx-unprivileged listens on 8080 as a non-root user (uid 101) — fits
# runAsNonRoot without extra config.
#
# The `alpine-slim` variant (app#442), not `alpine`: docs-site/nginx.conf is
# a static file server (no load_module, no xslt / njs / image-filter / geoip directive),
# and the `alpine` variant adds dynamic modules and curl on top of nginx. Those layers
# pulled libxml2 (xslt), libexpat (fontconfig, via image-filter) and libx11 into the image
# for nothing the site uses, and each new CVE in them was a forced Class-2 bump (#227,
# #339, #436, libx11 / app#471). `apk info -v` of this base (nginx 1.30.6-r1, alpine 3.24.2,
# measured 2026-12-07; the same index digest as 2026-10-19 and 2026-11-19: the 1.30, 1.30.6,
# 1.30-alpine3.24-slim and stable tags all resolve to it) is 21 packages: alpine-baselayout(-data),
# alpine-keys, alpine-release, apk-tools / libapk, busybox(-binsh), ca-certificates-bundle,
# gettext-envsubst / libintl, libcrypto3 / libssl3, musl(-utils), nginx, pcre2, scanelf,
# ssl_client, tzdata, zlib. There is NO libexpat, libxml2, libx11, fontconfig, libxslt
# or curl, and /usr/lib/nginx/modules is empty, so nothing is removed here with
# `apk del`, and the HTTP probes (charts/docs/templates/deployment.yaml) do not need curl.
# This removes a source of forced bumps from an image that app#293 (A-3) retires
# altogether; it does not change #293's decision.
FROM nginxinc/nginx-unprivileged:1.30-alpine-slim@sha256:5d8bb9437d74a600ec5dbf90c035451c724dc33eac8d3a71078f6f8612c345f6

# The pins (packages the base already has, raised to the fixed build; ADR-0036 D2 (b)).
# Exit condition: drop a pin from this line when the base digest carries that package's pinned
# version or newer (D3; `scripts/check-apk-pins.sh` prints "note: ... could be dropped" when it does).
# nginx is the exception: its exit condition is "the base's nginx is the fixed 1.30.7 or newer",
# whoever built it (nginx.org or Alpine). The checker compares versions by apk's order, and an
# nginx.org 1.30.7-rN sorts below the pinned Alpine 1.30.9-r0, so it will NOT print "could be
# dropped" then: read the base's `apk info -v` on each digest bump and drop the nginx pin by hand.
# re-pin 2026-12-14: v3.24/main dropped 1.30.8-r2 (`apk add` failed with `breaks: world[nginx=1.30.8-r2]`
# in the PR CI build); it now serves 1.30.9-r0, the version scripts/check-apk-pins.sh lists. Pin only.
# Measured 2026-12-19 against the same base digest (the tag did not move; `apk policy`, after `apk update`):
#   busybox / busybox-binsh / ssl_client (no version, 2026-12-20, a stopgap): the base has 1.37.0-r31, which the
#     docs scan flags High (one each; the fix is 1.37.0-r32 or newer). They are named WITHOUT a version so each arch
#     upgrades to what its own index serves. The shipping arch is linux/arm64 (prod runs on Graviton). Measured
#     2026-12-20 (`apk update`, then `apk policy`): the amd64 index (v3.24.4-361) serves only r35, the aarch64
#     index only r32 (the indexes of the two arches are updated at different times). The earlier exact pin
#     (r35, PR #814, chosen from the amd64 index alone) broke the arm64 build with `breaks: world[busybox=...]`,
#     and r32 broke amd64, so no single exact version builds on both. All three come from the one busybox
#     source package, so they are listed together (busybox-binsh requires busybox of its own version).
#     This is a time-limited exception (ADR-0036 does not allow range pins; the addendum will decide): tracked in
#     issue #832, deadline = before the next release tag. Removal condition: the base digest carries
#     1.37.0-r32 or newer (ADR-0036 D3), or the rule the ADR-0036 addendum decides. check-apk-pins.sh does not
#     see these three names as pins, so its D3 "could be dropped" note will not appear: a human reads the
#     base's `apk info -v` at each digest bump. A bare name does not guarantee the fixed version, so the RUN
#     below asserts that all three are >= 1.37.0-r32 at build time and fails the build otherwise.
# Measured 2026-12-07 against the base above (`apk policy`, after `apk update`):
#   nginx 1.30.8-r2 (2026-12-07): the base has 1.30.6-r1 (High, fix 1.30.7-r0, app#670). The base's nginx is the
#     nginx.org build, but v3.24/main (a repository the base already lists, signed with the keys it
#     already ships) now serves nginx 1.30.8-r2, same 1.30 line, so ADR-0036 D1 holds (no -X, no key,
#     no /etc/apk write). The upgrade keeps the base's /etc/nginx/nginx.conf (apk writes the new
#     one beside it as nginx.conf.apk-new, removed below) and the uid 101 user; this image
#     overwrites conf.d/default.conf and sets no load_module. No 1.30.7+ alpine-slim image existed
#     on 2026-12-07 (the 1.30.7-* tags are absent; mainline 1.31-alpine-slim carries nginx 1.31.7-r1).
#   libssl3 / libcrypto3 3.5.10-r0: the base has 3.5.9-r0, which the docs scan flags High
#     (fix 3.5.9-r1, app#670); v3.24/main serves 3.5.10-r0 (the same pin as challenge / ttyd,
#     app#669; 3.5.9-r1 left the index, app#683).
#   zlib 1.4-r0: the base has 1.3.2-r0 (app#583).
#   musl-utils 1.2.6-r3: the base's 1.2.6-r2 carries a Critical, Sysdig's suggested fix
#     (app#583 / app#591). pcre2 is at the version v3.24/main serves, so it needs no pin.
# apk writes /lib/apk/db as root; the base's Config.User is 101 (non-root), so wrap
# the apk call in USER root / USER 101 and the image still runs as 101.
USER root
# The nginx upgrade must leave the base's /etc/nginx/nginx.conf in place (apk writes Alpine's
# own beside it as nginx.conf.apk-new): `rm` without -f fails the build if that file is absent,
# and the two greps fail it if the base's unprivileged settings (pid under /tmp, conf.d include)
# are not the file that is there.
RUN apk add --no-cache --upgrade libssl3=3.5.10-r0 libcrypto3=3.5.10-r0 zlib=1.4-r0 musl-utils=1.2.6-r3 busybox busybox-binsh ssl_client nginx=1.30.9-r0 \
 && floor=1.37.0-r32 \
 && for p in busybox busybox-binsh ssl_client; do \
        v="$(apk info -v | sed -n "s/^${p}-\([0-9].*\)$/\1/p")"; \
        [ -n "${v}" ] && [ "$(apk version -t "${v}" "${floor}")" != "<" ] \
          || { echo "busybox floor: ${p} is ${v:-not installed}, need >= ${floor}" >&2; exit 1; }; \
    done \
 && rm /etc/nginx/nginx.conf.apk-new \
 && grep -Eq '^pid +/tmp/nginx\.pid;' /etc/nginx/nginx.conf \
 && grep -Eq '^ +include /etc/nginx/conf\.d/\*\.conf;' /etc/nginx/nginx.conf
USER 101

# --chmod: the non-root nginx user (uid 101) must read the config regardless of
# the host file mode (Write may create it 0640). The site tree from the build
# stage is already world-readable (dirs 0755 / files 0644) so it needs no chmod
# (a blanket --chmod=0644 would strip dir traversal → 403).
COPY --chmod=0644 docs-site/nginx.conf /etc/nginx/conf.d/default.conf
# participant root (brief only):
COPY --from=build /site /usr/share/nginx/html
# 運営 root (想定解・解説込み) — gated at the ingress by /check-admin:
COPY --from=build /site-admin /usr/share/nginx/html-admin
# The config this image serves with parses. As uid 101, after the COPYs: `nginx -t` creates the
# /tmp/*_temp dirs and an empty /tmp/nginx.pid, which would be root-owned (and block uid 101 at
# start) if this ran as root, so it runs as 101 and removes them in the same RUN.
RUN nginx -t \
 && rm -rf /tmp/client_temp /tmp/proxy_temp /tmp/fastcgi_temp /tmp/uwsgi_temp /tmp/scgi_temp /tmp/nginx.pid
EXPOSE 8080
