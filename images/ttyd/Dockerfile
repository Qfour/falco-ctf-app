# ttyd container — serves a Web terminal that kubectl-exec's into the challenge
# container of the same Pod. Intended to run as a non-root user with a SA that
# has only `pods/exec` on this Pod's name.
# --- Stage 1: kubectl (build only) ---------------------------------------------
# kubectl の取得と sha256 検証は、この build stage だけで行う。runtime に持ち込むのは
# 検証済みの 1 ファイルだけ (COPY --from)。取得に使う道具 (busybox wget) は alpine base
# に標準で入っており、apk add は 1 つも要らない (= 新しい pin が増えない)。runtime stage
# に curl / libcurl が残らない (app#382 の security 同意コメント (2026-10-25) の F6 / app#504: ttyd は pods/exec の SA token を
# 持つコンテナなので、使わない package は置かない)。
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS kubectl

ARG KUBECTL_VERSION=v1.35.12
# **現在の決定 (2026-12-20、v1.35.10 -> v1.35.12、追跡: app#338。経緯は app#291 と git log)**:
# - 版: v1.35.12 (stable-1.35.txt。取得した binary の buildinfo は amd64 / arm64 とも go1.26.11。
#   v1.35.10 は go1.26.10)。skew policy (https://kubernetes.io/releases/version-skew-policy/,
#   apiserver ±1 minor) 上、cluster 1.34 に対する in-policy kubectl は 1.33-1.35。v1.36 系は
#   skew+2 で対象外。
# - 解消: v1.35.10 では Go toolchain / stdlib 由来の指摘 (GO-2026-6809 crypto/x509 など) が
#   PR CI の scan で消えたことを確認した。v1.35.12 (go1.26.11) の stdlib 指摘 (fix 1.26.11) の
#   解消は **期待であり未確認**: この bump の PR CI の scan で確認する (下の再測定も同じ)。
# - **残存 (v1.35.10 の実測、PR CI run 41298574014。v1.35.12 も x/net / x/text は同じ版 = 下の再測定)**: golang.org/x/net v0.56.0 = Critical 1 / High 6
#   (fix v0.60.0)、golang.org/x/text v0.39.0 = High 1 (fix v0.41.0)。v1.35.10 / v1.34.13 /
#   v1.36.6 の go.mod も同じ版で、1.34 系や 1.36 系へ動かしても解消しない。このため
#   build (ttyd)/scan は赤のまま (required check ではない)。
# - **再測定 2026-12-20 (`go version -m`、linux/amd64。v1.35.12 は arm64 も測り同値)**:
#   v1.35.12 (Go 1.26.11 / x/net v0.56.0 / x/text v0.39.0) に上げた。Go stdlib の High は消える見込み (期待であり未確認、
#   PR CI の scan で確認する)。x/net と x/text の指摘は **残る**。in-policy の他の最新も同じ: v1.34.13 (Go 1.26.10 / v0.56.0 / v0.39.0)、v1.33.13 (Go 1.25.11 /
#   v0.38.0 / v0.23.0)。in-policy で解除条件を満たす release はまだ無い。
#   参考: skew 対象外の v1.36.8 は Go 1.26.11 / x/net v0.62.0 / x/text v0.43.0 で条件を満たす (採用は skew policy の判断)。
# - **解除条件**: kubectl の x/net >= v0.60.0 **かつ** x/text >= v0.41.0 になった時点で bump
#   する。**再点検の期限は次の stand-up の前**。
# KUBECTL_VERSION を上げたら、下の sha256 を両 arch とも更新すること。
# 取得元: https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/<arch>/kubectl.sha256 の実値
# (v1.35.12 は取得した binary の shasum とも一致を確認した)。
ARG KUBECTL_SHA256_AMD64=8f92535a14b567adbda5b48f8192105ad42f53027d9b5f9edb869451809917e6
ARG KUBECTL_SHA256_ARM64=5b00a68918f73c03b370264504ba5d378b39493d3267130b69f29cab0e019569
RUN ARCH="$(uname -m)" \
 && case "${ARCH}" in \
        aarch64) ARCH=arm64; SHA256="${KUBECTL_SHA256_ARM64}" ;; \
        x86_64)  ARCH=amd64; SHA256="${KUBECTL_SHA256_AMD64}" ;; \
        *) echo "unsupported arch: ${ARCH}" >&2; exit 1 ;; \
    esac \
 && wget -q -O /kubectl \
      "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${ARCH}/kubectl" \
 && echo "${SHA256}  /kubectl" | sha256sum -c - \
 && chmod 0755 /kubectl

# --- Stage 2: runtime ----------------------------------------------------------
# runtime に入る package は ttyd / tini (+ libssl3 / libcrypto3 / zlib / busybox・busybox-binsh・
# ssl_client の明示 upgrade) だけ (ca-certificates も入れない: app#517、下のコメント)。
# bash と curl / libcurl は **無い** (app#504): bash は
# `kubectl exec -c challenge ... /bin/bash -l` の引数で challenge container 側で動き、
# curl は readinessProbe だったが busybox wget に替えた (charts/ctf-user/templates/pod.yaml)。
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# alpine 3.23→3.24 re-bump (#227 2026-09-01 続報、workspace#31):
# 3.23 bump 後の scan で curl/libcurl だけ drift した — pin 時点 (2026-09-01 午前)
# は 8.20.0-r0 が fix だったが、Sysdig の CVE フィードが同日中に 8.21.0 要求へ
# 更新され、8.20.0-r0 は再び High 扱いになった。3.23 リポジトリには 8.21.0-r0 が
# 無いため cycle bump (3.23→3.24) でのみ解消できる。以下は
# https://dl-cdn.alpinelinux.org/alpine/v3.24/main (community は ttyd/tini/vim
# 系) を `docker run alpine@<digest> apk policy` で実測して確認した版数
# (2026-09-01):
#   libssl3/libcrypto3 3.5.9-r0 (2026-10-05: 3.24/main から 3.5.8-r0 が外れ apk
#     resolve が failing していたため再 pin。`apk policy libssl3 libcrypto3` 実測で
#     3.24/main の唯一の提供版が 3.5.9-r0。base に焼き込まれた 3.5.7-r0 からの
#     明示 upgrade は引き続き必要。3.5.8-r0 の secfix [CVE-2026-63072..63076/
#     -54874/-18798/-14456/-14457/-75803, secdb v3.24/main] は 3.5.9 に累積で
#     含まれる — 上流 CHANGES.md の 3.5.7→3.5.8 節が 3.5.9 に残ることを aports と
#     併せて確認済み (5x R1)。3.5.9 自体も追加の CVE 修正を含む
#     (High は CVE-2026-84782))
#   re-pin 2026-11-19: 3.24/main が 3.5.9-r1 に上がり r0 が index から外れた (`apk add` が `breaks: world[libcrypto3=3.5.9-r0]` で落ちた。PR CI の build で検知)。→ 3.5.9-r1 (追跡先は app#291)
#   re-pin 2026-12-02: 3.24/main が 3.5.10-r0 に上がり r1 が index から外れた (PR CI の build と daily の checker (app#683) で検知)。→ 3.5.10-r0
#   ca-certificates は **入れない** (app#517、2026-10-26。以前は 20261020-r0 を pin
#     していたが、10-05 と 10-25 の drift 2 回の原因だった)。runtime に消費者が無い:
#     (a) kubectl は in-cluster config の CAFile に SA の ca.crt を使い system の CA store を
#     見ない (entrypoint.sh:16-17。charts/ctf-user/templates/pod.yaml の ttyd-sa-token
#     volume (:405-415、kube-root-ca.crt の ca.crt の投影) を ttyd container が
#     /var/run/secrets/kubernetes.io/serviceaccount に mount する (:235))、(b) ttyd は loopback の plain HTTP (--ssl なし、TTYD_INTERFACE=127.0.0.1)、
#     (c) readinessProbe の busybox wget も http://127.0.0.1。build stage の dl.k8s.io (https)
#     は stage 1 の base の ca-certificates-bundle で足りる。runtime の base にも
#     ca-certificates-bundle は標準で入っている (alpine の既定。外れるのは
#     `ca-certificates` package だけで、bundle の更新は base digest の引き上げで行う)。
#     runtime で外向き TLS が要る道具を足すときは、その道具の消費者をここに書いてから戻す)
# ttyd / tini の版数は 3.23→3.24 で不変 (live APKINDEX 実測、2026-09-01。
# 2026-10-05 の `apk policy` 再実測でも 1.7.7-r0 / 0.19.0-r3 のまま)。
# zlib 1.4-r0 (2026-11-10: 3.24/main から 1.3.2-r1 が外れ再 pin (app#583)。`apk policy zlib`
#   実測で index の提供版が 1.4-r0 (base に焼き込まれた zlib は 1.3.2-r0)。
#   re-pin 履歴: 10-13 (base digest を 3.24 の最新 294b683c へ更新。base の zlib が 1.3.2-r0 の
#   ままで Sysdig が High を出すため明示 upgrade。1.3.2-r1) / 11-10 (app#583、→ 1.4-r0))
# musl-utils は pin しない (2026-12-07): 2026-11-10 は base の 1.2.6-r2 に Critical で 1.2.6-r3 を pin した (app#583 / app#591)。
#   base の digest を f59abe65 (alpine 3.24.4) に上げると base が 1.2.6-r3 を持つので、D3 の規則どおり外した (app#670 の併せての項)。
#   同じ digest の base が持つ版 (実測): libssl3 / libcrypto3 3.5.9-r0 (index 3.5.10-r0)・zlib 1.3.2-r1 (index 1.4-r0) は
#   まだ index より古い = 上の pin は要る。base の版が pin 以上になったら (digest を上げて) 外す。
# busybox / busybox-binsh / ssl_client は **版を書かず名前だけ** で upgrade する (2026-12-20、暫定): base (digest
#   f59abe65、tag 3.24 は動いていない) の 1.37.0-r31 が scan で High (各 1 件、fix は 1.37.0-r32 以上)。出荷する
#   arch は linux/arm64 (prod は Graviton)。2026-12-20 の `apk update` 後の実測で、amd64 の index (v3.24.4-361) は
#   r35 だけ、aarch64 の index は r32 だけを提供する (index は arch ごとに更新が遅れる)。exact pin はどちらかの arch の
#   build を `breaks: world[busybox=...]` で落とす (r35 の pin は arm64 の release build を落とした)。名前だけなら各 arch が
#   自分の index の版 (amd64 = r35、arm64 = r32) に上がり、どちらも fix 以上になる。3 つは busybox の 1 つの
#   source package から出るので揃えて書く (busybox-binsh は同じ版の busybox を要求する)。
#   **期限付きの例外** (ADR-0036 は範囲 pin を認めていない): 追跡 = issue #832、期限 = 次の release tag の前、
#   外す条件 = base の digest が r32 以上を持つ (ADR-0036 D3)、または ADR-0036 の追補が決める規則に移す。
#   この 3 つの名前は check-apk-pins.sh からは pin に見えない (D3 の "can be dropped" の note は出ない): base の
#   `apk info -v` を digest を上げるたびに人が見る。名前だけでは版の下限が保証されないので、下の RUN の中で
#   3 つとも >= 1.37.0-r32 を build 時に検査する (満たさなければ build が落ちる)。
# kubectl (Go toolchain High) の版は alpine の pin とは別に選ぶ — バージョン選定の
# 経緯は上の ARG KUBECTL_VERSION 直下のコメント (workspace#33) を参照。
RUN apk add --no-cache --upgrade libssl3=3.5.10-r0 libcrypto3=3.5.10-r0 zlib=1.4-r0 busybox busybox-binsh ssl_client \
 && floor=1.37.0-r32 \
 && for p in busybox busybox-binsh ssl_client; do \
        v="$(apk info -v | sed -n "s/^${p}-\([0-9].*\)$/\1/p")"; \
        [ -n "${v}" ] && [ "$(apk version -t "${v}" "${floor}")" != "<" ] \
          || { echo "busybox floor: ${p} is ${v:-not installed}, need >= ${floor}" >&2; exit 1; }; \
    done \
 && apk add --no-cache \
        "ttyd=1.7.7-r0" \
        "tini=0.19.0-r3" \
 && adduser -D -u 1000 ttyd \
 && command -v wget >/dev/null \
 && ! command -v curl >/dev/null \
 && ! command -v bash >/dev/null \
 && ! apk info -e ca-certificates >/dev/null
# busybox の floor の検査 (for の block) も build 時の assert。上の 4 行は build 時の assert (失敗なら build が落ちる)。chart の ttyd readinessProbe
# (charts/ctf-user/templates/pod.yaml) が busybox wget に依存し (wget あり)、curl / bash は
# runtime に置かない (#504)、ca-certificates package も置かない (#517。base の
# ca-certificates-bundle は残る)。誰かが apk add に curl / bash / ca-certificates を戻す
# (または引き込む package を足す) と、ここで止まる。

COPY --from=kubectl --chmod=0755 /kubectl /usr/local/bin/kubectl

USER 1000:1000

# EXPOSE stays the historical port for backward compat (image default
# TTYD_PORT/TTYD_INTERFACE are unchanged — see entrypoint.sh). The ctf-user
# chart opts in to the P23-3 topology by setting TTYD_PORT to
# .Values.ttyd.upstreamPort (7682) + TTYD_INTERFACE=127.0.0.1, then fronts
# ttyd with the ttyd-proxy sidecar on this historical Ingress port (7681).
EXPOSE 7681

COPY --chmod=0755 entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/sbin/tini", "--", "/entrypoint.sh"]
