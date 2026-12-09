# contelys/edge: the official APISIX image of the test baseline, pinned at its digest (Edge detailed
# design, section 08). It adds no plugin and no code.
FROM apache/apisix:3.21.0-debian@sha256:1741a8e1186e5c39ea10e6b4fb3e682534d1705efb8328195de5b41ad0657380

# The default config.yaml, which the image scan uses. Each instance mounts the config.yaml that the
# renderer writes for its installation in its place.
COPY --chown=apisix:root config.yaml /usr/local/apisix/conf/config.yaml

USER root

# Debian's fixes for the packages of the base image in which the image scan finds a HIGH or CRITICAL
# finding that has a fix (Q71 of Edge's plan). apt upgrades the packages named here, and another
# package only where a new version of one of them needs it. It installs no new package and removes
# none, so APISIX, itself a package of the image from APISIX's own repository, stays as it is. A
# package joins the list when the scan reports a fix for it, and leaves it when a move of the test
# baseline brings the fix.
RUN apt-get update \
 && apt-get install --yes --no-install-recommends --only-upgrade --no-remove \
      bsdutils libblkid1 libc-bin libc6 libmount1 libpam-modules libpam-modules-bin libpam-runtime \
      libpam0g libsmartcols1 libuuid1 libzstd1 mount util-linux util-linux-extra zlib1g \
 && rm -rf /var/lib/apt/lists/*

# APISIX reads its routes only from conf/apisix.yaml. The link points into /etc/edge/routes, where each
# instance mounts the directory that holds its apisix.yaml, so that a file renamed into place there is
# applied without a restart (Edge ADR 0003). /etc/edge also receives the trust store, ca.crt.
RUN mkdir -p /etc/edge/routes && ln -s /etc/edge/routes/apisix.yaml /usr/local/apisix/conf/apisix.yaml
USER apisix
