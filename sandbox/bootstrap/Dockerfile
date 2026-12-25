FROM alpine:3.20

ARG TARGETARCH=amd64
ARG KUBECTL_VERSION=v1.31.1
ARG HELM_VERSION=v3.16.2

RUN apk add --no-cache bash ca-certificates curl jq openssl sed coreutils \
    && curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl" -o /usr/local/bin/kubectl \
    && chmod 0755 /usr/local/bin/kubectl \
    && curl -fsSL "https://get.helm.sh/helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz" -o /tmp/helm.tar.gz \
    && tar -xzf /tmp/helm.tar.gz -C /tmp \
    && cp "/tmp/linux-${TARGETARCH}/helm" /usr/local/bin/helm \
    && chmod 0755 /usr/local/bin/helm \
    && rm -rf /tmp/helm.tar.gz "/tmp/linux-${TARGETARCH}"

COPY bootstrap/bootstrap.sh /usr/local/bin/bootstrap.sh
COPY charts /sandbox/charts
COPY kubescape-values.yaml demo-workloads.yaml /sandbox/
RUN chmod 0755 /usr/local/bin/bootstrap.sh

ENTRYPOINT ["/usr/local/bin/bootstrap.sh"]
