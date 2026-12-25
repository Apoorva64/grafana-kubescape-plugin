ARG GRAFANA_VERSION=13.2.0

FROM node:26.4.0-bookworm-slim AS frontend
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM golang:1.27.3-bookworm AS backend
WORKDIR /src
ARG TARGETARCH=amd64
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -o /out/gpx_backend ./pkg

FROM grafana/grafana:${GRAFANA_VERSION}
ARG TARGETARCH=amd64

USER root
RUN mkdir -p /var/lib/grafana/plugins/apoorva64-kubescape-app /var/lib/grafana/data \
    && chown -R 472:0 /var/lib/grafana
COPY --from=frontend /src/dist/ /var/lib/grafana/plugins/apoorva64-kubescape-app/
COPY --from=backend /out/gpx_backend /var/lib/grafana/plugins/apoorva64-kubescape-app/gpx_backend
RUN cp /var/lib/grafana/plugins/apoorva64-kubescape-app/gpx_backend "/var/lib/grafana/plugins/apoorva64-kubescape-app/gpx_backend_linux_${TARGETARCH}" \
    && chmod 0755 /var/lib/grafana/plugins/apoorva64-kubescape-app/gpx_backend* \
    && chown -R 472:0 /var/lib/grafana
USER 472
