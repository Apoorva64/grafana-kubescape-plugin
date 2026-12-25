#!/usr/bin/env bash
set -euo pipefail

KUBECONFIG_SRC="/output/admin.kubeconfig"
KUBECONFIG_OUT="/output/config"
RELEASE_NAME="kubescape"
RELEASE_NAMESPACE="kubescape"
CHART="/sandbox/charts/kubescape-operator-1.43.0.tgz"
VALUES="/sandbox/kubescape-values.yaml"
WORKLOADS="/sandbox/demo-workloads.yaml"
SCAN_TIMEOUT="${SANDBOX_SCAN_TIMEOUT_SECONDS:-900}"

log() {
  printf '[sandbox-bootstrap] %s\n' "$*"
}

count_resources() {
  local out
  out="$(kubectl get "$@" --no-headers 2>/dev/null || true)"
  if [ -z "$out" ]; then
    printf '0'
  else
    printf '%s\n' "$out" | wc -l | tr -d ' '
  fi
}

log "Waiting for k3s kubeconfig..."
for _ in $(seq 1 120); do
  if [ -s "$KUBECONFIG_SRC" ]; then
    break
  fi
  sleep 2
done
if [ ! -s "$KUBECONFIG_SRC" ]; then
  log "ERROR: k3s did not write $KUBECONFIG_SRC"
  exit 1
fi

sed 's#https://127.0.0.1:6443#https://cluster:6443#g' "$KUBECONFIG_SRC" > "$KUBECONFIG_OUT"
chmod 0644 "$KUBECONFIG_OUT"
export KUBECONFIG="$KUBECONFIG_OUT"

log "Waiting for Kubernetes API..."
for _ in $(seq 1 120); do
  if kubectl get --raw=/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
kubectl get --raw=/readyz >/dev/null
kubectl wait --for=condition=Ready node --all --timeout=180s >/dev/null

log "Applying vulnerable and misconfigured demo workloads..."
kubectl apply -f "$WORKLOADS"
kubectl -n demo-apps rollout status deployment/legacy-httpd --timeout=300s
kubectl -n demo-apps rollout status deployment/payments-api --timeout=300s
kubectl -n demo-apps rollout status deployment/web-nginx --timeout=300s
kubectl -n default rollout status deployment/debug-shell --timeout=300s

log "Installing/upgrading Kubescape operator ${RELEASE_NAME}..."
helm upgrade --install "$RELEASE_NAME" "$CHART" \
  --namespace "$RELEASE_NAMESPACE" \
  --create-namespace \
  -f "$VALUES" \
  --timeout 10m \
  --wait

log "Triggering Kubescape posture and vulnerability scans..."
kubectl -n "$RELEASE_NAMESPACE" delete job sandbox-posture-scan sandbox-vuln-scan --ignore-not-found >/dev/null 2>&1 || true
kubectl -n "$RELEASE_NAMESPACE" create job --from=cronjob/kubescape-scheduler sandbox-posture-scan >/dev/null
kubectl -n "$RELEASE_NAMESPACE" create job --from=cronjob/kubevuln-scheduler sandbox-vuln-scan >/dev/null

log "Waiting for Kubescape Storage scan records (timeout ${SCAN_TIMEOUT}s)..."
deadline=$((SECONDS + SCAN_TIMEOUT))
ready=0
while [ "$SECONDS" -lt "$deadline" ]; do
  wcss="$(count_resources workloadconfigurationscansummaries -A)"
  vms="$(count_resources vulnerabilitymanifestsummaries -A)"
  vms_demo="$(count_resources vulnerabilitymanifestsummaries -n demo-apps)"
  vm_count="$(count_resources vulnerabilitymanifests -n "$RELEASE_NAMESPACE")"

  matches=0
  if [ "$vm_count" -gt 0 ]; then
    while IFS= read -r vm_name; do
      [ -n "$vm_name" ] || continue
      value="$(kubectl get vulnerabilitymanifests -n "$RELEASE_NAMESPACE" "$vm_name" -o json 2>/dev/null | jq '[.spec.payload.matches[]?] | length' 2>/dev/null || echo 0)"
      if [ "${value:-0}" -gt "$matches" ]; then
        matches="$value"
      fi
      if [ "$matches" -gt 0 ]; then
        break
      fi
    done < <(kubectl get vulnerabilitymanifests -n "$RELEASE_NAMESPACE" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)
  fi

  failed_controls=0
  wcss_name="$(kubectl get workloadconfigurationscansummaries -n demo-apps -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
  if [ -n "$wcss_name" ]; then
    failed_controls="$(kubectl get workloadconfigurationscansummaries -n demo-apps "$wcss_name" -o json 2>/dev/null | jq '[.spec.controls // {} | to_entries[] | select(.value.status.status == "failed")] | length' 2>/dev/null || echo 0)"
  fi

  log "Storage: WCSS=$wcss VMS=$vms demo-apps VMS=$vms_demo VM=$vm_count VM matches=$matches failed controls=$failed_controls"
  if [ "$wcss" -ge 4 ] && [ "$vms_demo" -ge 3 ] && [ "$vm_count" -ge 4 ] && [ "$matches" -gt 0 ] && [ "${failed_controls:-0}" -gt 0 ]; then
    ready=1
    break
  fi
  sleep 10
done

if [ "$ready" -ne 1 ]; then
  log "ERROR: Kubescape scan data did not become ready before the timeout."
  log "Recent jobs:"
  kubectl -n "$RELEASE_NAMESPACE" get jobs,pods 2>&1 || true
  log "Operator command state:"
  kubectl get operatorcommands -n "$RELEASE_NAMESPACE" 2>&1 || true
  log "Kubevuln logs:"
  kubectl -n "$RELEASE_NAMESPACE" logs deploy/kubevuln --tail=80 2>&1 || true
  log "Operator logs:"
  kubectl -n "$RELEASE_NAMESPACE" logs deploy/operator --tail=80 2>&1 || true
  exit 1
fi

log "Kubescape sandbox data is ready. Grafana will start once this container exits."
log "Grafana login: admin / admin"
