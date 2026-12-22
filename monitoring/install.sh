#!/usr/bin/env bash
set -euo pipefail
set +x
cd "$(dirname "$0")"
k=(kubectl -n numaflow-dev)
[[ $(kubectl config current-context) == 'kubernetes-admin@cluster.local' ]] || {
  echo 'Pogrešan Kubernetes kontekst. Proveri sudo kubectl config current-context.' >&2
  exit 1
}
action=${1:-install}
status() {
  "${k[@]}" get pods -l app=lograph-monitor
  "${k[@]}" logs deployment/lograph-monitor -c collector --tail=10
}
case "$action" in
  status) status; exit ;;
  check) "${k[@]}" exec deployment/lograph-monitor -c collector -- python -B /app/collector.py --dry-run; exit ;;
  stop) "${k[@]}" scale deployment/lograph-monitor --replicas=0; exit ;;
  install) ;;
  *) echo "Upotreba: sudo bash install.sh [install [host-file]|check|status|stop]" >&2; exit 1 ;;
esac
"${k[@]}" get pipeline lograph-trace -o name
host_file=${2:-../.postgres-host}
if [[ ! -f "$host_file" ]]; then
  echo "Nedostaje $host_file. Navedi putanju do .postgres-host posle install." >&2
  exit 1
fi
host=$(<"$host_file")
if [[ ! "$host" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]]; then
  echo "Očekuje se jedan hostname ili IPv4 adresa u $host_file." >&2
  exit 1
fi
revision=$(sha256sum collector.py requirements.txt | sha256sum | cut -c1-16)
secret=$("${k[@]}" get secret lograph-monitor-db --ignore-not-found -o name)
if [[ -z $secret ]]; then
  read -rs -p 'Lozinka novog korisnika lograph_metrics_writer: ' password
  echo
  [[ -n $password ]] || { echo 'Prazna lozinka.' >&2; exit 1; }
  printf '%s' "$password" | "${k[@]}" create secret generic lograph-monitor-db --from-file=password=/dev/stdin
  unset password
fi
"${k[@]}" create configmap lograph-monitor-code --from-file=collector.py --from-file=requirements.txt --dry-run=client -o yaml |
  "${k[@]}" apply -f -
sed -e "s/__REVISION__/$revision/g" -e "s/__PGHOST__/$host/g" monitor.yaml | "${k[@]}" apply -f -
"${k[@]}" rollout status deployment/lograph-monitor --timeout=240s
status
