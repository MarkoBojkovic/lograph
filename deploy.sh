#!/usr/bin/env bash
# Run from a machine with kubectl access to the intended Numaflow installation.
set -euo pipefail
cd "$(dirname "$0")"
name=lograph-trace
resource="pipelines.numaflow.numaproj.io/$name"
namespace=${NAMESPACE:-numaflow-dev}
buffer=${ISB_SERVICE:-default}
action=${1:-deploy}
case "$action" in
  deploy|start|stop|status) ;;
  *) echo "Usage: ./deploy.sh [start|stop|status]" >&2; exit 2 ;;
esac
if (( $# > 1 )); then echo "Unexpected extra arguments" >&2; exit 2; fi
context=${KUBE_CONTEXT:-$(kubectl config current-context)}
k=(kubectl --context "$context" -n "$namespace")
echo "Cluster context $context · namespace $namespace · pipeline $name"

# Leave unrelated resources alone even if another project uses the same name.
managed() {
  local label
  label=$("${k[@]}" get "$1" --ignore-not-found -o 'jsonpath={.metadata.name}{"/"}{.metadata.labels.lograph-deployment}') || exit 1
  if [[ -z "$label" ]]; then return 1; fi
  if [[ "$label" == */continuous ]]; then return 0; fi
  echo "Refusing to modify unmanaged $1" >&2
  exit 1
}

if [[ "$action" == status ]]; then
  "${k[@]}" get "$resource"
  "${k[@]}" get pods -l "numaflow.numaproj.io/pipeline-name=$name"
  exit
fi

installed=false
if managed "$resource"; then installed=true; fi
if [[ "$action" == stop ]]; then
  if [[ "$installed" == false ]]; then echo "Pipeline is not installed."; exit 0; fi
  "${k[@]}" patch "$resource" --type=merge -p '{"spec":{"lifecycle":{"desiredPhase":"Paused"}}}'
  "${k[@]}" wait --for=jsonpath='{.status.phase}'=Paused "$resource" --timeout=240s
  "${k[@]}" wait --for=delete pod -l "numaflow.numaproj.io/pipeline-name=$name,numaflow.numaproj.io/vertex-name" --timeout=180s
  echo "Paused. Stored logs, graph state and consumer group are preserved."
  exit
fi

"${k[@]}" wait --for=condition=ChildrenResourcesHealthy \
  "interstepbufferservices.numaflow.numaproj.io/$buffer" --timeout=45s

if [[ "$action" == start && "$installed" == true ]]; then
  "${k[@]}" patch "$resource" --type=merge -p '{"spec":{"lifecycle":{"desiredPhase":"Running"}}}'
else
  if [[ ! "$buffer" =~ ^[a-z0-9][a-z0-9.-]*$ ]]; then echo "Invalid buffer name" >&2; exit 2; fi
  # Read only a literal value. Never source a local file as shell code.
  host_filter=''
  if [[ -f .postgres-host ]]; then
    host=$(<.postgres-host)
    if [[ ! "$host" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]]; then
      echo "Expected one hostname or IPv4 address in .postgres-host" >&2
      exit 1
    fi
    host_filter="s/POSTGRES_HOST, value: [^}]*/POSTGRES_HOST, value: \"$host\"/"
  fi
  temp=$(mktemp -d)
  trap 'rm -f "$temp/source.tgz" "$temp/pipeline.yaml"; rmdir "$temp"' EXIT
  files=(src/lograph/*.py src/lograph/parsers/*.py src/lograph/storage/*.py
         config/evidence_rules.toml sql/001_init_graph.sql deploy/install.py uv.lock)
  # Only the listed source files enter Kubernetes. Never include local logs or credentials.
  COPYFILE_DISABLE=1 tar -czf "$temp/source.tgz" "${files[@]}"
  if command -v sha256sum >/dev/null; then hash=(sha256sum); else hash=(shasum -a 256); fi
  revision=$("${hash[@]}" "${files[@]}" | "${hash[@]}" | cut -c1-16)
  bundle="$name-code-$revision"
  if ! managed "configmap/$bundle"; then
    "${k[@]}" create configmap "$bundle" --from-file="$temp/source.tgz" --dry-run=client -o yaml |
      "${k[@]}" label --local -f - lograph-deployment=continuous -o yaml |
      "${k[@]}" create -f -
  fi
  sed -e "s/__CODE_BUNDLE__/$bundle/g" -e "s/__ISB_SERVICE__/$buffer/g" \
    -e "$host_filter" numaflow-pipeline.yaml > "$temp/pipeline.yaml"
  if [[ -n "$host_filter" ]] && ! grep -Fq "POSTGRES_HOST, value: \"$host\"" "$temp/pipeline.yaml"; then
    echo "Could not set POSTGRES_HOST in the rendered pipeline" >&2
    exit 1
  fi
  if [[ "$installed" == true ]]; then
    "${k[@]}" apply -f "$temp/pipeline.yaml"
  else
    "${k[@]}" create --save-config -f "$temp/pipeline.yaml"
  fi
fi

echo "Waiting for Numaflow. If startup fails, check ./deploy.sh status or use ./deploy.sh stop."
"${k[@]}" wait --for=jsonpath='{.status.phase}'=Running "$resource" --timeout=180s
"${k[@]}" wait --for=condition=VerticesHealthy "$resource" --timeout=420s
# Numaflow may mark the vertex resources healthy before the mapper finishes starting.
expected=$("${k[@]}" get "$resource" -o 'jsonpath={.spec.vertices[?(@.name=="lograph")].volumes[?(@.name=="code")].configMap.name}')
[[ -n "$expected" ]] || { echo "No mapper bundle found." >&2; exit 1; }
deadline=$((SECONDS+420))
for vertex in in lograph out; do
  selector="numaflow.numaproj.io/pipeline-name=$name,numaflow.numaproj.io/vertex-name=$vertex"
  while true; do
    pods=$("${k[@]}" get pods -l "$selector" -o 'jsonpath={range .items[*]}{.status.conditions[?(@.type=="Ready")].status}{"|"}{.spec.volumes[?(@.name=="code")].configMap.name}{"|"}{.metadata.deletionTimestamp}{"\n"}{end}')
    if [[ "$vertex" == lograph ]]; then ready="True|$expected|"; else ready="True||"; fi
    if grep -Fxq "$ready" <<< "$pods"; then break; fi
    if (( SECONDS >= deadline )); then echo "Timed out waiting for $vertex. Check ./deploy.sh status." >&2; exit 1; fi
    sleep 3
  done
done
echo "Running continuously. You can disconnect. Use ./deploy.sh stop to pause."
