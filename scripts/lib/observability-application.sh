#!/usr/bin/env bash
# Prometheus, Loki, Grafana, and Alloy application acceptance helpers.
# Sourced by the live entry point; this file performs no work while sourced.
# shellcheck disable=SC2016,SC2129,SC2154 # Remote expansion and runner globals are intentional.

# shellcheck source=scripts/lib/compose-provider.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/compose-provider.sh" || return 1
# shellcheck source=scripts/lib/observability-application-probes.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/observability-application-probes.sh" || return 1

readonly OBSERVABILITY_ADMIN_PASSWORD="boxferry-public-observability-admin-canary"
readonly OBSERVABILITY_PROVIDER_VERSION="${BOXFERRY_COMPOSE_PROVIDER_VERSION}"
readonly OBSERVABILITY_PROVIDER_SHA256="${BOXFERRY_COMPOSE_PROVIDER_SHA256}"
readonly OBSERVABILITY_HTTP_PORT="13000"
readonly OBSERVABILITY_ARCHIVE_MAX_BYTES="2147483648"
readonly OBSERVABILITY_MIN_CPUS="2"
readonly OBSERVABILITY_MIN_MEMORY_KIB="4194304"
readonly OBSERVABILITY_MIN_DISK_KIB="8388608"

observability_fixture_root() {
  printf '%s/fixtures/conformance/observability-application\n' \
    "${repository_root:?caller must supply repository_root}"
}

observability_image_reference() {
  local id=$1
  printf 'registry.invalid/boxferry-test/observability-application:%s\n' "${id}"
}

observability_validate_resource_budget() {
  local cpus memory_kib graph_root disk_kib path observed
  cpus="$(nproc)"
  memory_kib="$(awk '$1 == "MemAvailable:" { print $2 }' /proc/meminfo)"
  graph_root="$("${engine}" info --format '{{.Store.GraphRoot}}')"
  disk_kib=""
  for path in "${runtime_root:?caller must supply runtime_root}" "${graph_root}"; do
    observed="$(df --output=avail -k -- "${path}" | awk 'NR == 2 { print $1 }')"
    if [[ -z "${disk_kib}" || "${observed}" -lt "${disk_kib}" ]]; then
      disk_kib="${observed}"
    fi
  done

  [[ "${cpus}" =~ ^[0-9]+$ && "${cpus}" -ge "${OBSERVABILITY_MIN_CPUS}" ]] || {
    printf 'Observability profile requires at least %s CPUs; found %s.\n' \
      "${OBSERVABILITY_MIN_CPUS}" "${cpus:-unknown}" >&2
    return 1
  }
  [[ "${memory_kib}" =~ ^[0-9]+$ && "${memory_kib}" -ge "${OBSERVABILITY_MIN_MEMORY_KIB}" ]] || {
    printf 'Observability profile requires at least 4 GiB available memory; found %s KiB.\n' \
      "${memory_kib:-unknown}" >&2
    return 1
  }
  [[ "${disk_kib}" =~ ^[0-9]+$ && "${disk_kib}" -ge "${OBSERVABILITY_MIN_DISK_KIB}" ]] || {
    printf 'Observability profile requires at least 8 GiB free disk; found %s KiB.\n' \
      "${disk_kib:-unknown}" >&2
    return 1
  }

  printf '%s OBSERVABILITY BUDGET cpus=%s memory-available-kib=%s disk-available-kib=%s\n' \
    "$(timestamp)" "${cpus}" "${memory_kib}" "${disk_kib}"
}

observability_validate_alloy_scrape_timing() {
  local config=${1:?Alloy configuration required}

  awk '
    $0 == "prometheus.scrape \"boxferry_fixture\" {" {
      in_scrape = 1
      blocks++
      next
    }
    in_scrape && $0 == "}" {
      in_scrape = 0
      next
    }
    in_scrape && $0 ~ /^[[:space:]]*scrape_interval[[:space:]]*=[[:space:]]*"[0-9]+s"[[:space:]]*$/ {
      value = $0
      sub(/^[^"]*"/, "", value)
      sub(/s"[[:space:]]*$/, "", value)
      interval = value + 0
      intervals++
    }
    in_scrape && $0 ~ /^[[:space:]]*scrape_timeout[[:space:]]*=[[:space:]]*"[0-9]+s"[[:space:]]*$/ {
      value = $0
      sub(/^[^"]*"/, "", value)
      sub(/s"[[:space:]]*$/, "", value)
      timeout = value + 0
      timeouts++
    }
    END {
      exit !(blocks == 1 && intervals == 1 && timeouts == 1 &&
        timeout > 0 && timeout < interval)
    }
  ' "${config}" || {
    printf '%s\n' \
      'Observability Alloy scrape timing requires one positive timeout strictly below its interval.' \
      >&2
    return 1
  }
}

observability_validate_catalogues() {
  local fixture file
  fixture="$(observability_fixture_root)"
  awk -F '\t' -v image_pattern=':[^/@]+@sha256:[0-9a-f]{64}$' '
    NF && $1 !~ /^#/ {
      if (NF != 7 || $2 !~ image_pattern || $3 == "" ||
          $4 == "" || index($5, "https://") != 1 || $6 != "transient-test-pull" ||
          $7 != "linux/amd64" || seen[$1]++) {
        printf "Invalid observability image row at line %d: %s\\n", NR, $0 > "/dev/stderr"
        bad = 1
      }
      count++
    }
    END { exit bad || count != 5 }
  ' "${fixture}/images.tsv"
  awk -F '\t' -v version="${OBSERVABILITY_PROVIDER_VERSION}" \
    -v sha="${OBSERVABILITY_PROVIDER_SHA256}" '
    NF && $1 !~ /^#/ {
      if (NF != 8 || $1 != "docker-compose" || $2 != version ||
        $3 != ("https://github.com/docker/compose/releases/download/v" version "/docker-compose-linux-x86_64") ||
          $4 != sha || $5 != "Apache-2.0" || $6 != "https://github.com/docker/compose" ||
          $7 != "downloaded-test-tool" || $8 != "linux/amd64") {
        printf "Invalid observability provider row at line %d: %s\\n", NR, $0 > "/dev/stderr"
        bad = 1
      }
      count++
    }
    END { exit bad || count != 1 }
  ' "${fixture}/providers.tsv"
  for file in compose.yaml config.alloy dashboard.json grafana-dashboards.yaml \
    grafana-datasources.yaml images.tsv loki.yaml producer.sh prometheus.yml providers.tsv README.md; do
    [[ -s "${fixture}/${file}" ]]
  done
  jq --exit-status '
    .uid == "boxferry-observability" and
    any(.panels[].targets[]?; .expr == "boxferry_fixture_temperature_celsius{source=\"controlled\"}") and
    any(.panels[].targets[]?; .expr == "{job=\"boxferry_fixture\"} |= \"boxferry-observability-known-log\"")
  ' "${fixture}/dashboard.json" > /dev/null
  grep --fixed-strings --quiet 'retention_period: 24h' "${fixture}/loki.yaml"
  grep --fixed-strings --quiet 'url = "http://prometheus:9090/api/v1/write"' \
    "${fixture}/config.alloy"
  grep --fixed-strings --quiet 'url = "http://loki:3100/loki/api/v1/push"' \
    "${fixture}/config.alloy"
  observability_validate_alloy_scrape_timing "${fixture}/config.alloy"
}

observability_validate_provider() {
  local provider=${BOXFERRY_COMPOSE_BIN:-${repository_root}/target/tools/docker-compose}
  local observed_sha observed_version
  [[ -x "${provider}" ]] || {
    printf 'Observability profile requires executable Docker Compose %s at %s.\n' \
      "${OBSERVABILITY_PROVIDER_VERSION}" "${provider}" >&2
    return 1
  }
  observed_sha="$(sha256sum "${provider}" | awk '{ print $1 }')"
  [[ "${observed_sha}" == "${OBSERVABILITY_PROVIDER_SHA256}" ]] || {
    printf 'Docker Compose checksum mismatch: expected %s, observed %s.\n' \
      "${OBSERVABILITY_PROVIDER_SHA256}" "${observed_sha}" >&2
    return 1
  }
  observed_version="$("${provider}" version --short | sed 's/^v//')"
  [[ "${observed_version}" == "${OBSERVABILITY_PROVIDER_VERSION}" ]] || {
    printf 'Docker Compose version mismatch: expected %s, observed %s.\n' \
      "${OBSERVABILITY_PROVIDER_VERSION}" "${observed_version}" >&2
    return 1
  }
}

observability_verify_producer() {
  local temporary status=0
  temporary="$(mktemp -d /tmp/boxferry-observability-producer.XXXXXX)"
  sh "$(observability_fixture_root)/producer.sh" self-test "${temporary}" || status=$?
  rm -rf -- "${temporary}"
  return "${status}"
}

observability_prepare_image_archive() {
  local archive=${1:?archive path required}
  if [[ -s "${archive}" ]]; then
    [[ "$(stat -c '%s' "${archive}")" -le "${OBSERVABILITY_ARCHIVE_MAX_BYTES}" ]] || {
      printf 'Existing observability image archive exceeds 2 GiB cap.\n' >&2
      return 1
    }
    return 0
  fi

  local fixture id reference expected_digest observed_digest cache_status archive_alias
  local archive_directory archive_size observed_architecture observed_os observed_identity
  fixture="$(observability_fixture_root)" || return $?
  [[ -s "${fixture}/images.tsv" ]] || return 1
  archive_directory="$(mktemp -d "${runtime_root}/observability-image-archives.XXXXXX")" || return $?
  while IFS=$'\t' read -r id reference _ _ _ _ platform; do
    [[ -z "${id}" || "${id}" == \#* ]] && continue
    [[ "${platform}" == linux/amd64 ]] || return 1
    expected_digest="${reference##*@}"
    cache_status=0
    engine_image_available "probe observability ${id} image cache" "${reference}" || cache_status=$?
    if ((cache_status == 1)); then
      timed_operation 8m "pull digest-pinned observability ${id} image" \
        "${engine}" pull --quiet --platform linux/amd64 "${reference}" \
        > "${artifact_root}/observability-${id}.pull.log" || return $?
      record_run_owned_host_image "${reference}" || return $?
    elif ((cache_status != 0)); then
      return "${cache_status}"
    fi
    observed_identity="$(engine_operation "inspect observability ${id} image identity" image inspect \
      --format '{{.Digest}} {{.Architecture}} {{.Os}}' "${reference}")" || return $?
    read -r observed_digest observed_architecture observed_os <<< "${observed_identity}" || return $?
    [[ "${observed_digest}" == "${expected_digest}" &&
      "${observed_architecture}" == amd64 && "${observed_os}" == linux ]] ||
      {
        printf 'Observability image identity mismatch for %s: %s %s/%s.\n' \
          "${id}" "${observed_digest}" "${observed_os}" "${observed_architecture}" >&2
        return 1
      }
    archive_alias="$(archive_host_alias observability "${id}")" || return $?
    record_run_owned_archive_alias "${reference}" "${archive_alias}" "observability ${id}" || return $?
    verify_run_owned_archive_alias "${archive_alias}" || return $?
    timed_operation 10m "archive observability ${id} image" \
      "${engine}" save --format oci-archive \
      --output "${archive_directory}/${id}.oci.tar" "${archive_alias}" || return $?
    bind_saved_oci_archive_identity "${archive_alias}" "${archive_directory}/${id}.oci.tar" || return $?
    release_run_owned_host_image "${archive_alias}" || return $?
    release_run_owned_host_image "${reference}" || return $?
  done < "${fixture}/images.tsv" || return $?
  timed_operation 10m 'bundle digest-pinned observability image archives' \
    tar --create --remove-files --file "${archive}" --directory "${archive_directory}" . || return $?
  rm -rf -- "${archive_directory}" || return $?
  chmod 0644 "${archive}" || return $?
  archive_size="$(stat -c '%s' "${archive}")" || return $?
  [[ "${archive_size}" -le "${OBSERVABILITY_ARCHIVE_MAX_BYTES}" ]] || {
    printf 'Observability image archive exceeds 2 GiB cap: %s bytes.\n' "${archive_size}" >&2
    return 1
  }
}

observability_assert_loaded_images() {
  local socket=$1 fixture id nested_reference status
  fixture="$(observability_fixture_root)" || return $?
  [[ -s "${fixture}/images.tsv" ]] || return 1
  while IFS=$'\t' read -r id _ _ _ _ _ _; do
    [[ -z "${id}" || "${id}" == \#* ]] && continue
    nested_reference="$(observability_image_reference "${id}")" || return $?
    status=0
    observability_presence "${socket}" image "${nested_reference}" || status=$?
    if ((status != 0)); then
      printf 'Could not verify loaded observability %s image.\n' "${id}" >&2
      return "${status}"
    fi
  done < "${fixture}/images.tsv" || return $?
}

observability_presence() {
  local socket=$1 kind=$2 name=$3 status=0
  if [[ ! -S "${socket}" ]]; then
    # shellcheck disable=SC2034 # Shared presence state is sticky for the owning runner.
    native_presence_unverified=true
    printf '%s\n' 'Observability presence requires the explicit owned Unix socket.' >&2
    return 2
  fi
  native_presence 90s "${engine}" "${kind}" "${name}" "${socket}" || status=$?
  case "${status}" in
    0 | 1) return "${status}" ;;
    *)
      # shellcheck disable=SC2034 # Shared presence state is consumed by cleanup.
      native_presence_unverified=true
      return 2
      ;;
  esac
}

observability_prepare_application_target() {
  local outer=$1 prefix=$2 socket_directory=$3 fixture destination
  local target id alias nested_reference
  fixture="$(observability_fixture_root)" || return $?
  verify_archive_image_bindings observability "${fixture}" || return $?
  target="$(archive_target_id "${outer}")" || {
    # shellcheck disable=SC2034 # The owning live runner consumes this sticky cleanup flag.
    native_presence_unverified=true
    return 1
  }
  engine_operation 'copy rootless observability network configuration' cp \
    "${repository_root}/fixtures/conformance/podman-live/apply-target-containers.conf" \
    "${outer}:/tmp/99-boxferry-live.conf" || return $?
  # shellcheck disable=SC2016 # HOME expands inside the nested target.
  engine_operation 'prepare rootless observability network configuration' \
    exec "${outer}" /bin/sh -ceu \
    'mkdir -p "$HOME/.config/containers/containers.conf.d"; cp /tmp/99-boxferry-live.conf "$HOME/.config/containers/containers.conf.d/99-boxferry-live.conf"' || return $?
  # shellcheck disable=SC2016 # Archive loop expands inside the nested target.
  timed_operation 15m 'load digest-pinned observability application archives' \
    "${engine}" exec "${target}" /bin/sh -ceu '
      directory=/tmp/boxferry-observability-images
      mkdir -p "$directory"
      trap "rm -rf -- \"$directory\"" EXIT
      tar -xf /boxferry-workload.tar -C "$directory"
 for archive in "$directory"/*.oci.tar; do
   podman load --input "$archive"
   rm -f -- "$archive"
 done
 rmdir "$directory"
    ' > /dev/null || return $?
  while IFS=$'\t' read -r id _ _ _ _ _ _; do
    [[ -z "${id}" || "${id}" == \#* ]] && continue
    alias="$(archive_host_alias observability "${id}")" || return $?
    nested_reference="$(observability_image_reference "${id}")" || return $?
    restore_nested_archive_alias "${outer}" "${alias}" "${nested_reference}" || return $?
  done < "${fixture}/images.tsv" || return $?
  destination="/tmp/boxferry-fixture/${prefix}"
  engine_operation 'create disposable observability fixture directory' \
    exec "${outer}" mkdir -p -- "${destination}" || return $?
  engine_operation 'copy reviewed observability fixture' \
    cp "${fixture}/." "${outer}:${destination}" || return $?
  if ! engine_operation 'validate reviewed observability Alloy configuration' \
    exec "${outer}" podman run --rm --pull=never --network none \
    --volume "${destination}/config.alloy:/etc/alloy/config.alloy:ro" \
    "$(observability_image_reference alloy)" \
    validate /etc/alloy/config.alloy > /dev/null 2>&1; then
    printf '%s\n' 'Pinned Alloy configuration validation failed.' >&2
    return 1
  fi
  activate_outer_runtime "${socket_directory}" || return $?
  observability_assert_loaded_images "${socket_directory}/podman.sock" || return $?
}

observability_remote() {
  local socket=$1
  shift
  podman_socket "${socket}" "Observability ${1:-command}" "$@"
}

observability_clock() {
  printf '%s\n' "${SECONDS}"
}

observability_wait_for() {
  local deadline_seconds=$1 description=$2
  shift 2
  local now deadline
  now=$(observability_clock)
  deadline=$((now + deadline_seconds))
  local OBSERVABILITY_WAIT_DEADLINE=${deadline}
  while ((now < deadline)); do
    if "$@" > /dev/null 2>&1; then
      now=$(observability_clock)
      ((now < deadline)) && return 0
      break
    fi
    now=$(observability_clock)
    ((now < deadline)) || break
    sleep "$((deadline - now < 2 ? deadline - now : 2))"
    now=$(observability_clock)
  done
  printf 'Timed out after %ss waiting for observability %s.\n' \
    "${deadline_seconds}" "${description}" >&2
  return 1
}

observability_assert_clean_prefix() {
  local socket=$1 prefix=$2 listing
  local -a collisions=()
  listing="$({
    observability_remote "${socket}" ps -a --format '{{.Names}}' || exit $?
    observability_remote "${socket}" volume ls --format '{{.Name}}' || exit $?
    observability_remote "${socket}" network ls --format '{{.Name}}'
  })" || {
    printf 'Could not inspect resources for observability prefix %s.\n' "${prefix}" >&2
    return 2
  }
  mapfile -t collisions < <(printf '%s\n' "${listing}" | awk -v prefix="${prefix}" 'index($0, prefix) == 1')
  if ((${#collisions[@]} > 0)); then
    printf 'Refusing observability provisioning because prefix %s owns resources:\n' \
      "${prefix}" >&2
    printf '  %s\n' "${collisions[@]}" >&2
    return 1
  fi
}

observability_expect_collision() {
  local status=0
  observability_assert_clean_prefix "$@" || status=$?
  if ((status == 1)); then
    return 0
  fi
  if ((status == 0)); then
    printf 'Observability collision check unexpectedly found a clean prefix.\n' >&2
    return 1
  fi
  return "${status}"
}

observability_create_edge_and_peer() {
  local socket=$1 prefix=$2 run=$3 status=0
  observability_presence "${socket}" network "${prefix}-observability-edge" || status=$?
  case "${status}" in
    0) ;;
    1)
      observability_remote "${socket}" network create \
        --label "io.boxferry.live-run=${run}" --label io.boxferry.shared=true \
        "${prefix}-observability-edge" > /dev/null || return $?
      ;;
    *) return 2 ;;
  esac
  status=0
  observability_presence "${socket}" container "${prefix}-observability-boundary-peer" || status=$?
  case "${status}" in
    0) return 0 ;;
    1)
      observability_remote "${socket}" run --pull=never --detach \
        --name "${prefix}-observability-boundary-peer" \
        --label "io.boxferry.live-run=${run}" \
        --label "io.boxferry.application=${prefix}-boundary" \
        --network "${prefix}-observability-edge" \
        "$(observability_image_reference producer)" sleep 86400 > /dev/null
      ;;
    *) return 2 ;;
  esac
}

observability_create_cli_metrics_producer() {
  local socket=$1 prefix=$2 run=$3 fixture_root
  fixture_root="/tmp/boxferry-fixture/${prefix}"
  observability_remote "${socket}" run --pull=never --detach \
    --name "${prefix}-observability-metrics-producer" \
    --label "io.boxferry.live-run=${run}" \
    --label "io.boxferry.application=${prefix}-observability" \
    --network "${prefix}-observability-backend:alias=metrics-producer" \
    --volume "${fixture_root}:/fixture:ro" \
    "$(observability_image_reference producer)" \
    /bin/sh /fixture/producer.sh metrics > /dev/null
}

observability_create_cli_log_producer() {
  local socket=$1 prefix=$2 run=$3 fixture_root
  fixture_root="/tmp/boxferry-fixture/${prefix}"
  observability_remote "${socket}" run --pull=never --detach \
    --name "${prefix}-observability-log-producer" \
    --label "io.boxferry.live-run=${run}" \
    --label "io.boxferry.application=${prefix}-observability" \
    --network "${prefix}-observability-backend" \
    --volume "${fixture_root}:/fixture:ro" \
    --volume "${prefix}-observability-telemetry-logs:/var/log/boxferry" \
    "$(observability_image_reference producer)" \
    /bin/sh /fixture/producer.sh logs > /dev/null
}

observability_create_cli_prometheus() {
  local socket=$1 prefix=$2 run=$3 fixture_root
  fixture_root="/tmp/boxferry-fixture/${prefix}"
  observability_remote "${socket}" run --pull=never --detach \
    --name "${prefix}-observability-prometheus" \
    --label "io.boxferry.live-run=${run}" \
    --label "io.boxferry.application=${prefix}-observability" \
    --requires "${prefix}-observability-metrics-producer" \
    --network "${prefix}-observability-backend:alias=prometheus" \
    --volume "${fixture_root}/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
    --volume "${prefix}-observability-prometheus-data:/prometheus" \
    "$(observability_image_reference prometheus)" \
    --config.file=/etc/prometheus/prometheus.yml \
    --storage.tsdb.path=/prometheus --storage.tsdb.retention.time=24h \
    --web.enable-remote-write-receiver > /dev/null
}

observability_create_cli_loki() {
  local socket=$1 prefix=$2 run=$3 fixture_root
  fixture_root="/tmp/boxferry-fixture/${prefix}"
  observability_remote "${socket}" run --pull=never --detach \
    --name "${prefix}-observability-loki" \
    --label "io.boxferry.live-run=${run}" \
    --label "io.boxferry.application=${prefix}-observability" \
    --network "${prefix}-observability-backend:alias=loki" \
    --volume "${fixture_root}/loki.yaml:/etc/loki/loki.yaml:ro" \
    --volume "${prefix}-observability-loki-data:/loki" \
    "$(observability_image_reference loki)" \
    -config.file=/etc/loki/loki.yaml > /dev/null
}

observability_create_cli_alloy() {
  local socket=$1 prefix=$2 run=$3 fixture_root
  fixture_root="/tmp/boxferry-fixture/${prefix}"
  observability_remote "${socket}" run --pull=never --detach \
    --name "${prefix}-observability-alloy" \
    --label "io.boxferry.live-run=${run}" \
    --label "io.boxferry.application=${prefix}-observability" \
    --requires "${prefix}-observability-prometheus,${prefix}-observability-loki,${prefix}-observability-log-producer" \
    --network "${prefix}-observability-backend" \
    --volume "${fixture_root}/config.alloy:/etc/alloy/config.alloy:ro" \
    --volume "${prefix}-observability-alloy-data:/var/lib/alloy/data" \
    --volume "${prefix}-observability-telemetry-logs:/var/log/boxferry:ro" \
    "$(observability_image_reference alloy)" \
    run --storage.path=/var/lib/alloy/data /etc/alloy/config.alloy > /dev/null
}

observability_create_cli_grafana() {
  local socket=$1 prefix=$2 run=$3 fixture_root
  fixture_root="/tmp/boxferry-fixture/${prefix}"
  observability_remote "${socket}" run --pull=never --detach \
    --name "${prefix}-observability-grafana" \
    --label "io.boxferry.live-run=${run}" \
    --label "io.boxferry.application=${prefix}-observability" \
    --requires "${prefix}-observability-prometheus,${prefix}-observability-loki,${prefix}-observability-alloy" \
    --network "${prefix}-observability-backend:alias=grafana" \
    --network "${prefix}-observability-edge:alias=grafana" \
    --publish "127.0.0.1:${OBSERVABILITY_HTTP_PORT}:3000" \
    --env GF_ANALYTICS_REPORTING_ENABLED=false \
    --env GF_AUTH_ANONYMOUS_ENABLED=true \
    --env GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer \
    --env GF_PLUGINS_PREINSTALL_DISABLED=true \
    --env GF_PLUGINS_PREINSTALL_AUTO_UPDATE=false \
    --env "GF_SECURITY_ADMIN_PASSWORD=${OBSERVABILITY_ADMIN_PASSWORD}" \
    --env GF_USERS_ALLOW_SIGN_UP=false \
    --volume "${fixture_root}/grafana-datasources.yaml:/etc/grafana/provisioning/datasources/boxferry.yaml:ro" \
    --volume "${fixture_root}/grafana-dashboards.yaml:/etc/grafana/provisioning/dashboards/boxferry.yaml:ro" \
    --volume "${fixture_root}/dashboard.json:/etc/grafana/provisioning/boxferry-dashboards/boxferry.json:ro" \
    --volume "${prefix}-observability-grafana-data:/var/lib/grafana" \
    "$(observability_image_reference grafana)" > /dev/null
}

observability_create_cli_runtime() {
  local socket=$1 prefix=$2 run=$3
  observability_create_cli_metrics_producer "${socket}" "${prefix}" "${run}"
  observability_create_cli_log_producer "${socket}" "${prefix}" "${run}"
  observability_create_cli_prometheus "${socket}" "${prefix}" "${run}"
  observability_create_cli_loki "${socket}" "${prefix}" "${run}"
  observability_create_cli_alloy "${socket}" "${prefix}" "${run}"
  observability_create_cli_grafana "${socket}" "${prefix}" "${run}"
}

observability_provision_cli() {
  local socket=$1 prefix=$2 run=$3 volume
  observability_assert_clean_prefix "${socket}" "${prefix}"
  observability_remote "${socket}" network create --internal \
    --label "io.boxferry.live-run=${run}" \
    --label "io.boxferry.application=${prefix}-observability" \
    "${prefix}-observability-backend" > /dev/null
  observability_create_edge_and_peer "${socket}" "${prefix}" "${run}"
  for volume in alloy-data grafana-data loki-data prometheus-data telemetry-logs; do
    observability_remote "${socket}" volume create \
      --label "io.boxferry.live-run=${run}" \
      --label "io.boxferry.application=${prefix}-observability" \
      "${prefix}-observability-${volume}" > /dev/null
  done
  observability_create_cli_runtime "${socket}" "${prefix}" "${run}"
}

observability_compose_project() {
  local socket=$1 prefix=$2 run=$3
  shift 3
  local provider=${BOXFERRY_COMPOSE_BIN:-${repository_root}/target/tools/docker-compose}
  local fixture fixture_root
  fixture="$(observability_fixture_root)"
  fixture_root="/tmp/boxferry-fixture/${prefix}"
  timed_operation 5m "Docker Compose observability ${1:-command}" \
    env DOCKER_HOST="unix://${socket}" BF_PREFIX="${prefix}" BF_RUN="${run}" \
    BF_FIXTURE_ROOT="${fixture_root}" BF_ADMIN_PASSWORD="${OBSERVABILITY_ADMIN_PASSWORD}" \
    BF_PROMETHEUS_IMAGE="$(observability_image_reference prometheus)" \
    BF_LOKI_IMAGE="$(observability_image_reference loki)" \
    BF_GRAFANA_IMAGE="$(observability_image_reference grafana)" \
    BF_ALLOY_IMAGE="$(observability_image_reference alloy)" \
    BF_PRODUCER_IMAGE="$(observability_image_reference producer)" \
    "${provider}" --project-name "${prefix}-observability" \
    --file "${fixture}/compose.yaml" "$@"
}

observability_provision_compose() {
  local socket=$1 prefix=$2 run=$3
  observability_assert_clean_prefix "${socket}" "${prefix}"
  observability_create_edge_and_peer "${socket}" "${prefix}" "${run}"
  observability_compose_project "${socket}" "${prefix}" "${run}" \
    up --detach --remove-orphans > "${current_case}/observability-compose.log" 2>&1
}

observability_backend_get() {
  local socket=$1 prefix=$2 url=$3
  observability_remote "${socket}" exec "${prefix}-observability-metrics-producer" \
    wget -qO- "${url}"
}

observability_read_pipeline_role_state() {
  local socket=$1 prefix=$2 role=$3 observed
  case "${role}" in
    metrics-producer | alloy | prometheus | log-producer | loki | grafana) ;;
    *) return 2 ;;
  esac

  observed="$(observability_remote "${socket}" inspect \
    --format '{{.State.Running}} {{.State.ExitCode}} {{.State.OOMKilled}}' \
    "${prefix}-observability-${role}" 2> /dev/null)" || return 1
  if [[ "${observed}" =~ ^(true|false)[[:space:]]+([0-9]+)[[:space:]]+(true|false)$ ]]; then
    printf 'running=%s exit-code=%s oom-killed=%s\n' \
      "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
    return 0
  fi
  return 1
}

observability_pipeline_roles_running() {
  local socket=$1 prefix=$2 role state
  for role in metrics-producer alloy prometheus log-producer loki grafana; do
    state="$(observability_read_pipeline_role_state "${socket}" "${prefix}" "${role}")" ||
      return 1
    [[ "${state}" == running=true\ * ]] || return 1
  done
}

observability_report_pipeline_states() {
  local socket=$1 prefix=$2 role state first_failed=unknown
  for role in metrics-producer alloy prometheus log-producer loki grafana; do
    state="$(observability_read_pipeline_role_state "${socket}" "${prefix}" "${role}")" ||
      state='running=unknown exit-code=unknown oom-killed=unknown'
    printf 'OBSERVABILITY DIAGNOSTIC role=%s %s\n' "${role}" "${state}" >&2
    if [[ "${first_failed}" == unknown && "${state}" == running=false\ * ]]; then
      first_failed="${role}-process"
    fi
  done
  printf 'OBSERVABILITY DIAGNOSTIC first-failed-hop=%s\n' "${first_failed}" >&2
  return 0
}

observability_prometheus_has_value() {
  observability_probe_prometheus_has_value observability_backend_get "$@"
}

observability_loki_has_known_log() {
  observability_probe_loki_has_known_log observability_backend_get "$@"
}

observability_validate_prometheus_flags() {
  observability_probe_validate_prometheus_flags "$@"
}

observability_grafana_api() {
  local socket=$1 prefix=$2 path=$3
  observability_backend_get "${socket}" "${prefix}" "http://grafana:3000${path}"
}

observability_classify_grafana_health() {
  python3 -c '
import json
import re
import sys

def unique_members(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON member")
        result[name] = value
    return result

def reject_constant(_value):
    raise ValueError("nonfinite JSON constant")

endpoint = sys.argv[1]
raw = sys.stdin.buffer.read(16385)
status, category, ready = "unknown", "unknown", False
if len(raw) > 16384:
    category = "oversized-response"
else:
    lines = raw.splitlines(keepends=True)
    first = lines.pop(0).rstrip(b"\r\n") if lines else b""
    code = re.fullmatch(rb"[ \t]*HTTP/(?:1\.[01]|2(?:\.0)?) ([1-5][0-9]{2})(?:[ \t]+[^\r\n]*)?", first)
    if code:
        status = code[1].decode("ascii")
    # BusyBox wget indents headers and can omit the blank separator. Consume
    # only the initial header block; status-looking body text is never framing.
    while lines:
        line = lines[0].rstrip(b"\r\n")
        if not line.strip():
            lines.pop(0)
            break
        if not re.fullmatch(rb"[ \t]*[!#$%&\x27*+.^_`|~0-9A-Za-z-]+:[^\r\n]*", line):
            break
        lines.pop(0)
    payload = None
    if code:
        try:
            payload = json.loads(b"".join(lines).decode("utf-8"),
                                 object_pairs_hook=unique_members,
                                 parse_constant=reject_constant)
        except (ValueError, UnicodeError, RecursionError):
            pass
    if not code:
        category = "malformed-response" if raw else "unknown"
    elif status == "200":
        field = "database" if endpoint == "basic" else "status"
        expected = "ok" if endpoint == "basic" else "OK"
        if not isinstance(payload, dict) or not isinstance(payload.get(field), str):
            category = "malformed-response"
        elif payload[field] != expected:
            category = "unhealthy-response"
        else:
            ready = endpoint in {"basic", "prometheus", "loki"}
    elif isinstance(payload, dict):
        category = {
            "plugin.notRegistered": "plugin-not-registered",
            "plugin.notImplemented": "method-not-implemented",
            "plugin.unavailable": "plugin-unavailable",
        }.get(payload.get("messageId") if isinstance(payload.get("messageId"), str) else None, "unknown")
print(status + "\t" + category + "\t" + str(ready).lower())
' "$1"
}

observability_grafana_health_request() {
  local socket=$1 prefix=$2 path=$3 request_timeout=$4
  local -a command=("${engine}")
  # Match podman_socket transport selection without inheriting its fixed 90s RPC budget.
  if [[ -n "${started_outer:-}" && ! -S "${socket}" ]]; then
    command+=(exec "${started_outer}" podman)
  else
    command+=(--url "unix://${socket}")
  fi
  command+=(exec "${prefix}-observability-metrics-producer"
    /bin/sh -c '/bin/busybox timeout -s KILL "$2" /bin/busybox wget -qS -T "$2" -O- "$1" 2>&1' grafana-health
    "http://grafana:3000${path}" "${request_timeout}")
  timeout --foreground --signal=KILL "${request_timeout}s" "${command[@]}"
}

observability_probe_grafana_health() {
  local socket=$1 prefix=$2 endpoint=$3 path result probe_status=0 ready=false request_timeout=5
  case "${endpoint}" in
    basic) path=/api/health ;;
    prometheus) path=/api/datasources/uid/boxferry-prometheus/health ;;
    loki) path=/api/datasources/uid/boxferry-loki/health ;;
    *) return 2 ;;
  esac
  OBSERVABILITY_GRAFANA_ENDPOINT=${endpoint}
  OBSERVABILITY_GRAFANA_HTTP_STATUS=unknown
  OBSERVABILITY_GRAFANA_ERROR_CATEGORY=unknown
  if [[ -n "${OBSERVABILITY_WAIT_DEADLINE:-}" ]]; then
    request_timeout=$((OBSERVABILITY_WAIT_DEADLINE - $(observability_clock)))
    ((request_timeout > 0)) || return 1
    ((request_timeout <= 5)) || request_timeout=5
  fi
  result="$(observability_grafana_health_request "${socket}" "${prefix}" "${path}" \
    "${request_timeout}" 2> /dev/null | observability_classify_grafana_health "${endpoint}")" || probe_status=$?
  IFS=$'\t' read -r OBSERVABILITY_GRAFANA_HTTP_STATUS OBSERVABILITY_GRAFANA_ERROR_CATEGORY ready <<< "${result}"
  if [[ "${ready}" == true && "${probe_status}" != 0 ]]; then
    OBSERVABILITY_GRAFANA_ERROR_CATEGORY=transport-failure
    return 1
  fi
  [[ "${ready}" == true && "${probe_status}" == 0 ]]
}

observability_grafana_ready() {
  local socket=$1 prefix=$2 endpoint
  for endpoint in basic prometheus loki; do
    observability_probe_grafana_health "${socket}" "${prefix}" "${endpoint}" || return 1
  done
}

observability_report_grafana_health_failure() {
  local endpoint=${OBSERVABILITY_GRAFANA_ENDPOINT:-unknown}
  local status=${OBSERVABILITY_GRAFANA_HTTP_STATUS:-unknown}
  local category=${OBSERVABILITY_GRAFANA_ERROR_CATEGORY:-unknown}
  case "${endpoint}" in basic | prometheus | loki) ;; *) endpoint=unknown ;; esac
  [[ "${status}" =~ ^[1-5][0-9]{2}$ ]] || status=unknown
  case "${category}" in
    malformed-response | unhealthy-response | oversized-response | plugin-not-registered | \
      method-not-implemented | plugin-unavailable | transport-failure) ;;
    *) category=unknown ;;
  esac
  printf 'OBSERVABILITY DIAGNOSTIC endpoint=%s http-status=%s error-category=%s\n' \
    "${endpoint}" "${status}" "${category}" >&2
}

observability_wait_application() {
  local socket=$1 prefix=$2
  observability_wait_for 240 'Prometheus readiness' observability_backend_get \
    "${socket}" "${prefix}" http://prometheus:9090/-/ready
  observability_wait_for 240 'Loki readiness' observability_backend_get \
    "${socket}" "${prefix}" http://loki:3100/ready
  if ! observability_wait_for 240 'Grafana readiness' observability_grafana_ready \
    "${socket}" "${prefix}"; then
    observability_report_grafana_health_failure
    return 1
  fi
  if ! observability_pipeline_roles_running "${socket}" "${prefix}"; then
    printf '%s\n' 'Observability pipeline process stopped before ingestion completed.' >&2
    observability_report_pipeline_states "${socket}" "${prefix}"
    return 1
  fi
  if ! observability_wait_for 240 'controlled PromQL result' \
    observability_prometheus_has_value "${socket}" "${prefix}" \
    'boxferry_fixture_temperature_celsius%7Bsource%3D%22controlled%22%7D' 42; then
    observability_report_pipeline_states "${socket}" "${prefix}"
    return 1
  fi
  if ! observability_wait_for 240 'controlled LogQL result' \
    observability_loki_has_known_log "${socket}" "${prefix}"; then
    observability_report_pipeline_states "${socket}" "${prefix}"
    return 1
  fi
}

observability_assert_queries_and_grafana() {
  observability_probe_assert_queries_and_grafana observability_backend_get "$@"
}

observability_probe_published_grafana() {
  local socket=$1 prefix=$2 response
  response="$(observability_remote "${socket}" run --rm --pull=never --network host \
    "$(observability_image_reference producer)" \
    wget -qO- "http://127.0.0.1:${OBSERVABILITY_HTTP_PORT}/api/health")"
  jq --exit-status '.database == "ok" and .version == "13.2.1"' \
    <<< "${response}" > /dev/null
  observability_remote "${socket}" inspect "${prefix}-observability-grafana" |
    jq --exit-status --arg port "${OBSERVABILITY_HTTP_PORT}" '
      .[0].HostConfig.PortBindings["3000/tcp"][0].HostIp == "127.0.0.1" and
      .[0].HostConfig.PortBindings["3000/tcp"][0].HostPort == $port
    ' > /dev/null
}

observability_assert_application_boundaries() {
  local socket=$1 prefix=$2 container inspect_file
  inspect_file="${current_case}/observability-private-containers.inspect.json"
  observability_remote "${socket}" inspect \
    "${prefix}-observability-metrics-producer" \
    "${prefix}-observability-log-producer" \
    "${prefix}-observability-prometheus" \
    "${prefix}-observability-loki" \
    "${prefix}-observability-alloy" > "${inspect_file}"
  jq --exit-status --arg backend "${prefix}-observability-backend" '
    all(.[];
      (.NetworkSettings.Networks | keys) == [$backend] and
      (.HostConfig.PortBindings == {} or .HostConfig.PortBindings == null) and
      all(.Mounts[]?;
        (.Source | test("(podman|docker)\\.sock$") | not) and
        (.Source | startswith("/run/") | not) and
        (.Source | startswith("/var/run/") | not)
      )
    )
  ' "${inspect_file}" > /dev/null
  observability_remote "${socket}" network inspect "${prefix}-observability-backend" |
    jq --exit-status '.[0].internal == true or .[0].Internal == true' > /dev/null
  observability_remote "${socket}" inspect "${prefix}-observability-boundary-peer" |
    jq --exit-status \
      --arg backend "${prefix}-observability-backend" \
      --arg edge "${prefix}-observability-edge" '
      .[0].NetworkSettings.Networks[$backend] == null and
      .[0].NetworkSettings.Networks[$edge] != null
    ' > /dev/null
  for container in metrics-producer log-producer prometheus loki alloy; do
    observability_remote "${socket}" inspect \
      "${prefix}-observability-${container}" |
      jq --exit-status --arg edge "${prefix}-observability-edge" \
        '.[0].NetworkSettings.Networks[$edge] == null' > /dev/null
  done
}

observability_assert_storage_ownership() {
  local socket=$1 prefix=$2 container volume target writable inspect_file
  while IFS=':' read -r container volume target writable; do
    inspect_file="${current_case}/${prefix}-${container}-${volume}.mount.json"
    observability_remote "${socket}" inspect "${prefix}-observability-${container}" \
      > "${inspect_file}"
    jq --exit-status --arg volume "${prefix}-observability-${volume}" \
      --arg target "${target}" --argjson writable "${writable}" '
      any(.[0].Mounts[]?; .Name == $volume and .Destination == $target and .RW == $writable)
    ' "${inspect_file}" > /dev/null
  done << 'EOF'
prometheus:prometheus-data:/prometheus:true
loki:loki-data:/loki:true
grafana:grafana-data:/var/lib/grafana:true
alloy:alloy-data:/var/lib/alloy/data:true
log-producer:telemetry-logs:/var/log/boxferry:true
alloy:telemetry-logs:/var/log/boxferry:false
EOF

  for volume in prometheus-data loki-data grafana-data alloy-data; do
    observability_remote "${socket}" inspect \
      "${prefix}-observability-metrics-producer" \
      "${prefix}-observability-log-producer" \
      "${prefix}-observability-prometheus" \
      "${prefix}-observability-loki" \
      "${prefix}-observability-alloy" \
      "${prefix}-observability-grafana" |
      jq --exit-status --arg volume "${prefix}-observability-${volume}" \
        '[.[] | select(any(.Mounts[]?; .Name == $volume))] | length == 1' > /dev/null
  done
}

observability_prepare_persistence_sentinels() {
  local socket=$1 prefix=$2
  observability_remote "${socket}" exec "${prefix}-observability-grafana" \
    /bin/sh -ceu 'printf "%s\n" boxferry-grafana-persisted > /var/lib/grafana/boxferry-persistence-marker'
  observability_remote "${socket}" exec "${prefix}-observability-metrics-producer" \
    sed -i 's/ 42$/ 84/' /www/metrics
  observability_wait_for 60 'Prometheus historical sentinel value' \
    observability_prometheus_has_value "${socket}" "${prefix}" \
    'boxferry_fixture_temperature_celsius%7Bsource%3D%22controlled%22%7D' 84
  observability_remote "${socket}" exec "${prefix}-observability-metrics-producer" \
    sed -i 's/ 84$/ 42/' /www/metrics
  observability_wait_for 60 'Prometheus current baseline value' \
    observability_prometheus_has_value "${socket}" "${prefix}" \
    'boxferry_fixture_temperature_celsius%7Bsource%3D%22controlled%22%7D' 42
  observability_loki_has_known_log "${socket}" "${prefix}"
}

observability_recreate_application() {
  local mode=$1 socket=$2 prefix=$3 run=$4
  if [[ "${mode}" == compose ]]; then
    observability_compose_project "${socket}" "${prefix}" "${run}" \
      stop --timeout 30 > "${current_case}/observability-compose-stop.log" 2>&1
    observability_compose_project "${socket}" "${prefix}" "${run}" \
      rm --force >> "${current_case}/observability-compose-stop.log" 2>&1
    observability_compose_project "${socket}" "${prefix}" "${run}" \
      up --detach --remove-orphans > "${current_case}/observability-compose-recreate.log" 2>&1
  else
    observability_remote "${socket}" stop --time 30 \
      "${prefix}-observability-grafana" "${prefix}-observability-alloy" \
      "${prefix}-observability-loki" "${prefix}-observability-prometheus" \
      "${prefix}-observability-log-producer" \
      "${prefix}-observability-metrics-producer" > /dev/null
    observability_remote "${socket}" rm --force \
      "${prefix}-observability-grafana" "${prefix}-observability-alloy" \
      "${prefix}-observability-loki" "${prefix}-observability-prometheus" \
      "${prefix}-observability-log-producer" \
      "${prefix}-observability-metrics-producer" > /dev/null
    observability_create_cli_runtime "${socket}" "${prefix}" "${run}"
  fi
  observability_wait_application "${socket}" "${prefix}"
}

observability_assert_persistence() {
  local socket=$1 prefix=$2
  observability_prometheus_has_value "${socket}" "${prefix}" \
    'max_over_time%28boxferry_fixture_temperature_celsius%7Bsource%3D%22controlled%22%7D%5B30m%5D%29' 84
  observability_loki_has_known_log "${socket}" "${prefix}"
  observability_remote "${socket}" exec "${prefix}-observability-grafana" \
    grep -Fx boxferry-grafana-persisted \
    /var/lib/grafana/boxferry-persistence-marker > /dev/null
  [[ "$(observability_remote "${socket}" exec \
    "${prefix}-observability-log-producer" wc -l /var/log/boxferry/telemetry.log | awk '{ print $1 }')" == 1 ]]
}

observability_assert_output_membership() {
  local selection=$1 output=$2 directory=$3 prefix=$4 service volume
  for service in metrics-producer log-producer prometheus loki alloy grafana; do
    assert_named_member "${output}" "${directory}" "${service}" \
      "${prefix}-observability-${service}"
  done
  if [[ "${selection}" == all ]]; then
    assert_named_member "${output}" "${directory}" boundary-peer \
      "${prefix}-observability-boundary-peer"
  else
    assert_named_absent "${output}" "${directory}" boundary-peer \
      "${prefix}-observability-boundary-peer"
  fi
  assert_resource_member "${output}" "${directory}" network \
    "${prefix}-observability-backend"
  assert_resource_member "${output}" "${directory}" network \
    "${prefix}-observability-edge"
  for volume in alloy-data grafana-data loki-data prometheus-data telemetry-logs; do
    assert_resource_member "${output}" "${directory}" volume \
      "${prefix}-observability-${volume}"
  done
}

observability_assert_external_edge() {
  local output=$1 directory=$2 edge=$3
  case "${output}" in
    compose)
      awk -v edge="${edge}" '
        function indentation(line, spaces) {
          spaces = line
          sub(/[^ ].*$/, "", spaces)
          return length(spaces)
        }

        /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }

        !in_networks {
          if ($0 ~ /^networks:[[:space:]]*$/) {
            in_networks = 1
          }
          next
        }

        indentation($0) == 0 {
          exit
        }

        indentation($0) == 2 {
          key = substr($0, 3)
          if (key !~ /:[[:space:]]*$/) {
            current = ""
            next
          }
          sub(/:[[:space:]]*$/, "", key)
          current = key
          mappings[current] = 1
          next
        }

        indentation($0) == 4 && current != "" {
          property = substr($0, 5)
          if (property ~ /^external:[[:space:]]*true[[:space:]]*$/) {
            external[current] = 1
          }
          if (property ~ /^name:/) {
            name = property
            sub(/^name:[[:space:]]*/, "", name)
            names[current] = name
            named[current] = 1
          }
        }

        END {
          for (key in mappings) {
            if (!external[key]) {
              continue
            }
            physical_name = named[key] ? names[key] : key
            if (physical_name == edge) {
              matching_external_mappings++
            }
          }
          exit !(in_networks && matching_external_mappings == 1)
        }
      ' "${directory}/compose.yaml"
      ;;
    quadlet)
      [[ ! -e "${directory}/${edge}.network" ]]
      grep --recursive --fixed-strings --quiet "Network=${edge}" "${directory}"
      ;;
    podman)
      jq --exit-status --arg edge "${edge}" '
        any(.external_preconditions[]?; .kind == "network" and .name == $edge)
      ' "${directory}/podman.json" > /dev/null
      ;;
  esac
}

observability_append_live_diagnostic_template() {
  local template=$1 resource_prefix=$2 destination=$3
  local line tabs code subject safe_subject severity decision policy extra rows=0

  [[ -r "${template}" ]] || return 2
  while IFS= read -r line || [[ -n "${line}" ]]; do
    tabs="${line//[!$'\t']/}"
    [[ "${#tabs}" == 4 ]] || return 2
    IFS=$'\t' read -r code subject severity decision policy extra <<< "${line}"
    [[ -z "${extra}" ]] || return 2
    case "${code}|${severity}|${decision}|${policy}" in
      'BFC0007|warning|-|-' | \
        'BFQ0003|warning|-|-' | \
        'BFP0002|warning|omitted|partial' | \
        'BFP0003|warning|not-promoted|partial' | \
        'BFP0003|warning|approximated|approximate' | \
        'BFP0003|warning|inferred-application-ownership|approximate' | \
        'BFP0009|note|reconstructed|-' | \
        'BFP0007|warning|omitted|partial') ;;
      *) return 2 ;;
    esac
    [[ "${subject}" != *'{{resource_prefix}}{{resource_prefix}}'* ]] || return 2
    safe_subject="${subject//\{\{resource_prefix\}\}/}"
    [[ "${safe_subject}" != *'{'* && "${safe_subject}" != *'}'* ]] || return 2
    subject="${subject//\{\{resource_prefix\}\}/${resource_prefix}}"
    [[ "${subject}" =~ ^[[:alnum:]_.:/-]+(\[[0-9]+\][[:alnum:]_.:/-]*)*$ ]] || return 2
    if [[ "${decision}" == - ]]; then
      decision=
    fi
    if [[ "${policy}" == - ]]; then
      policy=
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' \
      "${code}" "${subject}" "${severity}" "${decision}" "${policy}" >> "${destination}" || return
    rows=$((rows + 1))
  done < "${template}"
  ((rows > 0)) || return 2
}

observability_write_live_diagnostic_template() {
  local mode=$1 selection=$2 source_kind=$3 output=$4 resource_prefix=$5 destination=$6
  local fixture

  [[ "${source_kind}" == podman ]] || return 2
  case "${mode}" in
    cli | compose) ;;
    *) return 2 ;;
  esac
  case "${selection}" in
    exact | label | all) ;;
    *) return 2 ;;
  esac
  case "${output}" in
    compose | quadlet | podman) ;;
    *) return 2 ;;
  esac
  [[ "${resource_prefix}" =~ ^[[:alnum:]][[:alnum:].-]*-$ ]] || return 2

  fixture="${repository_root}/fixtures/conformance/observability-application/diagnostics"
  : > "${destination}"
  observability_append_live_diagnostic_template \
    "${fixture}/base-compose-provisioned.tsv" "${resource_prefix}" "${destination}" || return
  if [[ "${output}" == podman ]]; then
    observability_append_live_diagnostic_template \
      "${fixture}/podman-import-withheld-environment.tsv" "${resource_prefix}" "${destination}" || return
  else
    observability_append_live_diagnostic_template \
      "${fixture}/non-podman-environment-promotions.tsv" "${resource_prefix}" "${destination}" || return
  fi
  if [[ "${mode}" == cli ]]; then
    observability_append_live_diagnostic_template \
      "${fixture}/cli-creation-evidence.tsv" "${resource_prefix}" "${destination}" || return
  else
    observability_append_live_diagnostic_template \
      "${fixture}/compose-service-identities.tsv" "${resource_prefix}" "${destination}" || return
  fi
  case "${output}" in
    compose)
      observability_append_live_diagnostic_template \
        "${fixture}/compose-export-network.tsv" "${resource_prefix}" "${destination}" || return
      if [[ "${mode}" == cli ]]; then
        observability_append_live_diagnostic_template \
          "${fixture}/cli-compose-export-dependencies.tsv" "${resource_prefix}" "${destination}" || return
      fi
      ;;
    quadlet)
      observability_append_live_diagnostic_template \
        "${fixture}/quadlet-network-alias.tsv" "${resource_prefix}" "${destination}" || return
      ;;
    podman)
      observability_append_live_diagnostic_template \
        "${fixture}/podman-export.tsv" "${resource_prefix}" "${destination}" || return
      ;;
  esac
  if [[ "${selection}" == all ]]; then
    observability_append_live_diagnostic_template \
      "${fixture}/all-importer.tsv" "${resource_prefix}" "${destination}" || return
    if [[ "${output}" == podman ]]; then
      observability_append_live_diagnostic_template \
        "${fixture}/all-podman-import-withheld-environment.tsv" "${resource_prefix}" "${destination}" || return
    else
      observability_append_live_diagnostic_template \
        "${fixture}/all-non-podman-environment-promotion.tsv" "${resource_prefix}" "${destination}" || return
    fi
    case "${output}" in
      compose)
        observability_append_live_diagnostic_template \
          "${fixture}/all-compose-export.tsv" "${resource_prefix}" "${destination}" || return
        ;;
      podman)
        observability_append_live_diagnostic_template \
          "${fixture}/all-podman-export.tsv" "${resource_prefix}" "${destination}" || return
        ;;
    esac
  fi
}

# Reimport expectations are independently authored from the native-export
# templates.  The route itself selects a reviewed fixture; it must never fall
# back to the source-kind based native-export contract.
observability_write_live_reimport_diagnostic_template() {
  local mode=$1 selection=$2 source_kind=$3 output=$4 resource_prefix=$5 destination=$6
  local fixture
  case "${mode}" in cli | compose) ;; *) return 2 ;; esac
  case "${selection}" in exact | label | all) ;; *) return 2 ;; esac
  case "${source_kind}" in compose | quadlet) ;; *) return 2 ;; esac
  case "${output}" in compose | quadlet | podman) ;; *) return 2 ;; esac
  [[ "${resource_prefix}" =~ ^[[:alnum:]][[:alnum:].-]*-$ ]] || return 2

  fixture="${repository_root}/fixtures/conformance/observability-application/diagnostics"
  : > "${destination}" || return
  case "${source_kind}-${output}" in
    compose-compose | quadlet-quadlet)
      ;;
    compose-quadlet)
      observability_append_live_diagnostic_template \
        "${fixture}/quadlet-network-alias.tsv" "${resource_prefix}" "${destination}" || return
      ;;
    compose-podman)
      observability_append_live_diagnostic_template \
        "${fixture}/reimport-compose-podman.tsv" "${resource_prefix}" "${destination}" || return
      if [[ "${selection}" == all ]]; then
        observability_append_live_diagnostic_template \
          "${fixture}/reimport-compose-podman-all.tsv" "${resource_prefix}" "${destination}" || return
      fi
      ;;
    quadlet-compose)
      observability_append_live_diagnostic_template \
        "${fixture}/reimport-quadlet-compose.tsv" "${resource_prefix}" "${destination}" || return
      if [[ "${mode}" == cli ]]; then
        observability_append_live_diagnostic_template \
          "${fixture}/reimport-quadlet-compose-cli.tsv" "${resource_prefix}" "${destination}" || return
      fi
      if [[ "${selection}" == all ]]; then
        observability_append_live_diagnostic_template \
          "${fixture}/reimport-quadlet-compose-all.tsv" "${resource_prefix}" "${destination}" || return
      fi
      ;;
    quadlet-podman)
      observability_append_live_diagnostic_template \
        "${fixture}/reimport-quadlet-podman.tsv" "${resource_prefix}" "${destination}" || return
      if [[ "${mode}" == cli ]]; then
        observability_append_live_diagnostic_template \
          "${fixture}/reimport-quadlet-podman-cli.tsv" "${resource_prefix}" "${destination}" || return
      fi
      if [[ "${selection}" == all ]]; then
        observability_append_live_diagnostic_template \
          "${fixture}/reimport-quadlet-podman-all.tsv" "${resource_prefix}" "${destination}" || return
      fi
      ;;
    *) return 2 ;;
  esac
}

observability_write_expected_diagnostics() {
  local expectation_scope=$1 mode=$2 selection=$3 source_kind=$4 output=$5 resource_prefix=$6 destination=$7
  local live_bindings=false
  local fixture diagnostics losses route service bind_count index
  case "${mode}" in cli | compose) ;; *) return 2 ;; esac
  case "${selection}" in exact | label | all) ;; *) return 2 ;; esac
  fixture="${repository_root}/fixtures/scenarios/observability-application"
  route="${source_kind}-${output}"
  case "${expectation_scope}" in
    live-native-export)
      [[ "${source_kind}" == podman ]] || return 2
      observability_write_live_diagnostic_template \
        "${mode}" "${selection}" "${source_kind}" "${output}" "${resource_prefix}" "${destination}"
      return
      ;;
    live-reimport)
      observability_write_live_reimport_diagnostic_template \
        "${mode}" "${selection}" "${source_kind}" "${output}" "${resource_prefix}" "${destination}"
      return
      ;;
    offline-scenario)
      ;;
    *) return 2 ;;
  esac
  case "${route}" in
    podman-compose | podman-quadlet | podman-podman | compose-podman | quadlet-podman) ;;
    compose-quadlet)
      : > "${destination}"
      # The CLI reimport starts from a default-withheld Podman export, unlike
      # the explicitly included authored Compose scenario.
      if [[ "${mode}" == cli ]]; then
        observability_append_live_diagnostic_template \
          "${fixture}/expected.compose-quadlet.withheld.tsv" "${resource_prefix}" "${destination}" || return
      fi
      return
      ;;
    compose-compose | quadlet-compose | quadlet-quadlet)
      : > "${destination}"
      return
      ;;
    *) return 2 ;;
  esac
  diagnostics="${fixture}/expected.${route}.diagnostics"
  losses="${fixture}/expected.${route}.losses.tsv"
  : > "${destination}"

  awk -F '|' -v prefix="${resource_prefix}" -v live="${live_bindings}" '
    function mount_offset(service) {
      if (live != "true") return 0
      if (service == "grafana") return 3
      if (service == "alloy" || service == "log-producer" ||
          service == "loki" || service == "prometheus") return 1
      return 0
    }
    function qualify(subject, rest, parts, service, mount_index) {
      if (live == "true" &&
          subject ~ /^services\.[^.]+\.mounts\[[0-9]+\]$/) {
        rest = substr(subject, length("services.") + 1)
        split(rest, parts, ".")
        service = parts[1]
        mount_index = parts[2]
        sub(/^mounts\[/, "", mount_index)
        sub(/\]$/, "", mount_index)
        return "services." prefix service ".mounts[" \
          (mount_index + mount_offset(service)) "]"
      }
      if (subject ~ /^container:/) {
        return "container:" prefix substr(subject, length("container:") + 1)
      }
      if (subject ~ /^volume:/) {
        return "volume:" prefix substr(subject, length("volume:") + 1)
      }
      if (subject ~ /^services\./) {
        return "services." prefix substr(subject, length("services.") + 1)
      }
      if (subject ~ /^networks\./) {
        return "networks." prefix substr(subject, length("networks.") + 1)
      }
      if (subject ~ /^volumes\./) {
        return "volumes." prefix substr(subject, length("volumes.") + 1)
      }
      return subject
    }
    $1 == "BFP0002" {
      print $1 "\t" qualify($2) "\twarning\tomitted\tpartial"
    }
    $1 == "BFP0009" {
      print $1 "\t" qualify($2) "\tnote\treconstructed\t"
    }
  ' "${diagnostics}" >> "${destination}"

  awk -F '\t' -v prefix="${resource_prefix}" -v live="${live_bindings}" '
    function mount_offset(service) {
      if (live != "true") return 0
      if (service == "grafana") return 3
      if (service == "alloy" || service == "log-producer" ||
          service == "loki" || service == "prometheus") return 1
      return 0
    }
    function qualify(subject, rest, parts, service, mount_index) {
      if (live == "true" &&
          subject ~ /^services\.[^.]+\.mounts\[[0-9]+\]$/) {
        rest = substr(subject, length("services.") + 1)
        split(rest, parts, ".")
        service = parts[1]
        mount_index = parts[2]
        sub(/^mounts\[/, "", mount_index)
        sub(/\]$/, "", mount_index)
        return "services." prefix service ".mounts[" \
          (mount_index + mount_offset(service)) "]"
      }
      if (subject ~ /^services\./) {
        return "services." prefix substr(subject, length("services.") + 1)
      }
      if (subject ~ /^networks\./) {
        return "networks." prefix substr(subject, length("networks.") + 1)
      }
      if (subject ~ /^volumes\./) {
        return "volumes." prefix substr(subject, length("volumes.") + 1)
      }
      return subject
    }
    $1 == "BFP0003" || $1 == "BFP0007" {
      if ($1 == "BFP0007") {
        decision = "omitted"
        policy = "partial"
      } else if ($2 ~ /^(networks|volumes)\..*\.ownership$/ && $3 == "approximate") {
        decision = "inferred-application-ownership"
        policy = "approximate"
      } else if ($3 == "approximate") {
        decision = "approximated"
        policy = "approximate"
      } else {
        decision = "not-promoted"
        policy = "partial"
      }
      print $1 "\t" qualify($2) "\twarning\t" decision "\t" policy
    }
  ' "${losses}" >> "${destination}"

  if [[ "${live_bindings}" == true ]]; then
    while read -r service bind_count; do
      for ((index = 0; index < bind_count; index++)); do
        printf 'BFP0003\tservices.%s%s.mounts[%d]\twarning\tnot-promoted\tpartial\n' \
          "${resource_prefix}" "${service}" "${index}" >> "${destination}"
      done
    done << 'EOF'
alloy 1
grafana 3
log-producer 1
loki 1
metrics-producer 1
prometheus 1
EOF

    if [[ "${selection}" == all ]]; then
      printf '%s\n' \
        "BFP0002\tcontainer:${resource_prefix}boundary-peer\twarning\tomitted\tpartial" \
        "BFP0003\tservices.${resource_prefix}boundary-peer.namespaces\twarning\tnot-promoted\tpartial" \
        "BFP0003\tservices.${resource_prefix}boundary-peer.networks\twarning\tapproximated\tapproximate" \
        "BFP0003\tservices.${resource_prefix}boundary-peer.resource_controls\twarning\tnot-promoted\tpartial" \
        "BFP0003\tservices.${resource_prefix}boundary-peer.security\twarning\tnot-promoted\tpartial" \
        >> "${destination}"
    fi
  fi
}

observability_assert_reviewed_diagnostics() {
  local expectation_scope=$1 mode=$2 selection=$3 source_kind=$4 output=$5 resource_prefix=$6 report=$7
  local expected="${report}.diagnostics.expected.tsv"
  local observed="${report}.diagnostics.observed.tsv"
  observability_write_expected_diagnostics \
    "${expectation_scope}" "${mode}" "${selection}" "${source_kind}" "${output}" \
    "${resource_prefix}" "${expected}" || return
  jq --raw-output '
    def field($name; $required):
      [.fields[] | select(type == "object" and .name == $name)] as $matches
      | if ($matches | length) > 1 then error("duplicate diagnostic field: " + $name)
        elif ($matches | length) == 0 and $required then error("missing diagnostic field: " + $name)
        elif ($matches | length) == 0 then ""
        elif $matches[0].value | type != "string" then error("non-string diagnostic field: " + $name)
        else $matches[0].value
        end;
    if type != "object" or (.diagnostics | type) != "array" then error("diagnostics must be an array") else . end
    | .diagnostics[]
    | if type != "object" or (.code | type) != "string" or (.severity | type) != "string" or (.fields | type) != "array"
      then error("malformed diagnostic") else . end
    | . as $diagnostic
    | [$diagnostic.code,
       ($diagnostic | field("subject"; true)),
       $diagnostic.severity,
       ($diagnostic | field("decision"; ($diagnostic.code | startswith("BFP")))),
       ($diagnostic | field("required_loss_policy"; ($diagnostic.code | startswith("BFP") and . != "BFP0009")))]
    | @tsv
  ' "${report}" > "${observed}" || return
  sort --output="${expected}" "${expected}" || return
  sort --output="${observed}" "${observed}" || return
  diff --unified "${expected}" "${observed}"
}

observability_assert_output_aliases() {
  local mode=$1 source_kind=$2 output=$3 directory=$4 prefix=$5
  local include_grafana=true
  [[ "${source_kind}" == quadlet ]] && include_grafana=false

  python3 - "${mode}" "${output}" "${directory}" "${prefix}" "${include_grafana}" << 'PY'
import glob
import json
import os
import sys
from collections import Counter

mode, output, directory, prefix, include_grafana = sys.argv[1:]
stem = f"{prefix}-observability-"
backend = f"{stem}backend"
if mode == "cli":
    expected = [
        (f"{stem}loki", backend, ["loki"]),
        (f"{stem}metrics-producer", backend, ["metrics-producer"]),
        (f"{stem}prometheus", backend, ["prometheus"]),
    ]
elif mode == "compose":
    # Compose gives each service its authored service-key identity in addition
    # to the explicit network alias. A container_name also remains a stable
    # identity in Podman inspect. Both are portable effective DNS evidence;
    # runtime container IDs and repeated spellings are not.
    expected = [
        (f"{stem}{role}", backend, [f"{stem}{role}", role])
        for role in ["alloy", "log-producer", "loki", "metrics-producer", "prometheus"]
    ]
else:
    raise AssertionError("unsupported observability provisioner mode")
if include_grafana == "true" and output != "quadlet":
    aliases = ["grafana"] if mode == "cli" else [f"{stem}grafana", "grafana"]
    expected.extend([
        (f"{stem}grafana", backend, aliases),
        (f"{stem}grafana", f"{stem}edge", aliases),
    ])

if output == "compose":
    import yaml

    with open(os.path.join(directory, "compose.yaml"), encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    actual = []
    for service, definition in document["services"].items():
        networks = definition.get("networks") or {}
        if isinstance(networks, list):
            continue
        for network, attachment in networks.items():
            if not isinstance(attachment, dict):
                continue
            aliases = attachment.get("aliases") or []
            if aliases:
                actual.append((service, network, aliases))
elif output == "podman":
    with open(os.path.join(directory, "podman.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    actual = []
    for operation in document["operations"]:
        resource = operation.get("resource") or {}
        if resource.get("kind") != "container" or operation.get("action") != "create":
            continue
        body = (((operation.get("libpod") or {}).get("body") or {}).get("json") or {})
        for network, attachment in (body.get("Networks") or {}).items():
            aliases = (attachment or {}).get("aliases") or []
            if aliases:
                actual.append((resource["name"], network, aliases))
elif output == "quadlet":
    actual = []
    grafana_networks = None
    for path in glob.glob(os.path.join(directory, "*.container")):
        with open(path, encoding="utf-8") as handle:
            lines = [line.rstrip("\n") for line in handle]
        networks = [line.removeprefix("Network=") for line in lines if line.startswith("Network=")]
        aliases = [line.removeprefix("NetworkAlias=") for line in lines if line.startswith("NetworkAlias=")]
        service = os.path.basename(path).removesuffix(".container")
        if service == f"{stem}grafana":
            grafana_networks = networks
        if aliases:
            if len(networks) != 1 or not networks[0].endswith(".network"):
                raise AssertionError("aliased Quadlet service does not have exactly one generated network")
            actual.append((service, networks[0].removesuffix(".network"), aliases))
    if sorted(grafana_networks or []) != sorted([f"{backend}.network", f"{stem}edge"]):
        raise AssertionError("Grafana Quadlet network attachments differ from the reviewed contract")
else:
    raise AssertionError("unsupported observability output kind")

if sorted(actual) != sorted(expected):
    expected_by_attachment = {(service, network): aliases for service, network, aliases in expected}
    actual_by_attachment = {(service, network): aliases for service, network, aliases in actual}
    actual_attachment_counts = Counter((service, network) for service, network, _ in actual)

    def reviewed_identity(value, accepted, fallback):
        candidate = value.removeprefix(stem) if value.startswith(stem) else ""
        return candidate if candidate in accepted else fallback

    def attachment_name(key):
        service = reviewed_identity(
            key[0],
            {"alloy", "grafana", "log-producer", "loki", "metrics-producer", "prometheus"},
            "unreviewed-service",
        )
        network = reviewed_identity(key[1], {"backend", "edge"}, "unreviewed-network")
        return f"{service}/{network}"

    missing = sorted(attachment_name(key) for key in expected_by_attachment.keys() - actual_by_attachment.keys())
    unexpected = sorted(attachment_name(key) for key in actual_by_attachment.keys() - expected_by_attachment.keys())
    duplicates = sorted(
        f"{attachment_name(key)} count={count}"
        for key, count in actual_attachment_counts.items()
        if count > 1
    )
    mismatched = sorted(
        f"{attachment_name(key)} expected-count={len(expected_by_attachment[key])} "
        f"actual-count={len(actual_by_attachment[key])}"
        for key in expected_by_attachment.keys() & actual_by_attachment.keys()
        if expected_by_attachment[key] != actual_by_attachment[key]
    )
    details = "; ".join([
        "missing=" + (",".join(missing) or "none"),
        "unexpected=" + (",".join(unexpected) or "none"),
        "duplicate-attachments=" + (",".join(duplicates) or "none"),
        "value-mismatches=" + (",".join(mismatched) or "none"),
    ])
    raise AssertionError(f"observability output network aliases differ from the reviewed contract; {details}")
PY
}

observability_assert_output_semantics() {
  local expectation_scope=$1 mode=$2 selection=$3 source_kind=$4 output=$5 directory=$6 prefix=$7 report=$8 id
  case "${expectation_scope}" in
    live-native-export | live-reimport) ;;
    *) return 2 ;;
  esac
  for id in prometheus loki grafana alloy producer; do
    grep --recursive --fixed-strings --quiet \
      "$(observability_image_reference "${id}")" "${directory}"
  done
  if [[ "${output}" == podman ]]; then
    jq --exit-status 'any(.output_artifacts[]?; .name == "podman.json")' \
      "${report}" > /dev/null
    if grep --recursive --fixed-strings --quiet \
      "${OBSERVABILITY_ADMIN_PASSWORD}" "${directory}"; then
      printf 'Observability Podman plan retained protected environment value.\n' >&2
      return 1
    fi
  else
    grep --recursive --fixed-strings --quiet '/prometheus' "${directory}"
    grep --recursive --fixed-strings --quiet '/loki' "${directory}"
    grep --recursive --fixed-strings --quiet '/var/lib/grafana' "${directory}"
    grep --recursive --fixed-strings --quiet \
      "${OBSERVABILITY_ADMIN_PASSWORD}" "${directory}"
    if [[ "${output}" == compose ]]; then
      grep --fixed-strings --quiet 'host_ip: 127.0.0.1' "${directory}/compose.yaml"
      grep --fixed-strings --quiet "published: \"${OBSERVABILITY_HTTP_PORT}\"" \
        "${directory}/compose.yaml"
      grep --fixed-strings --quiet 'target: 3000' "${directory}/compose.yaml"
    else
      grep --recursive --extended-regexp --quiet \
        "^PublishPort=127\\.0\\.0\\.1:${OBSERVABILITY_HTTP_PORT}:3000(/tcp)?$" \
        "${directory}"
    fi
  fi
  observability_assert_output_aliases \
    "${mode}" "${source_kind}" "${output}" "${directory}" "${prefix}" || return
  observability_assert_reviewed_diagnostics \
    "${expectation_scope}" "${mode}" "${selection}" "${source_kind}" "${output}" \
    "${prefix}-observability-" "${report}" || return
  grep --recursive --fixed-strings --quiet -- \
    '--storage.tsdb.retention.time=24h' "${directory}"
}

observability_assert_default_withholding() {
  local output=$1 directory=$2 report=$3 prefix=$4
  local subject="services.${prefix}-observability-grafana.environment.GF_SECURITY_ADMIN_PASSWORD"
  [[ "${output}" == compose || "${output}" == quadlet ]] || return 2
  jq --exit-status --arg subject "${subject}" '
    .status == "success" and .exit_category == "success" and
    ([.diagnostics[]? | select(.code == "BFP0002" and .severity == "warning" and
      any(.fields[]?; .name == "subject" and .value == $subject))] | length) == 1 and
    (.output_artifacts | length > 0)
  ' "${report}" > /dev/null || return
  assert_named_member "${output}" "${directory}" grafana \
    "${prefix}-observability-grafana" || return
  if grep --recursive --fixed-strings --quiet \
    "${OBSERVABILITY_ADMIN_PASSWORD}" "${directory}" "${report}"; then
    printf 'Default Podman-to-%s export retained the Grafana password canary.\n' "${output}" >&2
    return 1
  fi
}
observability_report_conversion_failure() {
  local report=$1
  if [[ -s "${report}" ]]; then
    printf 'Observability conversion report %s:\n' "${report}" >&2
    sed -n '1,240p' "${report}" >&2
  fi
}

observability_prepare_export_paths() {
  local mode=$1 selection=$2
  local export_root="${current_case:?caller must supply current_case}/outputs/${mode}-${selection}"
  local reimports_root="${current_case}/reimports"

  if [[ -e "${export_root}" && ! -d "${export_root}" ]]; then
    printf 'Observability export parent is not a directory: %s\n' "${export_root}" >&2
    return 1
  fi
  mkdir -p -- "${export_root}" "${reimports_root}"
}

observability_protected_service_alias_inventory() {
  local mode=$1 source=$2 prefix=$3
  local specification='{
  "cli": {
    "alloy": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": []
    },
    "log-producer": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": []
    },
    "loki": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "loki"
      ]
    },
    "metrics-producer": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "metrics-producer"
      ]
    },
    "prometheus": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "prometheus"
      ]
    },
    "grafana": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": []
    },
    "boundary-peer": {
      "network": "edge",
      "reference": "edge",
      "aliases": []
    }
  },
  "compose": {
    "alloy": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "@service",
        "alloy"
      ]
    },
    "log-producer": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "@service",
        "log-producer"
      ]
    },
    "loki": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "@service",
        "loki"
      ]
    },
    "metrics-producer": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "@service",
        "metrics-producer"
      ]
    },
    "prometheus": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": [
        "@service",
        "prometheus"
      ]
    },
    "grafana": {
      "network": "backend",
      "reference": "backend.network",
      "aliases": []
    },
    "boundary-peer": {
      "network": "edge",
      "reference": "edge",
      "aliases": []
    }
  }
}'
  python3 "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/protected-service-alias-contract.py" \
    inventory "${mode}" "${source}" "${prefix}-observability-" "${specification}"
}

observability_assert_protected_service_alias_refusal() {
  python3 "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/protected-service-alias-contract.py" \
    report-refusal "$1" "$2" "$3" "$4"
}

observability_run_reimports() {
  local mode=$1 selection=$2 source=$3 prefix=$4 input output result report file
  for input in compose quadlet; do
    for output in compose quadlet podman; do
      result="${current_case}/reimports/${mode}-${selection}-${input}-to-${output}"
      report="${result}.report.json"
      local -a command=(
        "${boxferry_bin:?caller must supply boxferry_bin}" convert "${input}" "${output}"
        --loss-policy partial
      )
      if [[ "${input}" == compose ]]; then
        command+=(
          --project-name "${prefix}-observability"
          --input-file "${source}/${input}/compose.yaml"
        )
      else
        command+=(--application-name "${prefix}-observability")
        while IFS= read -r -d '' file; do
          command+=(--input-file "${file}")
        done < <(find "${source}/${input}" -maxdepth 1 -type f -print0 | sort -z)
      fi
      [[ "${output}" == podman ]] && command+=(--podman-target-context rootless)
      [[ "${output}" != podman ]] && command+=(--environment-values include)
      command+=(--output-directory "${result}" --console-format json)
      local status=0 alias_inventory='' expected_refusal='' expected_tuples=''
      if [[ "${input}:${output}" == quadlet:compose ]]; then
        observability_assert_output_membership "${selection}" quadlet "${source}/quadlet" "${prefix}" || return
        observability_assert_output_aliases "${mode}" quadlet quadlet "${source}/quadlet" "${prefix}" || return
        alias_inventory="$(observability_protected_service_alias_inventory "${mode}" "${source}/quadlet" "${prefix}")" || return
        expected_tuples="${report}.refusal-baseline.tsv"
        observability_write_expected_diagnostics live-reimport "${mode}" "${selection}" quadlet compose "${prefix}-observability-" "${expected_tuples}" || return
        expected_refusal="$(jq --raw-input --slurp '
          split("\n") | map(select(length > 0) | split("\t") |
            {code:.[0], subject:.[1], severity:.[2], decision:(if .[3] == "-" or .[3] == "" then null else .[3] end)}) |
          {diagnostics:., fidelity:{approximate:0, unsupported:length, invalid:0, other:0}}' "${expected_tuples}")" || return
      fi
      timed_operation 90s \
        "Observability ${mode} ${selection} ${input}-to-${output} reimport" \
        "${command[@]}" > "${report}" || status=$?
      if [[ -n "${alias_inventory}" && "$(jq '.subjects | length' <<< "${alias_inventory}")" != 0 ]]; then
        [[ "${status}" == 2 ]] || return 1
        [[ "${alias_inventory}" == "$(observability_protected_service_alias_inventory "${mode}" "${source}/quadlet" "${prefix}")" ]] || return 1
        observability_assert_protected_service_alias_refusal "${report}" "${result}" "${alias_inventory}" "${expected_refusal}" || return
        printf '%s\n' 'Quadlet-to-Compose: known-migration-gap; protected service aliases cannot retain confidentiality in fresh Compose text.'
        continue
      fi
      [[ "${status}" == 0 ]] || return 1
      jq --exit-status '
        .schema_version == 1 and .status == "success" and .exit_category == "success" and
        ([.diagnostics[]? | select(.severity == "error")] | length == 0) and
        (.output_artifacts | length > 0)
      ' "${report}" > /dev/null
      observability_assert_output_membership "${selection}" "${output}" \
        "${result}" "${prefix}"
      observability_assert_output_semantics \
        live-reimport "${mode}" "${selection}" "${input}" "${output}" "${result}" "${prefix}" "${report}"
      if [[ "${selection}" != all ]]; then
        observability_assert_external_edge "${output}" "${result}" \
          "${prefix}-observability-edge"
      fi
    done
  done
}

observability_run_exports() {
  local mode=$1 socket=$2 prefix=$3 selection output directory report withheld_directory withheld_report
  local -a selection_arguments=()
  for selection in exact label all; do
    case "${selection}" in
      exact)
        selection_arguments=(--podman-resource "container=${prefix}-observability-grafana")
        ;;
      label)
        selection_arguments=(--podman-label "io.boxferry.application=${prefix}-observability")
        ;;
      all)
        selection_arguments=(--podman-all)
        ;;
    esac
    for output in compose quadlet podman; do
      directory="${current_case}/outputs/${mode}-${selection}/${output}"
      report="${directory}.report.json"
      observability_prepare_export_paths "${mode}" "${selection}"
      if [[ -e "${directory}" ]]; then
        printf 'Observability export target must not exist before conversion: %s\n' \
          "${directory}" >&2
        return 1
      fi
      local -a target_arguments=()
      [[ "${output}" == podman ]] && target_arguments+=(--podman-target-context rootless)
      if [[ "${selection}" == exact && "${output}" != podman ]]; then
        withheld_directory="${current_case}/outputs/${mode}-withheld/${output}"
        withheld_report="${withheld_directory}.report.json"
        if [[ -e "${withheld_directory}" ]]; then
          printf 'Default-withheld export target already exists: %s\n' "${withheld_directory}" >&2
          return 1
        fi
        mkdir -p -- "${current_case}/outputs/${mode}-withheld"
        if ! boxferry_operation "Observability ${mode} default-withheld Podman-to-${output}" \
          convert podman "${output}" --podman-socket "${socket}" \
          --application-name "${prefix}-observability" --loss-policy partial \
          --promote-podman-effective-named-volumes \
          --promote-podman-effective-named-networks \
          --promote-podman-portable-effective-settings \
          --output-directory "${withheld_directory}" --console-format json \
          "${selection_arguments[@]}" > "${withheld_report}"; then
          observability_report_conversion_failure "${withheld_report}"
          return 1
        fi
        observability_assert_default_withholding \
          "${output}" "${withheld_directory}" "${withheld_report}" "${prefix}"
        observability_assert_output_membership exact "${output}" \
          "${withheld_directory}" "${prefix}"
      fi
      [[ "${output}" != podman ]] && target_arguments+=(--environment-values include)
      if ! boxferry_operation "Observability ${mode} ${selection} Podman-to-${output}" \
        convert podman "${output}" --podman-socket "${socket}" \
        --application-name "${prefix}-observability" --loss-policy partial \
        --promote-podman-effective-named-volumes \
        --promote-podman-effective-named-networks \
        --promote-podman-portable-effective-settings \
        --output-directory "${directory}" --console-format json \
        "${target_arguments[@]}" "${selection_arguments[@]}" > "${report}"; then
        observability_report_conversion_failure "${report}"
        return 1
      fi
      jq --exit-status '
        .schema_version == 1 and .status == "success" and .exit_category == "success" and
        ([.diagnostics[]? | select(.severity == "error")] | length == 0) and
        ((.fidelity.invalid // 0) == 0) and (.output_artifacts | length > 0)
      ' "${report}" > /dev/null
      observability_assert_output_membership "${selection}" "${output}" \
        "${directory}" "${prefix}"
      observability_assert_output_semantics \
        live-native-export "${mode}" "${selection}" podman "${output}" "${directory}" "${prefix}" "${report}"
      if [[ "${selection}" != all ]]; then
        observability_assert_external_edge "${output}" "${directory}" \
          "${prefix}-observability-edge"
      fi
    done
    observability_run_reimports "${mode}" "${selection}" \
      "${current_case}/outputs/${mode}-${selection}" "${prefix}"
  done
  if grep --recursive --include='*.report.json' --fixed-strings --quiet \
    "${OBSERVABILITY_ADMIN_PASSWORD}" "${current_case}/outputs" "${current_case}/reimports"; then
    printf 'Observability conversion report leaked protected-value canary.\n' >&2
    return 1
  fi
}

observability_cleanup_mode() {
  local mode=$1 socket=$2 prefix=$3 run=$4
  if [[ "${mode}" == compose ]]; then
    observability_compose_project "${socket}" "${prefix}" "${run}" \
      down --volumes --remove-orphans > "${current_case}/observability-compose-down.log" 2>&1 || true
  fi
  observability_remote "${socket}" rm --force --time 0 --ignore \
    "${prefix}-observability-grafana" "${prefix}-observability-alloy" \
    "${prefix}-observability-loki" "${prefix}-observability-prometheus" \
    "${prefix}-observability-log-producer" "${prefix}-observability-metrics-producer" \
    "${prefix}-observability-boundary-peer" > /dev/null 2>&1 || true
  observability_remote "${socket}" volume rm --force \
    "${prefix}-observability-alloy-data" "${prefix}-observability-grafana-data" \
    "${prefix}-observability-loki-data" "${prefix}-observability-prometheus-data" \
    "${prefix}-observability-telemetry-logs" > /dev/null 2>&1 || true
  observability_remote "${socket}" network rm \
    "${prefix}-observability-backend" "${prefix}-observability-edge" \
    > /dev/null 2>&1 || true
  observability_assert_clean_prefix "${socket}" "${prefix}"
}

observability_verify_target() {
  local id=$1 image=$2 declared_version=$3 distribution=$4 mode=$5 lane=$6 architecture=$7
  verify_observed_version "${id}" "${declared_version}" "${artifact_root}/${id}.podman-version"
  [[ "$(< "${artifact_root}/${id}.digest")" == "${image##*@}" ]] || {
    printf 'Pulled image digest does not match reviewed observability target %s.\n' "${id}" >&2
    return 1
  }
  [[ "${architecture}" == amd64 &&
    "$(< "${artifact_root}/${id}.architecture")" =~ ^(x86_64|amd64)$ ]] ||
    {
      printf 'Observed architecture does not match observability target %s.\n' "${id}" >&2
      return 1
    }
  append_verified_evidence "${id}" "${image}" "${declared_version}" "${distribution}" \
    "${mode}" "${lane}" "${architecture}" "${artifact_root}/${id}" \
    nested-image observability-application
}

run_observability_application_cell() {
  local id=$1 image=$2 declared_version=$3 distribution=$4 mode=$5 lane=$6 architecture=$7
  [[ "${id}-${mode}" == podman-6.1-rootless-rootless ]] || {
    printf 'Observability profile is bounded to reviewed Podman 6.1 rootless.\n' >&2
    return 1
  }

  current_prefix="${run_id:0:28}-obs"
  current_case="${artifact_root}/${id}-observability-application"
  local socket_directory="${runtime_root}/observability-application-target"
  local application_archive="${runtime_root}/observability-application-images.tar"
  mkdir -p -- "${current_case}" "${socket_directory}"
  chmod 0700 "${current_case}" "${socket_directory}"
  progress_index=0
  progress_total=35
  printf '%s PLAN %s observability-application tests=%d\n' \
    "$(timestamp)" "${id}" "${progress_total}"

  progress_run 'verify observability host resource budget' observability_validate_resource_budget
  progress_run 'validate observability image and provider catalogues' observability_validate_catalogues
  progress_run 'validate Docker Compose provider' observability_validate_provider
  progress_run 'verify deterministic telemetry producer' observability_verify_producer
  progress_run 'prepare bounded digest-pinned observability image archive' \
    observability_prepare_image_archive "${application_archive}"
  progress_run 'start isolated observability Podman target' \
    start_outer_runtime "${id}" "${image}" "${mode}" "${socket_directory}" \
    "${application_archive}"
  progress_run 'verify observability target evidence' \
    observability_verify_target "${id}" "${image}" "${declared_version}" \
    "${distribution}" "${mode}" "${lane}" "${architecture}"
  local outer="${started_outer}"
  progress_run 'load images and copy reviewed observability configuration' \
    observability_prepare_application_target "${outer}" "${current_prefix}" "${socket_directory}"
  local socket="${socket_directory}/podman.sock"

  progress_run 'provision independent Podman CLI observability application' \
    observability_provision_cli "${socket}" "${current_prefix}" "${run_id}"
  progress_run 'wait for CLI metric and log ingestion' \
    observability_wait_application "${socket}" "${current_prefix}"
  progress_run 'query CLI Prometheus Loki and Grafana provisioning' \
    observability_assert_queries_and_grafana "${socket}" "${current_prefix}"
  progress_run 'prove CLI Grafana loopback ingress' \
    observability_probe_published_grafana "${socket}" "${current_prefix}"
  progress_run 'prove CLI private collector and shared edge boundaries' \
    observability_assert_application_boundaries "${socket}" "${current_prefix}"
  progress_run 'prove CLI volume ownership and shared read-only log handoff' \
    observability_assert_storage_ownership "${socket}" "${current_prefix}"
  progress_run 'exercise CLI exact label all exports and reimports' \
    observability_run_exports cli "${socket}" "${current_prefix}"
  progress_run 'refuse colliding CLI observability prefix' \
    observability_expect_collision "${socket}" "${current_prefix}"
  progress_run 'prepare CLI historical persistence sentinels' \
    observability_prepare_persistence_sentinels "${socket}" "${current_prefix}"
  progress_run 'recreate CLI containers without deleting volumes' \
    observability_recreate_application cli "${socket}" "${current_prefix}" "${run_id}"
  progress_run 'prove CLI metric log Grafana persistence' \
    observability_assert_persistence "${socket}" "${current_prefix}"
  progress_run 'revalidate CLI queries after recreation' \
    observability_assert_queries_and_grafana "${socket}" "${current_prefix}"
  progress_run 'clean prefix-scoped Podman CLI observability resources' \
    observability_cleanup_mode cli "${socket}" "${current_prefix}" "${run_id}"

  progress_run 'provision independent Docker Compose observability application' \
    observability_provision_compose "${socket}" "${current_prefix}" "${run_id}"
  progress_run 'wait for Compose metric and log ingestion' \
    observability_wait_application "${socket}" "${current_prefix}"
  progress_run 'query Compose Prometheus Loki and Grafana provisioning' \
    observability_assert_queries_and_grafana "${socket}" "${current_prefix}"
  progress_run 'prove Compose Grafana loopback ingress' \
    observability_probe_published_grafana "${socket}" "${current_prefix}"
  progress_run 'prove Compose private collector and shared edge boundaries' \
    observability_assert_application_boundaries "${socket}" "${current_prefix}"
  progress_run 'prove Compose volume ownership and shared read-only log handoff' \
    observability_assert_storage_ownership "${socket}" "${current_prefix}"
  progress_run 'exercise Compose exact label all exports and reimports' \
    observability_run_exports compose "${socket}" "${current_prefix}"
  progress_run 'refuse colliding Compose observability prefix' \
    observability_expect_collision "${socket}" "${current_prefix}"
  progress_run 'prepare Compose historical persistence sentinels' \
    observability_prepare_persistence_sentinels "${socket}" "${current_prefix}"
  progress_run 'recreate Compose containers without deleting volumes' \
    observability_recreate_application compose "${socket}" "${current_prefix}" "${run_id}"
  progress_run 'prove Compose metric log Grafana persistence' \
    observability_assert_persistence "${socket}" "${current_prefix}"
  progress_run 'revalidate Compose queries after recreation' \
    observability_assert_queries_and_grafana "${socket}" "${current_prefix}"
  progress_run 'clean prefix-scoped Docker Compose observability resources' \
    observability_cleanup_mode compose "${socket}" "${current_prefix}" "${run_id}"
  progress_run 'remove disposable observability outer container' remove_outer "${outer}"

  printf '%s CELL PASS %s observability-application (%d/%d tests)\n' \
    "$(timestamp)" "${id}" "${progress_index}" "${progress_total}"
}
