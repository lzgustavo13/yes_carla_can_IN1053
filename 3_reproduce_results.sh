#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Uso: ./3_reproduce_results.sh [--help]

Roda os testes e reproduz as análises a partir das capturas do projeto.
Requer o ambiente Conda n4s_env preparado (nome ajustável com CONDA_ENV_NAME).
A execução é offline.
Cada execução grava resultados e logs em results/reproduction/.
EOF
}

if (( $# > 0 )); then
    case "$1" in
        -h|--help) if (( $# == 1 )); then usage; exit 0; fi ;;
    esac
    printf 'Argumentos inválidos.\n' >&2
    usage >&2
    exit 2
fi

cd "$(dirname -- "${BASH_SOURCE[0]}")"
root="$PWD"
env_name="${CONDA_ENV_NAME:-n4s_env}"
capture="results/can_defense_performance/20261014_160808"
scenarios=(normal unprotected monitor protect)

mkdir -p results/reproduction
timestamp="$(date +%Y%m%d_%H%M%S)"
run_dir="$(mktemp -d "$root/results/reproduction/${timestamp}_XXXXXX")"
runtime_dir="$(mktemp -d)"
trap 'rm -rf -- "$runtime_dir"' EXIT

export CONDA_OFFLINE=true MPLBACKEND=Agg MPLCONFIGDIR="$runtime_dir"
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1

if [[ "${CONDA_DEFAULT_ENV:-}" == "$env_name" && -n "${CONDA_PREFIX:-}" && -x "$CONDA_PREFIX/bin/python" ]]; then
    python=("$CONDA_PREFIX/bin/python")
else
    python=("${CONDA_EXE:-conda}" run --no-capture-output -n "$env_name" python)
fi

check_environment() {
    printf 'Ambiente esperado: %s\n' "$env_name"
    if ! command -v "${python[0]}" >/dev/null 2>&1; then
        printf 'Conda indisponível. Abra um terminal com Conda ou ative %s.\n' "$env_name" >&2
        return 1
    fi
    "${python[@]}" -c '
import sys

import can
import cantools
import matplotlib.pyplot
import pytest

print(sys.version)
print(sys.executable)
'
}

check_privacy() {
    local path status=0
    for path in results/privacy_leakage_trace.csv results/privacy_leakage_trace_route.png; do
        if [[ -f "$path" && -r "$path" && -s "$path" ]]; then
            printf 'Disponível: %s\n' "$path"
        else
            printf 'Ausente, ilegível ou vazio: %s\n' "$path" >&2
            status=1
        fi
    done
    return "$status"
}

steps=()
errors=0
run_step() {
    local id="$1" label="$2" status detail=''
    shift 2
    printf 'Executando %s...\n' "$label"
    if "$@" >"$run_dir/$id.log" 2>&1; then
        if [[ "$id" == testes_* ]]; then
            detail=" | $(tail -n 1 "$run_dir/$id.log")"
        fi
        steps+=("  OK | $label$detail ($id.log)")
    else
        status=$?
        errors=$((errors + 1))
        steps+=("  ERRO | $label (código $status, $id.log)")
    fi
}

printf 'Resultados em %s\n' "$run_dir"
run_step ambiente "verificação do ambiente Conda $env_name" check_environment

if (( errors == 0 )); then
    pytest=("${python[@]}" -m pytest -q --color=no -p no:cacheprovider)
    run_step testes_ataques 'testes de Replay, Fabrication e Privacy Leakage' "${pytest[@]}" \
        tests/test_replay_attack.py tests/test_fake_data_fabrication.py tests/test_privacy_leakage.py \
        tests/test_scripts.py::test_attack_shortcuts_honor_environment_and_forward_user_arguments
    run_step testes_gateway 'testes do gateway CAN' "${pytest[@]}" \
        tests/test_can_gateway.py tests/test_gateway_topology.py tests/test_gateway_runtime.py \
        tests/test_scripts.py::test_shutdown_preserves_interfaces_when_gateway_recovery_is_pending
    run_step testes_iri 'testes do IRI' "${pytest[@]}" tests/test_iri.py tests/test_iri_monitor.py

    run_step defesa_can 'relatório geral da defesa CAN' "${python[@]}" scripts/can_defense_report.py \
        "$capture/normal" "$capture/unprotected" "$capture/monitor" "$capture/protect" \
        --output "$run_dir/can_defense/comparison.png"
    run_step defesa_vcan1 'relatório da defesa CAN em vcan1' "${python[@]}" scripts/can_defense_report.py \
        "$capture/monitor" "$capture/protect" --source vcan1 \
        --output "$run_dir/can_defense/comparison_vcan1.png"

    for scenario in "${scenarios[@]}"; do
        run_step "iri_$scenario" "IRI offline em $scenario" "${python[@]}" iri_monitor_module.py \
            --offline --advisory --gateway-log "$capture/$scenario/decisions.csv" \
            --output "$run_dir/iri/can_$scenario.csv"
    done
else
    steps+=('  PULADO | testes, relatórios CAN e IRI offline (ambiente indisponível)')
fi

run_step privacy_leakage 'verificação das evidências de Privacy Leakage' check_privacy

{
    printf 'Resumo da reprodução offline\nPasta: %s\nCapturas CAN e IRI: %s\n\n' "$run_dir" "$capture"
    printf '%s\n' "${steps[@]}"
    printf '\nEtapas com erro: %d\n\nArquivos gerados\n' "$errors"
    find "$run_dir" -type f -printf '  %P\n' | LC_ALL=C sort
} >"$run_dir/resumo.txt"
cat "$run_dir/resumo.txt"

if (( errors > 0 )); then
    exit 1
fi
