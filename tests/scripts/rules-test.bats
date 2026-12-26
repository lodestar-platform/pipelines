#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# rules-test.bats — scripts/ci/rules-test.sh against stub helm, yq and promtool and a temp chart directory: the
# tool and test-file checks, the helm and promtool argv per monitoring flavour, the failure paths, the clean-up.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  # A copy of the gates with no .tools of its own, so the pinned tools do not hide the stand-ins.
  COPY="${BATS_TEST_TMPDIR}/root"
  mkdir -p "${COPY}/scripts"
  cp -R "${REPO_ROOT}/scripts/ci" "${REPO_ROOT}/scripts/lib" "${COPY}/scripts/"
  SCRIPT="${COPY}/scripts/ci/rules-test.sh"
  export PROJECT_ROOT="${BATS_TEST_TMPDIR}"
  stubs_init
  stub helm '[[ -z "${STUB_HELM_FAIL:-}" ]] || exit 1; echo "kind: PrometheusRule"'
  # yq: the group count is $STUB_GROUPS (default 2); every other call prints a rule-file stand-in
  stub yq 'if [[ "$*" == *"groups | length"* ]]; then echo "${STUB_GROUPS:-2}"; else echo "groups: []"; fi'
  stub promtool '[[ "$*" != "${STUB_PROMTOOL_FAIL:-no match}"* ]] || exit 3'
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  mkdir -p "${TMPDIR}"
  CHART="${BATS_TEST_TMPDIR}/chart"
  mkdir -p "${CHART}/tests/rules/gmp"
  : >"${CHART}/tests/rules/a.test.yaml"
  mkdir -p "${CHART}/ci"
  : >"${CHART}/ci/identity.yaml"
  : >"${CHART}/tests/rules/gmp/g.test.yaml"
  export CHART
  unset RULES_TEST_RELEASE RULES_TEST_NAMESPACE CHART_RULES_SET CHART_GMP_SET
}

@test "a missing tool is named with the install hint, exit 127" {
  stubs_path_without promtool
  run -127 bash "${SCRIPT}"
  [[ "${output}" == *"missing tool(s): promtool; run make tools"* ]]
}

@test "--help prints the usage on stdout and exits 0 before any tool is needed" {
  stubs_path_without helm promtool yq
  run --separate-stderr bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"rules-test.sh"* ]]
  [ -z "${stderr}" ]
  run -0 bash "${SCRIPT}" -h
}

@test "a stray argument exits 2 and runs nothing" {
  run --separate-stderr bash "${SCRIPT}" extra
  [ "${status}" -eq 2 ]
  [[ "${stderr}" == *"extra"* ]]
  run ! stub_called "helm"
}

@test "a chart without rule unit tests is refused, naming the directory" {
  rm "${CHART}"/tests/rules/a.test.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"rules-test: no rule unit tests in ${CHART}/tests/rules" ]]
  run ! stub_called "helm"
}

@test "both flavours are rendered, checked and unit-tested, and the runs are counted" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${lines[-1]}" = "rules-test: the rules of both flavours pass promtool check and 3 unit-test file runs" ]
  stub_called "helm template svc ${CHART} -n app -f ${CHART}/ci/identity.yaml --set monitoring.prometheusRule=true,monitoring.alerts.certificateExpiry.enabled=true"
  stub_called "--set monitoring.flavour=gmp,monitoring.gmp.clusterRules.enabled=true"
  [ "$(grep -c '^helm template' "${STUB_LOG}")" -eq 2 ]
  [ "$(grep -c '^promtool check rules ' "${STUB_LOG}")" -eq 2 ]
  grep -q '^promtool test rules ./a.test.yaml$' "${STUB_LOG}"
  grep -q '^promtool test rules ./a.test.yaml ./g.test.yaml$' "${STUB_LOG}"
  [[ "${output}" == *"== prometheus-operator: promtool check rules"* ]]
  [[ "${output}" == *"== gmp: promtool test rules"* ]]
}

@test "the work directory is removed on exit" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "a failed render names the flavour, exit 1" {
  STUB_HELM_FAIL=1 run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"rules-test: prometheus-operator: the render failed" ]]
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "a render with no rule group is refused" {
  STUB_GROUPS=0 run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"rules-test: prometheus-operator: the render holds no rule group" ]]
  run ! stub_called "promtool"
}

@test "a promtool failure is the verdict, with its own status, before the next flavour" {
  STUB_PROMTOOL_FAIL="check rules" run bash "${SCRIPT}"
  [ "${status}" -eq 3 ]
  [ "$(grep -c '^helm template' "${STUB_LOG}")" -eq 1 ]
}

@test "a promtool that fails in the second flavour ends the run with its status, after the first passed" {
  stub promtool '[[ "$*" != *"/gmp/"* ]] || exit 3'
  run bash "${SCRIPT}"
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"== prometheus-operator: promtool test rules"* ]]
  [[ "${output}" == *"== gmp: promtool check rules"* ]]
  [[ "${output}" != *"the rules of both flavours pass"* ]]
  [[ "${output}" == *"rules-test"*"(exit 3)"* ]]
}

@test "a yq that fails on the rule extraction ends the run with its status, before promtool" {
  stub yq '[[ "$1" != ea ]] || exit 4
if [[ "$*" == *"groups | length"* ]]; then echo 2; else echo "groups: []"; fi'
  run bash "${SCRIPT}"
  [ "${status}" -eq 4 ]
  [[ "${output}" == *"rules-test"*"(exit 4)"* ]]
  run ! stub_called "promtool"
}

@test "the stdout lines are the == lines and the closing line only" {
  run --separate-stderr bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${lines[0]}" = "== prometheus-operator: promtool check rules" ]
  [ "${lines[-1]}" = "rules-test: the rules of both flavours pass promtool check and 3 unit-test file runs" ]
  [ "${#lines[@]}" -eq 5 ]
}

@test "the chart is charts/app of PROJECT_ROOT by default, and a relative CHART is below PROJECT_ROOT" {
  mkdir -p "${PROJECT_ROOT}/charts"
  mv "${CHART}" "${PROJECT_ROOT}/charts/app"
  unset CHART
  cd /
  run -0 bash "${SCRIPT}"
  stub_called "helm template svc ${PROJECT_ROOT}/charts/app "
  mv "${PROJECT_ROOT}/charts/app" "${PROJECT_ROOT}/other"
  CHART=other run -0 bash "${SCRIPT}"
  stub_called "helm template svc ${PROJECT_ROOT}/other "
}

@test "a chart folder that is missing fails, the default one and a named one" {
  CHART=nope run -1 bash "${SCRIPT}"
  [[ "${output}" == *"rules-test: no chart folder ${PROJECT_ROOT}/nope"* ]]
  unset CHART
  run -1 bash "${SCRIPT}"
  [[ "${output}" == *"rules-test: no chart folder ${PROJECT_ROOT}/charts/app"* ]]
  run ! stub_called "helm"
}

@test "the pinned tools win over the PATH's" {
  mkdir -p "${COPY}/.tools/bin"
  printf '#!/usr/bin/env bash\necho pinned-promtool\n' >"${COPY}/.tools/bin/promtool"
  chmod +x "${COPY}/.tools/bin/promtool"
  run -0 bash "${SCRIPT}"
  [[ "${output}" == *"pinned-promtool"* ]]
  run ! stub_called "promtool"
}

@test "the release, the namespace and the chart flags are settings" {
  RULES_TEST_RELEASE=rel RULES_TEST_NAMESPACE=space CHART_RULES_SET=a.r=1 CHART_GMP_SET="" run -0 bash "${SCRIPT}"
  stub_called "helm template rel ${CHART} -n space "
  stub_called "--set a.r=1"
  run ! stub_called "monitoring."
}

@test "a link that leads out of the chart is refused before Helm" {
  ln -s /proc/self/environ "${CHART}/leak"
  run -1 bash "${SCRIPT}"
  [[ "${output}" == *"a link leads out of the chart"*"leak"* ]]
  rm "${CHART}/leak"
  : >"${CHART}/meta.yaml"
  ln -s meta.yaml "${CHART}/Chart.yaml"
  run -1 bash "${SCRIPT}"
  [[ "${output}" == *"its Chart.yaml is a link"* ]]
  run ! stub_called "helm"
}

@test "a chart without ci/identity.yaml renders without it" {
  rm "${CHART}/ci/identity.yaml"
  run -0 bash "${SCRIPT}"
  stub_called "helm template svc ${CHART} -n app --set monitoring.prometheusRule=true"
}

@test "one named flavour is checked alone, without any switch when CHART_SWITCHES is false" {
  CHART_RULE_FLAVOURS=prometheus-operator CHART_SWITCHES=false run -0 bash "${SCRIPT}"
  [[ "${lines[-1]}" == "rules-test: the rules of prometheus-operator pass promtool check and 1 unit-test file runs" ]]
  run ! grep -q -- '--set' "${STUB_LOG}"
}
