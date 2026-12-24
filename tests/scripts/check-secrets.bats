#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# check-secrets.bats — scripts/ci/check-secrets.sh in a temp directory of secret templates: placeholders pass, real
# values fail, what is skipped. Known bugs and the value-in-the-log exposure were pinned with "# bug: fixed in T2x";
# the SENTINEL test shows today's leak and flips in T2a2.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # fixture text is single-quoted on purpose
# shellcheck disable=SC2030,SC2031 # only_hits reads the output of the test's own run
bats_require_minimum_version 1.5.0

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/check-secrets.sh"
  W="${BATS_TEST_TMPDIR}/work"
  mkdir -p "${W}"
  cd "${W}" || return 1
}

secret() { # PATH, then the stringData lines on stdin
  mkdir -p "$(dirname "$1")"
  {
    printf 'apiVersion: v1\nkind: Secret\nstringData:\n'
    cat
  } >"$1"
}

@test "no secret file: skipped, exit 0" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No secret files found. Skipping check."* ]]
}

@test "placeholders, empty values and comments pass" {
  secret charts/x/secret.yaml <<'YAML'
  # a comment with realvalue1
  PASSWORD: REPLACE_WITH_PASSWORD
  TOKEN: "REPLACE_WITH_TOKEN"
  EMPTY:
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Checking: ./charts/x/secret.yaml"* ]]
  [[ "${output}" == *"All secret templates contain only placeholder values."* ]]
}

@test "a real value fails with exit 1, naming the file and the placeholder rule" {
  secret charts/x/secret.yaml <<'YAML'
  PASSWORD: hunter2value
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"ERROR: Real value detected in ./charts/x/secret.yaml:"* ]]
  [[ "${output}" == *"Secrets must use placeholder pattern: REPLACE_WITH_*"* ]]
  [[ "${output}" == *"Secret validation FAILED. Real values detected in secret templates."* ]]
}

@test "a quoted real value fails too" {
  secret secret.yml <<'YAML'
  KEY: "abc123"
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

@test "every file is checked: a failure in one does not hide the others" {
  secret a/secret.yaml <<'YAML'
  K: realone1
YAML
  secret b/secret.yaml <<'YAML'
  K: realtwo2
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Real value detected in ./a/secret.yaml"* ]]
  [[ "${output}" == *"Real value detected in ./b/secret.yaml"* ]]
}

@test "lines after the next top-level key are not read" {
  { printf 'stringData:\n  K: REPLACE_WITH_X\nmetadata:\n  name: realname\n'; } >secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a path with spaces is handled" {
  secret "dir with space/secret.yaml" <<'YAML'
  K: realvalue9
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Real value detected in ./dir with space/secret.yaml"* ]]
}

@test "VCS and build-cache directories are pruned" {
  for d in .git node_modules .venv .ruff_cache .pytest_cache .mypy_cache; do
    secret "${d}/secret.yaml" <<'YAML'
  K: realvalue9
YAML
  done
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No secret files found."* ]]
}

@test "a real value is never printed, nor its key: the file and line are (SENTINEL)" {
  secret charts/x/secret.yaml <<'YAML'
  PASSWORD: SENTINEL-real-value-77
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *"SENTINEL"* ]]
  [[ "${output}" != *"PASSWORD"* ]]
  [[ "${output}" == *"./charts/x/secret.yaml:4: (value hidden)"* ]]
}

@test "a line inside a multi-line value: nothing of it is printed (SENTINEL)" {
  secret secret.yaml <<'YAML'
  TOKEN: |
    SENTINEL_live_4eC39Hq:extra
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *"SENTINEL"* ]]
  [[ "${output}" == *"./secret.yaml:5: (value hidden)"* ]]
}

@test "a quoted value that runs onto a line at the key indent: nothing of it is printed (SENTINEL)" {
  secret secret.yaml <<'YAML'
  A: "line1
  SENTINELword:foo"
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *"SENTINEL"* ]]
}

@test "a key that is not a plain name is not printed either: file and line only (SENTINEL)" {
  secret secret.yaml <<'YAML'
  "SENTINEL-key=SENTINEL-value": SENTINEL-real-value-78
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *"SENTINEL"* ]]
  [[ "${output}" == *"./secret.yaml:4: (value hidden)"* ]]
}

@test "a value is real whatever its first character: + \$ ! { - _ . @" {
  secret secret.yaml <<'YAML'
  A: +realvalue
  B: $realvalue
  C: !realvalue
  D: {realvalue}
  E: -realvalue
  F: _realvalue
  G: .realvalue
  H: "@realvalue"
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  for n in 4 5 6 7 8 9 10 11; do
    [[ "${output}" == *"./secret.yaml:${n}: (value hidden)"* ]]
  done
}

@test "a real value under data: is checked too" {
  printf 'apiVersion: v1\nkind: Secret\ndata:\n  K: cmVhbHZhbHVl\n' >secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./secret.yaml:4: (value hidden)"* ]]
}

@test "every *secret*.yaml and *secret*.yml is scanned, in any letter case" {
  for f in charts/x/secrets.yaml charts/x/db-secret.yaml charts/x/DB-Secret.YML; do
    secret "${f}" <<'YAML'
  K: realvalue9
YAML
  done
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./charts/x/secrets.yaml:4: (value hidden)"* ]]
  [[ "${output}" == *"./charts/x/db-secret.yaml:4: (value hidden)"* ]]
  [[ "${output}" == *"./charts/x/DB-Secret.YML:4: (value hidden)"* ]]
}

@test "a find failure (an unreadable directory) fails the check, with find's message" {
  secret charts/x/secret.yaml <<'YAML'
  K: realvalue9
YAML
  # a find that fails (what an unreadable directory does), whoever runs the test
  mkdir -p "${BATS_TEST_TMPDIR}/fbin"
  printf '#!/usr/bin/env bash\necho "find: cannot read" >&2\nexit 1\n' >"${BATS_TEST_TMPDIR}/fbin/find"
  chmod +x "${BATS_TEST_TMPDIR}/fbin/find"
  PATH="${BATS_TEST_TMPDIR}/fbin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::check-secrets: find failed (exit 1), so not every file was checked: find: cannot read"* ]]
  [[ "${output}" != *"No secret files found"* ]]
}

@test "a document of another kind is skipped, also next to a Secret in the same file" {
  mkdir -p charts/x
  printf 'apiVersion: v1\nkind: ConfigMap\ndata:\n  K: plainvalue\n---\napiVersion: v1\nkind: Secret\nstringData:\n  P: REPLACE_WITH_P\n' >charts/x/db-secret.yaml
  printf 'apiVersion: external-secrets.io/v1\nkind: ExternalSecret\ndata:\n  K: plainvalue\n---\nkind: Secret\nstringData:\n  P: realvalue\n' >charts/x/externalsecret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./charts/x/externalsecret.yaml:8: (value hidden)"* ]]
  [[ "${output}" != *"externalsecret.yaml:4:"* ]]
  [[ "${output}" != *"db-secret.yaml:4:"* ]]
}

@test "Helm template values pass: whole or inside a value, quoted, control and comment lines" {
  secret secret.yaml <<'YAML'
  {{- /* a note: with a colon */}}
  {{- if .Values.x }}
  A: {{ .Values.a | quote }}
  B: "{{ .Values.b }}"
  {{- end }}
  C: postgres://{{ .Values.user }}@db
  {{ $k }}: {{ $v | b64enc }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a block scalar's lines are its value: a placeholder or template passes, text fails (SENTINEL)" {
  secret secret.yaml <<'YAML'
  OK: |
    REPLACE_WITH_CERT
  CFG: |-
    {{- toYaml .Values.cfg | nindent 4 }}
  BAD: |
    SENTINEL-line-one
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./secret.yaml:9: (value hidden)"* ]]
  [[ "${output}" != *"SENTINEL"* ]]
  [[ "${output}" != *"secret.yaml:5:"* ]]
  [[ "${output}" != *"secret.yaml:7:"* ]]
}

@test "null, ~, empty values and a placeholder followed by a comment pass" {
  secret secret.yaml <<'YAML'
  A: null
  B: ~
  C:
  D: REPLACE_WITH_D # set by the adopter
  E: ""
  F: ''
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a flow mapping with values is checked; an empty one passes" {
  printf 'kind: Secret\nstringData: {K: realvalue}\n' >secret.yaml
  printf 'kind: Secret\ndata: {}\n' >other-secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./secret.yaml:2: (value hidden)"* ]]
  [[ "${output}" != *"other-secret.yaml:2:"* ]]
}

@test "node_modules and .venv are pruned at any depth" {
  for d in frontend-nextjs/node_modules/pkg services/api/.venv/lib; do
    secret "${d}/secret.yaml" <<'YAML'
  K: realvalue9
YAML
  done
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No secret files found."* ]]
}

@test "an unreadable file fails the check, naming it" {
  [ "$(id -u)" -ne 0 ] || skip "root reads any file"
  secret secret.yaml <<'YAML'
  K: REPLACE_WITH_K
YAML
  chmod 000 secret.yaml
  run bash "${SCRIPT}"
  chmod 600 secret.yaml
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::check-secrets: cannot read ./secret.yaml"* ]]
  [[ "${output}" != *"All secret templates contain only placeholder values."* ]]
}

@test "a quoted value ends at its first closing quote: a comment cannot make it pass" {
  secret secret.yaml <<'YAML'
  K: "hunter2" # see "{{ x }}"
  L: 'hunter3' # see '{{ y }}'
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./secret.yaml:4: (value hidden)"* ]]
  [[ "${output}" == *"./secret.yaml:5: (value hidden)"* ]]
}

@test "a placeholder is one REPLACE_WITH_ word: text after it is a real value" {
  secret secret.yaml <<'YAML'
  OK: REPLACE_WITH_DB-PASSWORD.v2
  BAD: REPLACE_WITH_X realsecret
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./secret.yaml:5: (value hidden)"* ]]
  [[ "${output}" != *"secret.yaml:4:"* ]]
}

# -----------------------------------------------------------------------------
# The gate sees every Secret, and a template expression no longer hides a real value.
# -----------------------------------------------------------------------------

res() { # PATH, then the whole file on stdin
  mkdir -p "$(dirname "$1")"
  cat >"$1"
}

only_hits() { # LINE...: exactly these lines of ./secret.yaml are reported, nothing else
  local got
  got="$(grep -o 'secret\.yaml:[0-9]*: (value hidden)' <<<"${output}" | sed 's/^secret\.yaml:\([0-9]*\):.*/\1/' | tr '\n' ' ')"
  [ "${got% }" = "$*" ]
}

@test "a Secret in a file without secret in its name is checked: a real value fails, placeholders pass" {
  res charts/x/templates/database-external.yaml <<'YAML'
apiVersion: v1
kind: Secret
stringData:
  password: SENTINEL-value-one
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./charts/x/templates/database-external.yaml:4: (value hidden)"* ]]
  [[ "${output}" != *"SENTINEL"* ]]
  res charts/x/templates/database-external.yaml <<'YAML'
apiVersion: v1
kind: Secret
stringData:
  password: REPLACE_WITH_PASSWORD
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Checking: ./charts/x/templates/database-external.yaml"* ]]
}

@test "a Secret is found by its kind line in any form: indent, dash, quotes, comment, file name case" {
  res a.yaml <<'YAML'
  kind: Secret
  stringData:
    K: SENTINEL-a
YAML
  res b.YML <<'YAML'
- kind: "Secret"  # a note
  stringData:
    K: SENTINEL-b
YAML
  res c.yml <<'YAML'
'kind': 'Secret'
stringData:
  K: SENTINEL-c
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:3: (value hidden)"* ]]
  [[ "${output}" == *"./b.YML:3: (value hidden)"* ]]
  [[ "${output}" == *"./c.yml:3: (value hidden)"* ]]
  [[ "${output}" != *"SENTINEL"* ]]
}

@test "a file that is neither named secret nor holds a Secret is not opened" {
  res cm.yaml <<'YAML'
kind: ConfigMap
data:
  K: SENTINEL-plain
YAML
  res store.yaml <<'YAML'
kind: SecretStore
data:
  K: SENTINEL-plain
YAML
  res note.txt <<'TXT'
kind: Secret
stringData:
  K: SENTINEL-plain
TXT
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No secret files found."* ]]
  [[ "${output}" != *"Checking:"* ]]
}

@test ".local is pruned: a folder another process makes and removes there cannot fail the check" {
  mkdir -p .local/bats-kind.x
  chmod 000 .local/bats-kind.x # find fails on it as it does on one that vanished
  secret charts/x/secret.yaml <<<'  KEY: REPLACE_WITH_KEY'
  run bash "${SCRIPT}"
  chmod 700 .local/bats-kind.x
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Checking: ./charts/x/secret.yaml"* ]]
}

@test ".tools and .worktrees are pruned" {
  for d in .tools/x .worktrees/y/charts; do
    secret "${d}/secret.yaml" <<'YAML'
  K: SENTINEL-plain
YAML
  done
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No secret files found."* ]]
}

@test "a file that cannot be read fails with its name and does not claim a real value" {
  [ "$(id -u)" -ne 0 ] || skip "root reads any file"
  res charts/x/other.yaml <<'YAML'
kind: Deployment
YAML
  chmod 000 charts/x/other.yaml
  run bash "${SCRIPT}"
  chmod 600 charts/x/other.yaml
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::check-secrets: cannot read ./charts/x/other.yaml"* ]]
  [[ "${output}" != *"Real value"* ]]
  [[ "${output}" != *"Real values detected"* ]]
  [[ "${output}" != *"All secret templates contain only placeholder values."* ]]
}

@test "python3 missing: exit 127 with a message" {
  mkdir -p "${BATS_TEST_TMPDIR}/nopath"
  PATH="${BATS_TEST_TMPDIR}/nopath" run -127 "${BASH}" "${SCRIPT}"
  [[ "${output}" == *"python3"* ]]
}

@test "an if/else with a Secret and an ExternalSecret in one document: the Secret is checked, in either order" {
  res a-secret.yaml <<'YAML'
{{- if .Values.x }}
apiVersion: v1
kind: Secret
stringData:
  PASSWORD: SENTINEL-value-one
{{- else }}
apiVersion: external-secrets.io/v1
kind: ExternalSecret
{{- end }}
YAML
  res b-secret.yaml <<'YAML'
{{- if .Values.x }}
apiVersion: external-secrets.io/v1
kind: ExternalSecret
{{- else }}
apiVersion: v1
kind: Secret
stringData:
  PASSWORD: SENTINEL-value-two
{{- end }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a-secret.yaml:5: (value hidden)"* ]]
  [[ "${output}" == *"./b-secret.yaml:8: (value hidden)"* ]]
  [[ "${output}" != *"SENTINEL"* ]]
  sed -i 's/SENTINEL-value-[a-z]*/REPLACE_WITH_PASSWORD/' a-secret.yaml b-secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a data map is stringData or data, quoted or not, a blank before the colon, at the indent of kind" {
  res a.yaml <<'YAML'
kind: Secret
"stringData":
  K: SENTINEL-a
YAML
  res b.yaml <<'YAML'
kind: Secret
'data' :
  K: SENTINEL-b
YAML
  res c.yaml <<'YAML'
kind: Secret
stringData :
  K: SENTINEL-c
YAML
  res d.yaml <<'YAML'
kind: Secret
metadata:
  annotations:
    data: not-a-map-of-the-secret
    stringData:
      K: not-a-map-of-the-secret
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:3: (value hidden)"* ]]
  [[ "${output}" == *"./b.yaml:3: (value hidden)"* ]]
  [[ "${output}" == *"./c.yaml:3: (value hidden)"* ]]
  [[ "${output}" != *"d.yaml:"*"(value hidden)"* ]]
}

@test "a Secret as an item of a kind List is checked; an item of another kind is not" {
  res list.yaml <<'YAML'
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ConfigMap
    data:
      K: plain-text-of-a-config-map
  - apiVersion: v1
    kind: Secret
    stringData:
      PASSWORD: SENTINEL-value-one
  - apiVersion: v1
    kind: ConfigMap
    data:
      K: plain-text-of-a-config-map
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./list.yaml:11: (value hidden)"* ]]
  [ "$(grep -c '(value hidden)' <<<"${output}")" -eq 1 ]
  [[ "${output}" != *"SENTINEL"* ]]
  sed -i 's/SENTINEL-value-one/REPLACE_WITH_PASSWORD/' list.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a flow map passes when empty or only placeholders and empty values; anything else is a hit, a template too" {
  printf 'kind: Secret\nstringData: {A: "{{ .Values.a }}", P: SENTINEL-value-one}\n' >a.yaml
  printf 'kind: Secret\nstringData: {A: "{{ .Values.a }}"}\n' >b.yaml
  printf 'kind: Secret\nstringData: {A: REPLACE_WITH_A, B: "", C: ~, D}\n' >ok-secret.yaml
  printf 'kind: Secret\ndata: { }\n' >empty-secret.yaml
  printf 'kind: Secret\nstringData: {{ toYaml .Values.x | nindent 2 }}\n' >tpl-secret.yaml
  printf 'kind: Secret\nstringData: {A: REPLACE_WITH_A\n' >open-secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:2: (value hidden)"* ]]
  [[ "${output}" == *"./b.yaml:2: (value hidden)"* ]]
  [[ "${output}" == *"./open-secret.yaml:2: (value hidden)"* ]]
  [[ "${output}" != *"ok-secret.yaml:2"* ]]
  [[ "${output}" != *"empty-secret.yaml:2"* ]]
  [[ "${output}" != *"tpl-secret.yaml:2"* ]]
  [[ "${output}" != *"SENTINEL"* ]]
}

@test "a key that names a secret: text left beside an expression is a hit, in any letter case" {
  secret secret.yaml <<'YAML'
  PASSWORD: SENTINEL-x{{ "" }}
  password: {{ .Release.Name }}-db
  Db_Token: x-{{ .Values.t }}
  DSN: db{{ .Values.d }}
  apiKey: {{ .Values.a }}x
  CREDENTIALS: x{{ .Values.c }}
  PWD: {{ .Values.p }}x
  passwd: {{ .Values.p }}x
  SECRET_NAME: x{{ .Values.s }}
  "TOKEN": "x{{ .Values.s }}"
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7 8 9 10 11 12 13
  [[ "${output}" != *"SENTINEL"* ]]
}

@test "a key that names a secret: a bare expression, or one inside quotes, passes" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ .Values.p }}
  TOKEN: "{{ .Values.t | b64enc }}"
  DSN: {{ .Values.dsn | quote }} # a note
  KEY: {{- .Values.k -}}
  PWD: {{ .Values.p }}{{/* "SENTINEL-note" */}}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "any other key passes with text beside an expression, as before" {
  secret secret.yaml <<'YAML'
  HOST: {{ .Release.Name }}-db
  NAME: SENTINEL-prefix-{{ .Values.n }}
  PORT: {{ .Values.p | default "SENTINEL-port" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a URL value: text between the first colon of the user information and the @ is a hit, for every key" {
  secret secret.yaml <<'YAML'
  URL: postgres://app:SENTINEL-value-one@{{ .Values.h }}/db
  REDIS: redis://:SENTINEL-value-two@{{ .Values.h }}
  OTHER: postgres://{{ .Values.u }}:{{ .Values.p }}x@{{ .Values.h }}/db
  SOURCE: https://{{ .Values.u }}:SENTINEL-value-three@host
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7
  [[ "${output}" != *"SENTINEL"* ]]
}

@test "a URL value with no text left between the colon and the @ passes" {
  secret secret.yaml <<'YAML'
  A: postgres://{{ .Values.user }}@db
  B: postgres://{{ .Values.u }}:{{ .Values.p }}@{{ .Values.h }}/db
  C: redis://:{{ .Values.p }}@{{ .Values.h }}
  D: redis://{{ .Values.h }}:{{ .Values.port }}/db
  E: "https://{{ .Values.u }}:{{ .Values.p }}@host/path"
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a key that names a secret: a quoted string in an expression is a real value" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ .Values.p | default "SENTINEL-a" }}
  TOKEN: {{ default 'SENTINEL-b' .Values.p }}
  KEY: {{ coalesce .Values.p `SENTINEL-c` }}
  DSN: {{ ternary "SENTINEL-d" "REPLACE_WITH_X" .Values.f }}
  PWD: {{ "SENTINEL-e" | b64enc }}
  PASS: {{ print "SENTINEL-f" }}
  SECRET: {{ printf "SENTINEL-g" }}
  CREDENTIAL: {{ quote "SENTINEL-h" }}
  PASSWD: {{ (.Values.p | default "SENTINEL-i") | quote }}
  API_KEY: {{- .Values.p | default "SENTINEL-j" -}}
  DB_PASS: {{ printf "%s" "SENTINEL-k" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7 8 9 10 11 12 13 14
  [[ "${output}" != *"SENTINEL"* ]]
}

@test "a key that names a secret: empty, placeholder and non-value strings in an expression pass" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ .Values.p | default "" }}
  TOKEN: {{ .Values.p | default "REPLACE_WITH_TOKEN" }}
  KEY: {{ required "SENTINEL-message" .Values.k }}
  DSN: {{ include "SENTINEL.name" . }}
  PWD: {{ index .Values "SENTINEL-a" }}
  PASS: {{ printf "%s" .Values.p }}
  SECRET: {{ .Values.s | quote }}
  PASSWD: {{ ternary "REPLACE_WITH_A" "" .Values.f }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a key that is an expression passes as before; a real value after it does not" {
  secret secret.yaml <<'YAML'
  {{ $k }}: {{ $v | b64enc }}
  {{ $k }}: SENTINEL-value-one
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 5
}

@test "a template comment is not a value" {
  secret secret.yaml <<'YAML'
  {{/* PASSWORD: SENTINEL-note */}}
  {{- /* a long note
  PASSWORD: SENTINEL-note
  */}}
  PASSWORD: {{ .Values.p }} {{/* "SENTINEL-note" */}}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a block scalar of a key that names a secret: each line follows the expression rules (SENTINEL)" {
  secret secret.yaml <<'YAML'
  PRIVATE_KEY: |
    {{ "SENTINEL-l" }}
    {{ .Values.privateKey | nindent 4 }}
    SENTINEL-m{{ .Values.x }}
    {{- if .Values.y }}
    REPLACE_WITH_KEY
    {{- end }}
  NOTE: |
    {{ "SENTINEL-n" }}
    text-{{ .Values.x }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 5 7
  [[ "${output}" != *"SENTINEL"* ]]
}

# -----------------------------------------------------------------------------
# Fix round 1: under a key that names a secret no fixed text may be part of the value.
# -----------------------------------------------------------------------------

@test "a key names a secret by its words, not by a substring" {
  secret secret.yaml <<'YAML'
  APIKEY: x-{{ .Values.a }}
  dbPassword: x-{{ .Values.a }}
  {{ .Values.name }}_PASSWORD: x-{{ .Values.a }}
  API_KEYS: x-{{ .Values.a }}
  DATABASE_DSN: x-{{ .Values.a }}
  tlsCredential: x-{{ .Values.a }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7 8 9
  secret secret.yaml <<'YAML'
  KEYCLOAK_HOST: x-{{ .Values.a }}
  KEYSTORE: x-{{ .Values.a }}
  PASSPORT: x-{{ .Values.a }}
  {{ $key }}: x-{{ $v }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a value is read as: expressions masked, outer quotes off, then the text that is left" {
  secret secret.yaml <<'YAML'
  PASSWORD: "{{ .Values.p | default "SENTINEL-a" }}"
  URL: "postgres://app:SENTINEL-b@{{ include "chart.fullname" . }}-db/app"
  K: "a "SENTINEL-c" b"
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6
  secret secret.yaml <<'YAML'
  PASSWORD: "{{ required "set it" .Values.p }}"
  TOKEN: "{{ .Values.t | default "" }}"
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a URL: user information, query parameters that name a secret, and the path under a secret key" {
  secret secret.yaml <<'YAML'
  URL: postgres://{{ .Values.h }}/db?user=a&password=SENTINEL-a
  API_TOKEN: https://SENTINEL-b@{{ .Values.h }}/x
  PASSWORD: https://{{ .Values.h }}/SENTINEL-c
  OTHER: postgres://app:SENTINEL-d@{{ .Values.h }}/db
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7
  [[ "${output}" != *"SENTINEL"* ]]
  secret secret.yaml <<'YAML'
  DSN: postgres://app:{{ .Values.p }}@{{ .Values.h }}:5432/app?sslmode=require
  DATABASE_URL: postgres://{{ .Values.u }}:{{ .Values.p }}@{{ .Values.h }}/db
  HOOK_URL: https://{{ .Values.h }}:8443/cb?mail=ops@example.test
  API_TOKEN: https://{{ .Values.u }}@{{ .Values.h }}
  PASSWORD: https://{{ .Values.h }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "under a key that names a secret every string in an expression is a value unless it cannot become one" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ b64enc "SENTINEL-a" }}
  TOKEN: {{ or .Values.p "SENTINEL-b" }}
  KEY: {{ cat .Values.p "SENTINEL-c" }}
  DSN: {{ coalesce (index .Values "db").pw .Values.p "SENTINEL-d" }}
  PWD: {{ (.Values.p | default "SENTINEL-e") | b64enc }}
  PASS: {{ ternary "SENTINEL-f" .Values.p .Values.x }}
  SECRET: {{ default "SENTINEL-g" .Values.p }}
  CREDENTIAL: {{ get (dict "a" "SENTINEL-h") "a" }}
  PASSWD: {{ dig "a" "b" "SENTINEL-i" .Values }}
  API_KEY: {{ printf "%s-SENTINEL-j" .Values.p }}
  DB_PASS: {{ somethingunknown "SENTINEL-k" }}
  APP_KEY: {{ include "chart.pw" (dict "password" "SENTINEL-l") }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7 8 9 10 11 12 13 14 15
  [[ "${output}" != *"SENTINEL"* ]]
  secret secret.yaml <<'YAML'
  PASSWORD: {{ required "set it" .Values.p | quote }}
  TOKEN: {{ include "chart.pw" . }}
  KEY: {{ index (lookup "v1" "Secret" .Release.Namespace "db") "data" "password" | b64dec }}
  DSN: {{ .Values.p | trimSuffix "-" | quote }}
  PWD: {{ dig "a" "b" "" .Values.AsMap }}
  PASS: {{ printf "%s:%s" .Values.a .Values.b }}
  SECRET: {{ get (dict "a" .Values.p) "a" }}
  CREDENTIAL: {{ .Values.p | default "" | quote }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "under any key a quoted URL in an expression is judged as a URL" {
  secret secret.yaml <<'YAML'
  URL: {{ .Values.u | default "postgres://app:SENTINEL-a@db/app" }}
  DSN2: {{ printf "postgres://app:SENTINEL-b@%s/db" .Values.h }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5
  secret secret.yaml <<'YAML'
  HOST: {{ .Values.h | default "SENTINEL-host" }}
  URL: {{ printf "postgres://%s:%s@%s/db" .Values.u .Values.p .Values.h | quote }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a template variable is judged like a secret value when a secret key uses it" {
  secret secret.yaml <<'YAML'
  {{- $p := "SENTINEL-a" }}
  {{- $q := .Values.q | default "SENTINEL-b" }}
  PASSWORD: {{ $p }}
  TOKEN: {{ $q | b64enc }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 6 7
  secret secret.yaml <<'YAML'
  {{- $p := required "set it" .Values.p }}
  {{- $u := "SENTINEL-c" }}
  PASSWORD: {{ $p | quote }}
  HOST: {{ $u }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "stringData followed by a template keeps the map open" {
  printf 'kind: Secret\nstringData: {{- toYaml .Values.extra | nindent 2 }}\n  PASSWORD: SENTINEL-a\n' >a.yaml
  printf 'kind: Secret\nstringData: {{- toYaml .Values.extra | nindent 2 }}\n' >ok.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:3: (value hidden)"* ]]
  [[ "${output}" != *"ok.yaml:"*"(value hidden)"* ]]
}

@test "a flow map on the line after the header is a flow map" {
  printf 'kind: Secret\nstringData:\n  {A: "{{ .Values.a }}", PASSWORD: SENTINEL-a}\n' >a.yaml
  printf 'kind: Secret\nstringData:\n  {A: REPLACE_WITH_A}\n' >ok.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:3: (value hidden)"* ]]
  [[ "${output}" != *"ok.yaml:"*"(value hidden)"* ]]
}

@test "the items of a kind SecretList are Secrets, without a kind of their own" {
  res a.yaml <<'YAML'
apiVersion: v1
kind: SecretList
items:
  - metadata:
      name: a
    stringData:
      PASSWORD: SENTINEL-a
YAML
  res ok.yaml <<'YAML'
apiVersion: v1
kind: SecretList
items:
  - metadata:
      name: a
    stringData:
      PASSWORD: REPLACE_WITH_A
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:7: (value hidden)"* ]]
  [[ "${output}" != *"ok.yaml:"*"(value hidden)"* ]]
}

@test "a Secret written as flow style or JSON is a hit; another kind is not" {
  printf '{"apiVersion": "v1", "kind": "Secret", "stringData": {"PASSWORD": "REPLACE_WITH_A"}}\n' >a.yaml
  printf '{\n  "kind": "SecretList",\n  "items": []\n}\n' >b.yaml
  printf '{"apiVersion": "v1", "kind": "ConfigMap", "data": {"A": "plain"}}\n' >ok.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:1: (value hidden)"* ]]
  [[ "${output}" == *"./b.yaml:1: (value hidden)"* ]]
  [[ "${output}" != *"ok.yaml:"*"(value hidden)"* ]]
}

@test "a .tpl file with a kind Secret line is read" {
  res charts/x/templates/_helpers.tpl <<'TPL'
{{- define "x.secret" }}
kind: Secret
stringData:
  PASSWORD: SENTINEL-a
{{- end }}
TPL
  res charts/x/templates/_other.tpl <<'TPL'
{{- define "x.other" }}
kind: Secret
stringData:
  PASSWORD: REPLACE_WITH_A
{{- end }}
TPL
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"_helpers.tpl:4: (value hidden)"* ]]
  [[ "${output}" != *"_other.tpl:"*"(value hidden)"* ]]
}

@test "a kind that is an expression: Secret inside it is Secret; another one is read only with a stringData key" {
  printf 'kind: {{ "Secret" }}\nstringData:\n  PASSWORD: SENTINEL-a\n' >a.yaml
  printf 'kind: {{ .Values.kind }}\nstringData:\n  PASSWORD: SENTINEL-b\n' >b.yaml
  printf 'kind: {{ .Values.kind }}\ndata:\n  K: plain-text\n' >ok.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:3: (value hidden)"* ]]
  [[ "${output}" == *"./b.yaml:3: (value hidden)"* ]]
  [[ "${output}" != *"ok.yaml:"*"(value hidden)"* ]]
}

@test "a file that is not UTF-8 fails with its name, whatever the name; a BOM is fine" {
  printf '\xff\xfek\x00i\x00' >plain.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::check-secrets: cannot read ./plain.yaml"* ]]
  [[ "${output}" != *"Real value"* ]]
  rm plain.yaml
  printf '\xef\xbb\xbfkind: Secret\nstringData:\n  PASSWORD: SENTINEL-a\n' >bom.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./bom.yaml:3: (value hidden)"* ]]
}

@test "a file name cannot write a workflow command into the log" {
  res $'a\n::error::forged-secret.yaml' <<'YAML'
kind: Secret
stringData:
  PASSWORD: SENTINEL-a
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *$'\n::error::forged'* ]]
  [[ "${output}" == *'\n::error::forged'* ]]
}

@test "CRLF files are read; a double-quoted value with quotes inside is a hit" {
  printf 'kind: Secret\r\nstringData:\r\n  PASSWORD: SENTINEL-a\r\n' >a.yaml
  printf 'kind: Secret\r\nstringData:\r\n  PASSWORD: REPLACE_WITH_A\r\n' >ok.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a.yaml:3: (value hidden)"* ]]
  [[ "${output}" != *"ok.yaml:"*"(value hidden)"* ]]
}

@test "the reader failing is not a pass: exit 1 with a message" {
  res secret.yaml <<'YAML'
kind: Secret
YAML
  mkdir -p "${BATS_TEST_TMPDIR}/fp"
  printf '#!/bin/sh\nexit 3\n' >"${BATS_TEST_TMPDIR}/fp/python3"
  chmod +x "${BATS_TEST_TMPDIR}/fp/python3"
  PATH="${BATS_TEST_TMPDIR}/fp:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"the reader failed (exit 3)"* ]]
}

# -----------------------------------------------------------------------------
# Fix round 2: everyday Helm passes; its nearest bad neighbour does not.
# -----------------------------------------------------------------------------

@test "include and template: a string argument is a value; in a dict only a password-like key makes it one" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ include "chart.b64" "SENTINEL-a" }}
  TOKEN: {{ include "chart.pw" (dict "password" "SENTINEL-b" "ctx" .) }}
  DSN: {{ include "chart.x" (dict "name" "postgres://app:SENTINEL-c@db/app") }}
  PWD: {{ include "chart.x" (dict "credential" (dict "token" "SENTINEL-d")) }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7
  [[ "${output}" != *"SENTINEL"* ]]
  secret secret.yaml <<'YAML'
  password: {{ include "common.secrets.lookup" (dict "secret" (include "x" .) "key" "password" "defaultValue" .Values.p "context" $) | trimAll "\"" | b64enc }}
  db-password: {{ include "common.secrets.passwords.manage" (dict "secret" "name" "key" "db-password" "providedValues" (list "auth.password") "length" 10 "context" $) }}
  TOKEN: {{ template "chart.pw" (dict "key" "db-token" "list" (list "a" "b")) }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "required and fail: the whole first argument is a message, also in brackets" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ required (printf "set %s in values" "auth.password") .Values.p }}
  TOKEN: {{ required "set it" (.Values.t | default (fail "no token")) }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  PASSWORD: {{ required "set it" "SENTINEL-a" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4
}

@test ".Files.Get and its relatives take a path, which is harmless" {
  secret secret.yaml <<'YAML'
  TOKEN: {{ .Files.Get "files/token" | b64enc }}
  KEY: {{ $.Files.Glob "keys/*" | toJson }}
  PWD: {{ .Files.Lines "files/pwd" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  TOKEN: {{ .Filesystem.Get "SENTINEL-a" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

@test "replace and regexReplaceAll: the new text is harmless only when it holds no letters or digits" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ .Values.p | replace "\n" "" | quote }}
  TOKEN: {{ replace "\r\n" " " .Values.t }}
  KEY: {{ regexReplaceAll "[^a-z]" .Values.k "-" }}
  PWD: {{ .Values.p | regexReplaceAllLiteral "x" "" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  PASSWORD: {{ .Values.p | replace "a" "SENTINEL-a" }}
  TOKEN: {{ regexReplaceAll "a" .Values.t "SENTINEL-b" }}
  KEY: {{ .Values.k | mustRegexReplaceAll "a" "SENTINEL-c" }}
  PWD: {{ replace "a" "b" "SENTINEL-d" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7
}

@test "set into a dict is an assignment to it: its value counts when a secret key reads the dict" {
  secret secret.yaml <<'YAML'
  {{- $d := dict }}
  {{- $_ := set $d "a" "SENTINEL-a" }}
  PASSWORD: {{ get $d "a" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 6
  secret secret.yaml <<'YAML'
  {{- $d := dict }}
  {{- $_ := set $d "a" .Values.p }}
  {{- $u := dict }}
  {{- $_ := set $u "a" "SENTINEL-b" }}
  PASSWORD: {{ get $d "a" }}
  HOST: {{ get $u "a" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

# -----------------------------------------------------------------------------
# Fix round 3: a damaged template is named, never a crash; URLs, variables, comments.
# -----------------------------------------------------------------------------

@test "a template that cannot be read names its file and does not stop the others (SENTINEL)" {
  secret a-secret.yaml <<'YAML'
  PASSWORD: {{ "SENTINEL-a" """"|) }}
YAML
  secret b-secret.yaml <<'YAML'
  PASSWORD: SENTINEL-b
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"cannot be read: ./a-secret.yaml: "* ]]
  [[ "${output}" == *"./b-secret.yaml:4: (value hidden)"* ]]
  [[ "${output}" != *"Traceback"* ]]
  [[ "${output}" != *"SENTINEL"* ]]
  [[ "${output}" != *"the reader failed"* ]]
}

@test "3000 nested brackets: nested too deeply, no traceback" {
  open="$(printf '%3000s' '' | tr ' ' '(')"
  close="$(printf '%3000s' '' | tr ' ' ')')"
  printf 'kind: Secret\nstringData:\n  PASSWORD: {{ %s.Values.p%s }}\n' "${open}" "${close}" >secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"cannot be read: ./secret.yaml: nested too deeply"* ]]
  [[ "${output}" != *"Traceback"* ]]
}

@test "5000 open expressions in one line end quickly" {
  open="$(printf '%5000s' '' | sed 's/ /{{ (/g')"
  printf 'kind: Secret\nstringData:\n  PASSWORD: %s\n' "${open}" >secret.yaml
  run timeout 4 bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *"Traceback"* ]]
}

@test "an expression in the password place of a URL, or in a secret query parameter, is a value; user and host are free" {
  secret secret.yaml <<'YAML'
  DATABASE_URL: postgres://{{ .Values.u }}:{{ .Values.p | default "SENTINEL-a" }}@{{ .Values.h }}/db
  URL2: {{ printf "postgres://app:%s@%s/db" "SENTINEL-b" .Values.h | quote }}
  URL3: postgres://{{ .Values.h }}/db?user=a&password={{ .Values.p | default "SENTINEL-c" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6
  [[ "${output}" != *"SENTINEL"* ]]
  secret secret.yaml <<'YAML'
  DATABASE_URL: postgres://{{ .Values.u | default "app" }}:{{ .Values.p }}@{{ .Values.h | default "localhost" }}/db
  URL2: {{ printf "postgres://%s:%s@%s/db" "app" .Values.p "db" | quote }}
  URL3: postgres://{{ .Values.h }}/db?user={{ .Values.u | default "app" }}&password={{ .Values.p }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a password with a slash, a hash or a question mark in a URL is found by the @ behind it" {
  secret secret.yaml <<'YAML'
  A: postgresql://app:Sxc/SENTINEL-a@{{ .Values.h }}/db
  B: postgresql://app:Sxc#SENTINEL-b@{{ .Values.h }}/db
  C: postgresql://app:Sxc?SENTINEL-c@{{ .Values.h }}/db
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6
  secret secret.yaml <<'YAML'
  A: https://{{ .Values.h }}:8443/u/@me
  B: https://{{ .Values.h }}:{{ .Values.port }}/u/@me
  C: https://{{ .Values.h }}/cb?mail=ops@example.test
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a field of a variable: the dict behind it counts only under a password key; certificate names are no values" {
  secret secret.yaml <<'YAML'
  {{- $auth := .Values.auth | default (dict "password" "SENTINEL-a") }}
  PASSWORD: {{ $auth.password }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 5
  secret secret.yaml <<'YAML'
  {{- $auth := .Values.auth | default (dict "username" "app") }}
  {{- $ca := genCA "made-up-ca" 365 }}
  {{- $cert := genSignedCert (printf "%s.svc" .Release.Name) nil (list "x.example.test") 365 $ca }}
  PASSWORD: {{ $auth.password }}
  TLS_PRIVATE_KEY: {{ $cert.Key | quote }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "variables are read for the whole file, across ---" {
  printf '{{- $p := .Values.p | default "SENTINEL-a" }}\n---\nkind: Secret\nstringData:\n  PASSWORD: {{ $p }}\n' >a-secret.yaml
  printf '{{- $p := required "set it" .Values.p }}\n---\nkind: Secret\nstringData:\n  PASSWORD: {{ $p }}\n' >b-secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./a-secret.yaml:5: (value hidden)"* ]]
  [[ "${output}" != *"b-secret.yaml:"*"(value hidden)"* ]]
}

@test "PASSPHRASE is a secret word" {
  secret secret.yaml <<'YAML'
  GPG_PASSPHRASE: x-{{ .Values.p }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  secret secret.yaml <<'YAML'
  GPG_PASSPHRASE: {{ .Values.p | quote }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "include: the dict keys value, default and defaultValue are judged; a plain string in a list is free" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ include "x.lookup" (dict "secret" "db" "key" "password" "defaultValue" "SENTINEL-a" "context" $) }}
  TOKEN: {{ include "x.lookup" (dict "secret" "db" "default" "SENTINEL-b") }}
  KEY: {{ include "x.lookup" (dict "secret" "db" "value" "SENTINEL-c") }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6
  secret secret.yaml <<'YAML'
  PASSWORD: {{ include "x.lookup" (dict "secret" (include "x.fullname" .) "key" "password" "defaultValue" .Values.auth.password "context" $) }}
  TOKEN: {{ include "x.lookup" (dict "secret" "db" "defaultValue" "") }}
  KEY: {{ include "chart.secretValue" (list . "db-password") }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a JDBC URL is a URL" {
  secret secret.yaml <<'YAML'
  JDBC_URL: jdbc:postgresql://{{ .Values.h }}/db?user=app&password=SENTINEL-a
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  secret secret.yaml <<'YAML'
  JDBC_URL: jdbc:postgresql://{{ .Values.h }}/db?user=app&password={{ .Values.p }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "bytes with a NUL in them are not text: cannot be read, never no secret files" {
  printf 'k\0i\0n\0d\0' >app.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"cannot be read: ./app.yaml"* ]]
  [[ "${output}" != *"No secret files found"* ]]
}

@test "a comment is read up to its end: a quote inside opens nothing; what follows it is judged" {
  secret secret.yaml <<'YAML'
  {{- /* The backend's password */}}
  PASSWORD: {{ .Values.p }} {{/* don't log */}}
  TOKEN: {{ .Values.t }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  PASSWORD: {{/* don't log */}}SENTINEL-a
  {{- /* The backend's password */}}
  TOKEN: SENTINEL-b
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 6
}

@test "a name or a path built in brackets is no value" {
  secret secret.yaml <<'YAML'
  PASSWORD: {{ index (lookup "v1" "Secret" .Release.Namespace (printf "%s-db" .Release.Name)).data "password" }}
  TOKEN: {{ .Files.Get (printf "keys/%s.key" .Values.env) | b64enc }}
  KEY: {{ include (printf "%s.password" .Chart.Name) . }}
  PWD: {{ if eq .Values.mode (printf "%s-x" .Release.Name) }}{{ .Values.p }}{{ end }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  PASSWORD: {{ index (lookup "v1" "Secret" .Release.Namespace (printf "%s-db" .Release.Name)).data "password" | default "SENTINEL-a" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

@test "the Go MySQL form user:pass@tcp(host)/db is a URL without a scheme" {
  secret secret.yaml <<'YAML'
  DSN: "{{ .Values.u }}:{{ .Values.p }}@tcp({{ .Values.h }}:3306)/app"
  DSN2: {{ printf "%s:%s@tcp(%s:3306)/app" .Values.u .Values.p .Values.h | quote }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  DSN: "{{ .Values.u }}:SENTINEL-a@tcp({{ .Values.h }}:3306)/app"
  DSN2: {{ printf "app:SENTINEL-b@unix(%s)/app" .Values.h | quote }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5
}

@test "an expression outside a Secret never makes a file unreadable; in a Secret it does" {
  mkdir -p .github/workflows
  cat >.github/workflows/secret-scan.yml <<'YAML'
name: scan
concurrency:
  group: ${{ github.head_ref || github.ref }}
YAML
  cat >secret-reader.yaml <<'YAML'
{{- $a := .Values.a || .Values.b }}
kind: ConfigMap
data:
  a: {{ .Values.a || .Values.b }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret app.yaml <<'YAML'
  NAME: {{ .Values.a || .Values.b }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"cannot be read: ./app.yaml: an empty command in a pipe"* ]]
  [[ "${output}" != *"cannot be read: ./secret-reader.yaml"* ]]
  secret app.yaml <<'YAML'
  {{- $a := .Values.a || .Values.b }}
  NAME: {{ .Values.n }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"cannot be read: ./app.yaml: an empty command in a pipe"* ]]
}

@test "the field of a variable is judged by the keys of its dict, its set and its certificate" {
  secret secret.yaml <<'YAML'
  {{- $auth := dict "username" "app" "password" .Values.p }}
  {{- $conf := deepCopy .Values.db }}
  {{- $_ := set $conf "host" "db" }}
  {{- $more := set $conf "port" "5432" }}
  {{- $ca := genCAWithKey "shop-ca" 365 .Values.k }}
  {{- $self := genSelfSignedCertWithKey "shop.example.test" nil (list "a.example.test") 365 .Values.k }}
  {{- $cert := genSignedCertWithKey "shop.example.test" nil nil 365 $ca .Values.k }}
  PASSWORD: {{ $auth.password }}
  DB_PASSWORD: {{ $conf.password }}
  MORE_PASSWORD: {{ $more.password }}
  CA_KEY: {{ $ca.Key }}
  SELF_KEY: {{ $self.Key }}
  CERT_KEY: {{ $cert.Key }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $auth := dict "username" "app" "password" "SENTINEL-a" }}
  {{- $conf := deepCopy .Values.db }}
  {{- $_ := set $conf "password" "SENTINEL-b" }}
  {{- $ca := genCAWithKey "shop-ca" 365 "SENTINEL-c" }}
  PASSWORD: {{ $auth.password }}
  DB_PASSWORD: {{ $conf.password }}
  CA_KEY: {{ $ca.Key }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 8 9 10
}

@test "a literal anywhere below a dict key that is not judged is a name" {
  secret secret.yaml <<'YAML'
  {{- $name := printf "%s-db" .Release.Name }}
  PASSWORD: {{ include "x.lookup" (dict "secret" (printf "%s-db" .Release.Name) "key" "password" "context" $) }}
  TOKEN: {{ include "x.lookup" (dict "secret" $name "key" "token") }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  PASSWORD: {{ include "x.lookup" (dict "secret" "db" "defaultValue" (printf "%s-SENTINEL-a" .Release.Name)) }}
  TOKEN: {{ include "x.lookup" (dict "auth" (dict "name" "db" "password" "SENTINEL-b")) }}
  KEY: {{ include "x.lookup" (dict "url" (printf "postgres://app:%s@db/app" "SENTINEL-c")) }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6
}

@test "in a URL under a secret key only the password and secret parameters are judged" {
  secret secret.yaml <<'YAML'
  DATABASE_DSN: postgres://{{ .Values.u | default "app" }}:{{ .Values.p }}@{{ .Values.h | default "db" }}:{{ .Values.port | default "5432" }}/{{ .Values.n | default "app" }}
  OTHER_DSN: {{ printf "postgres://%s:%s@%s/db" (default "app" .Values.u) .Values.p .Values.h }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  DATABASE_DSN: postgres://{{ .Values.u | default "app" }}:{{ .Values.p | default "SENTINEL-a" }}@{{ .Values.h }}/db
  OTHER_DSN: {{ printf "postgres://%s:%s@%s/db" .Values.u (default "SENTINEL-b" .Values.p) .Values.h }}
  API_KEY: https://{{ .Values.h }}/hook/{{ .Values.k | default "SENTINEL-c" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6
}

@test "a SQL Server URL: ;name=value is read like a query parameter" {
  secret secret.yaml <<'YAML'
  DB_DSN: jdbc:sqlserver://{{ .Values.h }}:1433;user=app;password=SENTINEL-a
  SPRING_DATASOURCE_URL: jdbc:sqlserver://{{ .Values.h }};user=app;password=#SENTINEL-b
  URL: jdbc:sqlserver://{{ .Values.h }}:1433;password={{ .Values.p | default "SENTINEL-c" }}
  OTHER_URL: postgres://app:123;SENTINEL-d@{{ .Values.h }}/db?sslmode=require
  MORE_URL: postgres://{{ .Values.h }}/db?a=b;c=d&password=SENTINEL-e
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 4 5 6 7 8
  secret secret.yaml <<'YAML'
  DB_DSN: jdbc:sqlserver://{{ .Values.h }}:1433;databaseName=shop;user={{ .Values.u }};password={{ .Values.p }};
  SPRING_DATASOURCE_URL: jdbc:sqlserver://db:1433;user=a@b;password={{ .Values.p }};encrypt=true
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

# --- the shared library: usage, exit codes, temp files, the error reporter ---------------------------------

@test "-h and --help print the usage and exit 0 without scanning" {
  secret secret.yaml <<'YAML'
  PASSWORD: SENTINEL-real-value
YAML
  for h in -h --help; do
    run --separate-stderr bash "${SCRIPT}" "${h}"
    [ "${status}" -eq 0 ]
    [[ "${output}" == "usage: check-secrets.sh"* ]]
    [[ "${output}" != *"Checking"* && "${output}" != *"FAILED"* ]]
    [ -z "${stderr}" ]
  done
}

@test "an unknown option or a stray word exits 2 with the usage on stderr, and scans nothing" {
  secret secret.yaml <<'YAML'
  PASSWORD: SENTINEL-real-value
YAML
  for a in --nope stray ""; do
    run --separate-stderr bash "${SCRIPT}" "${a}"
    [ "${status}" -eq 2 ]
    [ -z "${output}" ]
    [[ "${stderr}" == "usage: check-secrets.sh"* ]]
  done
}

@test "the temp files are gone after a pass, a finding and a skipped run" {
  mkdir -p "${BATS_TEST_TMPDIR}/tmp"
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ -z "$(ls -A "${TMPDIR}")" ]
  secret secret.yaml <<'YAML'
  PASSWORD: REPLACE_WITH_PASSWORD
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ -z "$(ls -A "${TMPDIR}")" ]
  secret secret.yaml <<'YAML'
  PASSWORD: SENTINEL-real-value
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "a failure nobody expected is named by the library's error reporter, and no pass line follows" {
  mkdir -p "${BATS_TEST_TMPDIR}/mkbin"
  printf '#!/bin/sh\nexit 4\n' >"${BATS_TEST_TMPDIR}/mkbin/mktemp"
  chmod +x "${BATS_TEST_TMPDIR}/mkbin/mktemp"
  PATH="${BATS_TEST_TMPDIR}/mkbin:${PATH}" LIB_TS=0 NO_COLOR=1 run bash "${SCRIPT}"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"failed at check-secrets:"*"(exit 4)"* ]]
  [[ "${output}" != *"✅"* ]]
}

@test "a reader that fails ends with exit 1 and no pass line" {
  secret secret.yaml <<'YAML'
  PASSWORD: REPLACE_WITH_PASSWORD
YAML
  mkdir -p "${BATS_TEST_TMPDIR}/pybin"
  printf '#!/bin/sh\nexit 5\n' >"${BATS_TEST_TMPDIR}/pybin/python3"
  chmod +x "${BATS_TEST_TMPDIR}/pybin/python3"
  PATH="${BATS_TEST_TMPDIR}/pybin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::check-secrets: the reader failed (exit 5)"* ]]
  [[ "${output}" != *"✅"* ]]
}

@test "a password inside an expression that is a part of a URL is found" {
  secret secret.yaml <<'YAML'
  {{- $conn := printf "%s:%s@%s" .Values.u (.Values.p | default "SENTINEL-a") .Values.h }}
  DATABASE_DSN: postgres://{{ $conn }}/db
  DATABASE_URL: postgres://{{ $conn }}/db
  OTHER_DSN: postgres://{{ .Values.conn | default "app:SENTINEL-b@db/app" }}
  OTHER_URL: {{ printf "postgres://%s/db" (.Values.conn | default "app:SENTINEL-c@db") }}
  MORE_URL: postgres://{{ .Values.h }}/db?{{ .Values.opts | default "password=SENTINEL-d" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 5 6 7 8 9
  secret secret.yaml <<'YAML'
  {{- $conn := printf "%s:%s@%s" (default "app" .Values.u) .Values.p (default "db:5432" .Values.h) }}
  {{- $host := .Values.h | default "localhost" }}
  DATABASE_DSN: postgres://{{ $conn }}/db?{{ .Values.opts | default "sslmode=require" }}
  DATABASE_URL: postgres://{{ .Values.u }}:{{ .Values.p }}@{{ $host }}:5432/{{ .Values.n | default "app" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a dict key that is the field in use is judged, a key beside it is not" {
  secret secret.yaml <<'YAML'
  {{- $auth := dict "username" "app" "apiKey" "SENTINEL-a" }}
  API_KEY: {{ $auth.apiKey }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits 5
  secret secret.yaml <<'YAML'
  {{- $auth := dict "username" "app" "apiKey" .Values.k }}
  {{- $names := dict "secretName" "db" }}
  {{- $built := dict (printf "%s-key" .Release.Name) .Values.k "apiKey" .Values.k }}
  API_KEY: {{ $auth.apiKey }}
  BUILT_KEY: {{ $built.apiKey }}
  PASSWORD: {{ include "x.lookup" (dict "secret" $names.secretName "key" "password") }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

# A URL with a password reaches a key through a template variable.
url_refused() { # LINE: the check fails on that line of ./secret.yaml and prints no part of the value
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  only_hits "$1"
  [[ "${output}" != *SENTINEL* ]]
}

@test "a variable that holds a URL with a password is refused under a key that names no secret" {
  secret secret.yaml <<'YAML'
  {{- $u := "postgresql://app:SENTINEL-p@db:5432/app" }}
  DATABASE_URL: {{ $u }}
YAML
  url_refused 5
}

@test "a URL variable is refused through quote, b64enc, printf and quotes around it" {
  for use in '{{ $u | quote }}' '{{ $u | b64enc }}' '{{ quote $u }}' '{{ printf "%s" $u }}' "'{{ \$u }}'"; do
    secret secret.yaml <<YAML
  {{- \$u := "postgresql://app:SENTINEL-p@db:5432/app" }}
  DATABASE_URL: ${use}
YAML
    url_refused 5
  done
}

@test "a URL variable is refused when it has a second assignment or one branch of an if" {
  secret secret.yaml <<'YAML'
  {{- $u := "" }}
  {{- $u = "postgresql://app:SENTINEL-p@db:5432/app" }}
  DATABASE_URL: {{ $u }}
YAML
  url_refused 6
  secret secret.yaml <<'YAML'
  {{- $u := .Values.url }}
  {{- if not $u }}
  {{- $u = "postgresql://app:SENTINEL-p@db:5432/app" }}
  {{- end }}
  DATABASE_URL: {{ $u }}
YAML
  url_refused 8
}

@test "a URL variable is refused as the default of a value and as a copy" {
  secret secret.yaml <<'YAML'
  {{- $u := .Values.url | default "postgresql://app:SENTINEL-p@db:5432/app" }}
  DATABASE_URL: {{ $u }}
YAML
  url_refused 5
  secret secret.yaml <<'YAML'
  {{- $u := "postgresql://app:SENTINEL-p@db:5432/app" }}
  DATABASE_URL: {{ .Values.url | default $u }}
YAML
  url_refused 5
  secret secret.yaml <<'YAML'
  {{- $u := "postgresql://app:SENTINEL-p@db:5432/app" }}
  {{- $w := $u }}
  DATABASE_URL: {{ $w }}
YAML
  url_refused 6
}

@test "a URL variable without a password passes, user information without a colon only under a secret key" {
  secret secret.yaml <<'YAML'
  {{- $a := "postgresql://db:5432/app" }}
  {{- $b := "postgresql://app@db:5432/app" }}
  {{- $c := "ssh://SENTINEL-t@git.example.test/x" }}
  {{- $d := printf "postgresql://%s:%s@db:5432/app" .Values.user .Values.password }}
  A: {{ $a }}
  B: {{ $b }}
  C: {{ $c }}
  D: {{ $d }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $c := "ssh://SENTINEL-t@git.example.test/x" }}
  GIT_TOKEN: {{ $c }}
YAML
  url_refused 5
}

@test "the name of an entry in a variable is refused under a secret key, the same name in place passes" {
  secret secret.yaml <<'YAML'
  {{- $secret := lookup "v1" "Secret" .Release.Namespace "x" }}
  {{- $key := "password" }}
  password: {{ index $secret.data $key }}
YAML
  url_refused 6
  secret secret.yaml <<'YAML'
  {{- $secret := lookup "v1" "Secret" .Release.Namespace "x" }}
  password: {{ index $secret.data "password" }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a variable that is the value, a default of dig and a dict of literals stay refused" {
  secret secret.yaml <<'YAML'
  {{- $pw := "SENTINEL-a" }}
  password: {{ $pw }}
YAML
  url_refused 5
  secret secret.yaml <<'YAML'
  {{- $secret := lookup "v1" "Secret" .Release.Namespace "x" }}
  {{- $key := "password" }}
  password: {{ dig "data" $key "SENTINEL-a" $secret }}
YAML
  url_refused 6
  secret secret.yaml <<'YAML'
  {{- $secret := lookup "v1" "Secret" .Release.Namespace "x" }}
  {{- $key := "password" }}
  {{- $pw := "SENTINEL-a" }}
  password: {{ dig "data" $key $pw $secret }}
YAML
  url_refused 7
  secret secret.yaml <<'YAML'
  {{- $d := dict "a" "SENTINEL-a" }}
  {{- $k := "a" }}
  password: {{ index $d $k }}
YAML
  url_refused 6
}

@test "a format string in a variable holds no value; a password in it or a literal argument is refused" {
  secret secret.yaml <<'YAML'
  {{- $fmt := "postgresql://%s:%s@%s:5432/%s" }}
  A: {{ printf $fmt .Values.user .Values.password .Values.host .Values.name }}
  B: {{ printf $fmt .Values.user .Values.password .Values.host .Values.name | quote }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $fmt := "postgresql://app:SENTINEL-p@%s:5432/app" }}
  A: {{ printf $fmt .Values.host }}
YAML
  url_refused 5
  secret secret.yaml <<'YAML'
  {{- $fmt := "postgresql://%s:%s@db/app" }}
  A: {{ printf $fmt "app" "SENTINEL-p" }}
YAML
  url_refused 5
  secret secret.yaml <<'YAML'
  {{- $fmt := "postgresql://%s:%s@db/app" }}
  {{- $pw := "SENTINEL-p" }}
  DATABASE_PASSWORD: {{ printf $fmt "app" $pw }}
YAML
  url_refused 6
}

@test "a text for tpl in a variable: a password that is one action passes, a fixed one is refused" {
  secret secret.yaml <<'YAML'
  {{- $t := "postgresql://{{ .Values.u }}:{{ .Values.p }}@db/app" }}
  A: {{ tpl $t . }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $t := "postgresql://{{ .Values.u }}:SENTINEL-p@db/app" }}
  A: {{ tpl $t . }}
YAML
  url_refused 5
  secret secret.yaml <<'YAML'
  {{- $t := "postgresql://app:{{ \"SENTINEL-p\" }}@db/app" }}
  A: {{ tpl $t . }}
YAML
  url_refused 5
}

@test "a format that is not one plain string: the other arguments of printf are judged" {
  secret secret.yaml <<'YAML'
  {{- $fmt := .Values.fmt }}
  password: {{ printf $fmt "SENTINEL-p" }}
YAML
  url_refused 5
  secret secret.yaml <<'YAML'
  {{- $fmt := .Values.fmt }}
  password: {{ printf $fmt .Values.password }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a text for tpl: each action in the password place is judged, a long chart value passes (time limit)" {
  secret secret.yaml <<'YAML'
  {{- $t := "postgresql://app:{{ .Values.postgresql.auth.password | trunc 32 }}@db/app" }}
  A: {{ tpl $t . }}
  {{- $r := `postgresql://app:{{ required "set a password" .Values.p }}@db/app` }}
  B: {{ tpl $r . }}
YAML
  run timeout 10 bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $t := `postgresql://app:{{ .Values.p | default "SENTINEL-p" }}@db/app` }}
  A: {{ tpl $t . }}
YAML
  run timeout 10 bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *SENTINEL* ]]
  only_hits 5
}

@test "a variable made from itself, and two formats that name each other, can be read" {
  secret secret.yaml <<'YAML'
  {{- $host := .Values.host }}
  {{- $host = printf $host .Release.Namespace }}
  A: {{ $host }}
  {{- $f := .Values.f }}
  {{- $g := printf $f }}
  {{- $f = printf $g }}
  B: {{ printf $f }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"cannot be read"* ]]
}

@test "a literal argument is refused when the format variable is filled by its own printf" {
  secret secret.yaml <<'YAML'
  {{- $pw := .Values.format }}
  {{- $pw = printf $pw "SENTINEL-p" }}
  password: {{ $pw }}
YAML
  url_refused 6
  secret secret.yaml <<'YAML'
  {{- $url := "postgresql://%s:%s@db/app" }}
  {{- $url = printf $url "app" "SENTINEL-p" }}
  DATABASE_URL: {{ $url }}
YAML
  url_refused 6
}

@test "a format that is a default: a literal password is refused, whatever the key is called" {
  for key in DATABASE_URL DATABASE_PASSWORD; do
    secret secret.yaml <<YAML
  {{- \$fmt := .Values.fmt | default "postgresql://%s:%s@db/app" }}
  ${key}: {{ printf \$fmt .Values.user "SENTINEL-p" }}
YAML
    url_refused 5
  done
  secret secret.yaml <<'YAML'
  {{- $fmt := .Values.fmt | default "postgresql://%s:SENTINEL-%s@db/app" }}
  DATABASE_URL: {{ printf $fmt .Values.user .Values.password }}
YAML
  url_refused 5
}

@test "a literal password is refused when a variable is made into its own URL" {
  secret secret.yaml <<'YAML'
  {{- $p := "SENTINEL-p" }}
  {{- $p = printf "postgresql://app:%s@db/app" $p }}
  DATABASE_URL: {{ $p }}
YAML
  url_refused 6
}

@test "a literal in escaped quotes in a text for tpl is refused" {
  for action in '\"SENTINEL-p\"' '.Values.p | default \"SENTINEL-p\"'; do
    secret secret.yaml <<YAML
  {{- \$t := "postgresql://app:{{ ${action} }}@db/app" }}
  A: {{ tpl \$t . }}
YAML
    url_refused 5
  done
}

@test "URL formats filled with chart values pass, and a message in escaped quotes in a text for tpl" {
  secret secret.yaml <<'YAML'
  {{- $fmt := ternary "rediss://:%s@%s:6379" "redis://:%s@%s:6379" .Values.tls }}
  REDIS_URL: {{ printf $fmt .Values.password .Values.host }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $fmt := .Values.fmt | default "postgresql://%s:%s@db/app" }}
  DATABASE_URL: {{ printf $fmt "app" .Values.password }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $url := "postgresql://%s:%s@db/app" }}
  {{- $url = printf $url .Values.user .Values.password }}
  DATABASE_URL: {{ $url }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  secret secret.yaml <<'YAML'
  {{- $t := "postgresql://app:{{ required \"set a password\" .Values.p }}@db/app" }}
  DATABASE_URL: {{ tpl $t . }}
YAML
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a variable that wraps its own chart value passes, an earlier literal in it is refused" {
  for value in '.Values.password' '"SENTINEL-p"' '.Values.password | default "SENTINEL-p"'; do
    secret secret.yaml <<YAML
  {{- \$auth := ${value} }}
  {{- \$auth = printf "default:%s@" \$auth }}
  REDIS_URL: redis://{{ \$auth }}{{ .Values.redis.host }}:6379
YAML
    if [[ "${value}" == *SENTINEL* ]]; then
      url_refused 6
    else
      run bash "${SCRIPT}"
      [ "${status}" -eq 0 ]
    fi
    secret secret.yaml <<YAML
  {{- \$c := ${value} }}
  {{- \$c = printf "postgresql://app:%s@db/app" \$c }}
  MONGODB_URI: {{ \$c }}
YAML
    if [[ "${value}" == *SENTINEL* ]]; then
      url_refused 6
    else
      run bash "${SCRIPT}"
      [ "${status}" -eq 0 ]
    fi
  done
}

@test "a variable extended many times is read in time" {
  {
    echo '  {{- $c := .Values.password }}'
    for _ in {1..40}; do echo '  {{- $c = printf "%s%s" $c .Values.x }}'; done
    echo '  {{- $c = printf "postgresql://app:%s@db/app" $c }}'
    echo '  MONGODB_URI: {{ $c }}'
  } | secret secret.yaml
  run timeout 10 bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a token in the path of a format in a variable is refused under a key that names a secret" {
  local url='"https://hooks.example/T0/SENTINEL-t/%s"'
  for value in "${url}" ".Values.url | default ${url}" "ternary ${url} \"https://hooks.example/%s\" .Values.x"; do
    secret secret.yaml <<YAML
  {{- \$u := ${value} }}
  SLACK_TOKEN_URL: {{ printf \$u .Values.channel }}
YAML
    url_refused 5
  done
  secret secret.yaml <<YAML
  {{- \$v := ${url} }}
  {{- \$u := \$v }}
  SLACK_TOKEN_URL: {{ printf \$u .Values.channel }}
YAML
  url_refused 6
}

@test "a variable wrapped from itself in both branches of an if/else is refused, a name of its own passes" {
  for name in auth info; do
    secret secret.yaml <<YAML
  {{- \$auth := .Values.password }}
  {{- \$info := "" }}
  {{- if .Values.user }}
  {{- \$${name} = printf "%s:%s@" .Values.user \$auth }}
  {{- else }}
  {{- \$${name} = printf "default:%s@" \$auth }}
  {{- end }}
  REDIS_URL: redis://{{ \$${name} }}{{ .Values.host }}:6379
YAML
    if [ "${name}" = auth ]; then
      url_refused 11
    else
      run bash "${SCRIPT}"
      [ "${status}" -eq 0 ]
    fi
  done
}

# A web URL takes a token as its user name: with no password after it, the user name is judged like one.
user_token_refused() { # KEY, PRE (a variable line or empty), VALUE: refused, on line 4 or 5
  local line=4
  if [ -n "$2" ]; then line=$(($(grep -c "" <<<"$2") + 4)); fi
  {
    [ -z "$2" ] || printf '  %s\n' "$2"
    printf '  %s: %s\n' "$1" "$3"
  } | secret secret.yaml
  url_refused "${line}"
}

@test "a token as the user name of a web URL is refused in every form" {
  local t=SENTINEL-made-up-token h=git.example/org
  user_token_refused REPO_URL '' "https://${t}:@${h}/{{ .Values.repo }}"
  user_token_refused REPO_URL '' "https://${t}@${h}/{{ .Values.repo }}"
  user_token_refused REPO_URL '' "{{ \"https://${t}:@${h}/repo\" | quote }}"
  user_token_refused REPO_URL '' "{{ printf \"https://${t}:@${h}/%s\" .Values.repo }}"
  user_token_refused REPO_URL "{{- \$u := \"https://${t}:@${h}/%s\" }}" '{{ printf $u .Values.repo }}'
  user_token_refused REPO_URL "{{- \$u := \"https://${t}@${h}/repo\" }}" '{{ $u }}'
  user_token_refused REPO_URL '' "{{ printf \"https://%s:@${h}/repo\" \"${t}\" }}"
  user_token_refused REPO_URL '' "{{ printf \"https://%s@${h}/repo\" (.Values.t | default \"${t}\") }}"
  user_token_refused REPO_URL '' "'https://${t}: @${h}/{{ .Values.repo }}'"
}

@test "a token as the user name of a format under a key that names a secret is refused" {
  local t=SENTINEL-made-up-token
  user_token_refused GIT_TOKEN '' "{{ printf \"https://${t}:@git.example/%s\" .Values.repo }}"
  user_token_refused GIT_TOKEN "{{- \$u := \"https://${t}:@git.example/%s\" }}" '{{ printf $u .Values.repo }}'
}

@test "the other web schemes, any letter case, and a scheme from an expression are judged the same" {
  local t=SENTINEL-made-up-token scheme
  for scheme in http HTTPS git+https git+http jdbc:https '{{ .Values.scheme }}' 'http{{ if .Values.tls }}s{{ end }}'; do
    user_token_refused REPO_URL '' "${scheme}://${t}@git.example/{{ .Values.repo }}"
  done
  for scheme in http HTTPS git+https git+http jdbc:https; do
    user_token_refused REPO_URL '' "{{ printf \"${scheme}://${t}:@git.example/%s\" .Values.repo }}"
  done
  user_token_refused REPO_URL '' "{{ printf \"%s://${t}@git.example/%s\" .Values.scheme .Values.repo }}"
}

@test "a token that an expression brings with its own @ in a web URL is refused" {
  local t=SENTINEL-made-up-token
  user_token_refused REPO_URL '' "https://{{ .Values.auth | default \"${t}@git.example\" }}/repo"
  user_token_refused REPO_URL "{{- \$a := \"${t}:@\" }}" 'https://{{ $a }}git.example/repo'
  user_token_refused REPO_URL "{{- \$a := \"${t}@\" }}" 'https://{{ $a }}git.example/repo'
  user_token_refused REPO_URL '' "{{ printf \"https://%sgit.example/repo\" \"${t}@\" }}"
}

@test "a scheme with an expression is web only when it may become a web scheme" {
  local t=SENTINEL-made-up-token scheme
  for scheme in '{{ .Values.s }}' 'http{{ if .Values.tls }}s{{ end }}' \
    '{{ if .Values.tls }}https{{ else }}http{{ end }}' 'git+{{ .Values.p }}' '{{ .Values.a }}+{{ .Values.b }}'; do
    user_token_refused REPO_URL '' "${scheme}://${t}@git.example/{{ .Values.repo }}"
  done
  local -a lines=(
    'REDIS_URL: redis{{ if .Values.tls }}s{{ end }}://default@{{ .Values.host }}:6379'
    'REDIS_URL: {{ if .Values.tls }}rediss{{ else }}redis{{ end }}://default@{{ .Values.host }}:6379'
    'DATABASE_URL: postgresql+{{ .Values.driver }}://app@{{ .Values.host }}/app'
  )
  local l
  for l in "${lines[@]}"; do
    printf '  %s\n' "${l}" | secret secret.yaml
    run bash "${SCRIPT}"
    [ "${status}" -eq 0 ]
  done
}

@test "a token inside a printf or tpl that an expression holds in the authority is refused" {
  local t=SENTINEL-made-up-token
  user_token_refused REPO_URL '' "https://{{ printf \"%s%s\" \"${t}@\" .Values.host }}/repo"
  user_token_refused REPO_URL "{{- \$r := printf \"%s%s\" \"${t}@\" .Values.host }}" 'https://{{ $r }}/repo'
  user_token_refused REPO_URL '' "https://{{ tpl \"{{ .Values.a | default \\\"${t}@\\\" }}git.example\" . }}/repo"
}

@test "an @ in the user name of a URL that has a password passes" {
  local -a lines=(
    'REPO_URL: https://{{ .Values.user | default "ops@example.com" }}:{{ .Values.token }}@git.example/repo'
    'REPO_URL: {{ printf "https://%s:%s@%s/repo" (default "ops@example.com" .Values.user) .Values.token .Values.host }}'
  )
  local l
  for l in "${lines[@]}"; do
    printf '  %s\n' "${l}" | secret secret.yaml
    run bash "${SCRIPT}"
    [ "${status}" -eq 0 ]
  done
}

@test "a variable that is wrapped from itself with a web URL keeps its token refused" {
  local t=SENTINEL-made-up-token
  user_token_refused REPO_URL "{{- \$a := \"${t}@\" }}
  {{- \$a = printf \"https://%sgit.example/repo\" \$a }}" '{{ $a }}'
  user_token_refused REPO_URL "{{- \$a := \"user:${t}@\" }}
  {{- \$a = printf \"https://%sgit.example/repo\" \$a }}" '{{ $a }}'
}

@test "a variable that is wrapped from itself with another URL keeps its password refused" {
  user_token_refused REDIS_URL "{{- \$a := \"default:SENTINEL-made-up-pass@\" }}
  {{- \$a = printf \"redis://%sredis:6379\" \$a }}" '{{ $a }}'
}

@test "an @ from an expression in another scheme, a path or a query, and a scheme with an expression, pass" {
  local -a lines=(
    'REDIS_URL: redis{{ if .Values.tls }}s{{ end }}://default@{{ .Values.host }}:6379'
    'DATABASE_URL: postgresql+{{ .Values.driver }}://app@{{ .Values.host }}/app'
    'REPO_URL: https://git.example/{{ .Values.pkg | default "pkg@1.2" }}'
    'REPO_URL: https://git.example/x?to={{ .Values.to | default "ops@example.com" }}'
    'REPO_URL: {{ printf "https://%s@git.example/%s" "REPLACE_WITH_TOKEN" .Values.repo }}'
  )
  local l
  for l in "${lines[@]}"; do
    printf '  %s\n' "${l}" | secret secret.yaml
    run bash "${SCRIPT}"
    [ "${status}" -eq 0 ]
  done
  {
    printf '  {{- $a := "default@" }}\n'
    printf '  REDIS_URL: redis://{{ $a }}{{ .Values.host }}:6379\n'
  } | secret secret.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a web URL with a user name and a password, or another scheme with a user name only, passes" {
  local h=git.example/repo
  local -a forms=(
    "https://%s:@${h}" "https://%s@${h}" "https://x-access-token:%s@${h}" "https://oauth2:%s@${h}"
    "ssh://git@${h}" "postgresql://app@db/app" "redis://default@redis:6379"
  )
  local f
  for f in "${forms[@]}"; do
    secret secret.yaml <<YAML
  REPO_URL: {{ printf "${f}" .Values.token }}
YAML
    run bash "${SCRIPT}"
    [ "${status}" -eq 0 ]
    secret secret.yaml <<YAML
  {{- \$u := "${f}" }}
  REPO_URL: {{ printf \$u .Values.token }}
YAML
    run bash "${SCRIPT}"
    [ "${status}" -eq 0 ]
  done
}
