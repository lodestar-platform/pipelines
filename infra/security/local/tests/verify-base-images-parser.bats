#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# verify-base-images-parser.bats -- how infra/security/local/verify-base-images.sh reads a Dockerfile
# where BuildKit and a small parser could differ. What it cannot read for certain is a policy failure
# (exit 1) with file, line and reason; it never guesses. A stand-in cosign logs every call; offline.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016,SC2030,SC2031 # fixtures are single-quoted on purpose; exports are per test
bats_require_minimum_version 1.5.0

load ../../../../tests/scripts/lib/stubs

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)"/verify-base-images.sh
  stubs_init
  stub_nosleep
  export COSIGN="${STUB_BIN}/cosign"
  stub cosign
  cd "${BATS_TEST_TMPDIR}" || return 1
  D="sha256:$(printf 'a%.0s' {1..64})"
  G="gcr.io/distroless/static-debian13@${D}"
}

@test "a line that ends in two backslashes does not continue: the line after it is read, a FROM after it is refused" {
  printf 'FROM scratch\nRUN echo hi \\\\\nCOPY --from=%s /a /b\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
  printf 'FROM scratch\nRUN echo hi \\\\\nFROM %s\n' "${G}" >Dockerfile.y
  run bash "${SCRIPT}" Dockerfile.y
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.y:3: not read, so not checked: this FROM follows a line that ends in a backslash"* ]]
}

@test "an escape directive other than the backslash is refused, with the line number, also with --list" {
  printf '# escape=`\nFROM scratch\nRUN echo hi \\\nFROM %s\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:1: not read, so not checked: an escape directive"* ]]
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 1 ]
}

@test "an escape directive that names the backslash is read" {
  printf '# escape=\\\nFROM %s\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "a continued line is joined without a space: a digest split over two lines is one digest" {
  printf 'FROM gcr.io/distroless/static-debian13@sha256:%s\\\n%s\n' "$(printf 'a%.0s' {1..32})" "$(printf 'a%.0s' {1..32})" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "a continued line is joined without a space: a name split over two lines is one name, and it is not pinned" {
  printf 'FROM scratch\\\nevil/x:latest\n' >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:1: scratchevil/x:latest is not pinned by digest"* ]]
}

@test "the body of a heredoc is not read as instructions: it cannot make a later FROM look like a stage" {
  printf 'FROM %s AS base\nCOPY <<E /x\nFROM scratch AS node\nE\nFROM node\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:5: node is not pinned by digest"* ]]
}

@test "heredoc forms are skipped: <<E, <<-E with tabs, <<\"E\", several on one line, RUN, COPY and ADD" {
  {
    printf 'FROM %s\n' "${G}"
    printf 'RUN <<E\nFROM one\nE\n'
    printf 'COPY <<-EOT /x\n\tFROM two\n\tEOT\n'
    printf 'ADD <<"Q" /y\nFROM three\nQ\n'
    printf 'RUN cat <<A && cat <<B\nFROM four\nA\nFROM five\nB\n'
    printf 'COPY --from=%s /a /b\n' "${G}"
  } >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s\nDockerfile.x\t%s' "${G}" "${G}")" ]
}

@test "a heredoc that is not closed is refused, with the line of its instruction" {
  printf 'FROM %s\nRUN <<E\necho hi\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:2: not read, so not checked: <<E is read as a heredoc and no line E follows"* ]]
}

@test "a byte order mark before the first FROM is skipped" {
  printf '\xEF\xBB\xBFFROM %s\nFROM scratch\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "a form feed or a vertical tab in an instruction line is refused" {
  printf 'FROM scratch\nCOPY\f--from=evil/x:1 /a /b\n' >Dockerfile.ff
  printf 'FROM scratch\nCOPY\v--from=evil/x:1 /a /b\n' >Dockerfile.vt
  run bash "${SCRIPT}" Dockerfile.ff
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.ff:2: not read, so not checked: a control character"* ]]
  run bash "${SCRIPT}" Dockerfile.vt
  [ "${status}" -eq 1 ]
}

@test "the key of --mount is read in any letter case" {
  printf 'FROM scratch\nRUN --mount=type=bind,FROM=%s,target=/m true\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "a quote or a backslash in a flag name, in --from, from= or --platform is refused" {
  printf 'FROM scratch\nCOPY --fr"om"=evil/x:1 /a /b\n' >Dockerfile.name
  printf 'FROM scratch\nCOPY --from="evil/x:1" /a /b\n' >Dockerfile.from
  printf 'FROM scratch\nRUN --mount=type=bind,from=evil\\x,target=/m true\n' >Dockerfile.mount
  printf 'FROM --platform="linux/amd64" scratch\n' >Dockerfile.platform
  local f
  for f in name from mount platform; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:"*"not read, so not checked:"* ]]
  done
}

@test "ONBUILD with a FROM, --from or from= is refused" {
  printf 'FROM scratch\nONBUILD COPY --from=evil/x:1 /a /b\n' >Dockerfile.copy
  printf 'FROM scratch\nONBUILD ADD --from=evil/x:1 /a /b\n' >Dockerfile.add
  printf 'FROM scratch\nONBUILD RUN --mount=type=bind,from=evil/x:1,target=/m true\n' >Dockerfile.run
  printf 'FROM scratch\nONBUILD FROM evil/x:1\n' >Dockerfile.from
  local f
  for f in copy add run from; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:2: not read, so not checked: ONBUILD"* ]]
  done
}

@test "an ordinary ONBUILD line is not refused" {
  printf 'FROM scratch\nONBUILD RUN echo hi\nONBUILD COPY src /app\n' >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
}

@test "a long ordinary Dockerfile gives the right list" {
  {
    printf '# an ordinary comment\n\n'
    printf 'ARG PY=3.13\nARG TARGETARCH_NOTE=none\n'
    printf 'FROM --platform=$BUILDPLATFORM %s AS build\n' "${G}"
    printf 'ARG VERSION=1.0\n'
    printf 'run --mount=type=cache,target=/c \\\n  # a comment inside a continued line\n  echo one \\\n\n  && echo two\n'
    printf 'copy <<EOF /etc/conf\nFROM scratch AS build2\nEOF\n'
    printf 'from scratch as final\n'
    printf 'COPY --from=build /a /b\n'
    printf 'COPY --from=0 /a /b\n'
    printf 'COPY --from=%s \\\n  /src /dst\n' "${G}"
    printf 'FROM final AS last\nRUN <<-X\n\tFROM nosuch\n\tX\n'
  } >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s\nDockerfile.x\t%s' "${G}" "${G}")" ]
}

# Cases found by running real BuildKit: each file below uses the image G in BuildKit.

@test "Windows line ends: a continued COPY with CRLF is read" {
  printf 'FROM scratch AS b\r\nCOPY \\\r\n  --from=%s /a /b\r\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "a CR inside an instruction line is refused" {
  printf 'FROM scratch AS b\nCOPY\r--from=%s /a /b\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:2: not read, so not checked: a control character"* ]]
}

@test "a << in quotes, glued to a word or in JSON form is refused, not read as a heredoc" {
  printf 'FROM scratch AS b\nRUN echo "<<E"\nFROM %s\nRUN echo \\\nE\n' "${G}" >Dockerfile.quote
  printf 'FROM scratch AS b\nRUN echo a<<E\nFROM %s\nRUN echo \\\nE\n' "${G}" >Dockerfile.glued
  printf 'FROM scratch AS b\nRUN ["echo","<<E"]\nFROM %s\nRUN echo \\\nE\n' "${G}" >Dockerfile.json
  local f
  for f in quote glued json; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:2: not read, so not checked: << here is not read as a heredoc for certain"* ]]
  done
}

@test "an escape directive with a blank or a form feed before it is refused" {
  printf ' # escape=`\nFROM scratch AS b\nRUN echo hi \\\nFROM %s\n' "${G}" >Dockerfile.blank
  printf '#\fescape=`\nFROM scratch AS b\nRUN echo hi \\\nFROM %s\n' "${G}" >Dockerfile.ff
  local f
  for f in blank ff; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:1: not read, so not checked: an escape directive"* ]]
  done
}

@test "a flag with an open quote, and a second from key in one --mount, are refused" {
  printf 'FROM scratch AS b\nRUN --mount=type=bind,target="/a b",from=%s true\n' "${G}" >Dockerfile.mount
  printf 'FROM scratch AS b\nCOPY --exclude="a b" --fr"om"=%s /a /b\n' "${G}" >Dockerfile.copy
  printf 'FROM scratch AS b\nRUN --mount=type=bind,from=b,from=%s,target=/m true\n' "${G}" >Dockerfile.two
  local f
  for f in mount copy two; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:2: not read, so not checked:"* ]]
  done
}

@test "a line that does not start with a letter, a no-break space included, is refused" {
  printf 'FROM scratch\n\302\240FROM %s\nCOPY a /a\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:2: not read, so not checked: a line that starts with a non-ASCII byte"* ]]
}

@test "a syntax directive is an image: not pinned is refused, with the way out" {
  printf '# syntax=docker/dockerfile:1\nFROM %s\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:1: docker/dockerfile:1 is not pinned by digest"*"remove the line"* ]]
}

@test "a syntax directive that is pinned and on the unsigned list is accepted" {
  printf 'docker/dockerfile\tthe frontend image has no signature\n' >unsigned.tsv
  printf '# syntax=docker/dockerfile:1@%s\nFROM %s\n' "${D}" "${G}" >Dockerfile.x
  BASE_IMAGES_UNSIGNED="${PWD}/unsigned.tsv" run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"skipped"*"docker/dockerfile:1@${D}"* ]]
  stub_called "${G}"
}

@test "harmless files are read: Windows line ends with a heredoc, no final newline, two heredocs on one line" {
  printf 'FROM %s\r\nRUN <<A <<B\r\nFROM one\r\nA\r\nFROM two\r\nB\r\nCOPY --from=%s /a /b\r\n' "${G}" "${G}" >Dockerfile.crlf
  printf 'FROM %s' "${G}" >Dockerfile.nonl
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.crlf Dockerfile.nonl
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.crlf\t%s\nDockerfile.crlf\t%s\nDockerfile.nonl\t%s' "${G}" "${G}" "${G}")" ]
}

@test "harmless files are read: <<-\"EOF\" with tabs and a here-string" {
  {
    printf 'FROM %s\n' "${G}"
    printf 'RUN cat <<-"EOF"\n\tFROM one\n\tEOF\n'
    printf 'RUN cat <<<hi\n'
  } >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s' "${G}")" ]
}

@test "harmless files are read: a Latin-1 byte in a comment and in a LABEL, three trailing backslashes, ONBUILD RUN echo from=1" {
  {
    printf '# caf\351\nFROM %s\nLABEL a="caf\351"\n' "${G}"
    printf 'RUN echo hi \\\\\\\nRUN echo ok\n'
    printf 'ONBUILD RUN echo from=1\n'
  } >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s' "${G}")" ]
}

# Fix round 2: more ways to hide an image from the parser (each hides the image G from the script, not from BuildKit).

@test "arithmetic is no exemption: << in \$(( )) is a heredoc word, or refused" {
  printf 'FROM scratch AS b\nRUN echo $(( 1<<2 ))\nFROM scratch AS node\nRUN echo \\\n2\nFROM node\n' >Dockerfile.a
  printf 'FROM scratch AS b\nRUN echo $((4 <<1))\nFROM scratch AS node\nRUN echo \\\n1))\nFROM node\n' >Dockerfile.b
  printf 'FROM scratch AS b\nRUN echo '"'"'$(('"'"' <<1\nFROM scratch AS node\nRUN echo \\\n1\nFROM node\n' >Dockerfile.c
  local f
  for f in a b c; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
  done
  [[ "$(bash "${SCRIPT}" Dockerfile.b 2>&1)" == *"Dockerfile.b:2: not read, so not checked: << here"* ]]
}

@test "a line with a heredoc and an open quote, or a \${ that is not plain, is refused" {
  printf 'FROM scratch AS b\nRUN cat <<E # don'"'"'t\nFROM %s\nRUN echo \\\nE\n' "${G}" >Dockerfile.q
  printf 'FROM scratch AS b\nRUN echo ${x^^} <<E\nFROM %s\nRUN echo \\\nE\n' "${G}" >Dockerfile.up
  printf 'FROM scratch AS b\nRUN echo "${x:-"a <<E b"}"\nFROM %s\nRUN echo \\\nE\n' "${G}" >Dockerfile.nest
  local f
  for f in q up nest; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:2: not read, so not checked: a line with a heredoc and"* ]]
  done
}

@test "a plain \${NAME} on a heredoc line is read" {
  printf 'FROM %s\nRUN echo ${x} ${y_1} <<E\nFROM one\nE\n' "${G}" >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s' "${G}")" ]
}

@test "<<- alone opens no heredoc: the FROM after it is read" {
  printf 'FROM scratch AS b\nRUN cat <<-\nFROM %s\nRUN echo \\\n-\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "a no-break space after the # of a directive counts as a blank" {
  printf '#\302\240escape=`\nFROM scratch AS b\nRUN echo hi \\\nFROM %s\n' "${G}" >Dockerfile.esc
  printf '#\302\240syntax=%s\nFROM scratch\n' "${G}" >Dockerfile.syn
  run bash "${SCRIPT}" Dockerfile.esc
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.esc:1: not read, so not checked: an escape directive"* ]]
  run bash "${SCRIPT}" Dockerfile.syn
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "a non-ASCII byte in or at the start of a flag, or on a continuation line, is refused" {
  printf 'FROM scratch\nCOPY --chown=1:1\302\240--from=%s /a /b\n' "${G}" >Dockerfile.chown
  printf 'FROM scratch\nRUN --mount=type=cache,target=/c\302\240--mount=from=%s,target=/m true\n' "${G}" >Dockerfile.mount
  printf 'FROM scratch\nCOPY --link\240--from=%s /a /b\n' "${G}" >Dockerfile.link
  printf 'FROM scratch AS b\nRUN echo \\\n\302\240\nFROM scratch AS node\nFROM node\n' >Dockerfile.cont
  local f
  for f in chown mount link cont; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"not read, so not checked:"*"non-ASCII"* ]]
  done
}

@test "a flag with quotes inside quotes is refused" {
  printf 'FROM scratch\nRUN --mount=type=bind,target=/a"'"'"'"'"'"' b'"'"',from=%s true\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:2: not read, so not checked: a flag with an open quote"* ]]
}

@test "ordinary uses of << pass: a blank after it, in quotes, a shell form with [ ]" {
  printf 'FROM scratch\nRUN python3 -c "print(1 << 3)"\nRUN echo '"'"'cout << x'"'"' > a.cc\n' >Dockerfile.x
  printf 'FROM %s\nRUN [ -d /x ] && cat <<EOF > /y\nhi\nEOF\n' "${G}" >Dockerfile.y
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.y
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.y\t%s' "${G}")" ]
}

@test "a heredoc that writes SQL with FROM and a short name passes" {
  printf 'FROM %s\nCOPY <<EOF /x\nSELECT a\nFROM t\nEOF\n' "${G}" >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s' "${G}")" ]
}

@test "a heredoc word may be <<1 or <<E.txt: the whole word ends it" {
  printf 'FROM %s\nRUN cat <<1\nFROM one\n1\nRUN cat <<E.txt\nE\nFROM two\nE.txt\n' "${G}" >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s' "${G}")" ]
}

@test "the safety net: a base image line in a heredoc body or on a continuation line is refused with its line" {
  printf 'FROM scratch\nRUN cat <<E\nFROM %s\nE\n' "${G}" >Dockerfile.body
  printf 'FROM scratch\nRUN echo hi \\\n  from  %s\n' "${G}" >Dockerfile.cont
  printf 'FROM scratch\nRUN cat <<E\n\302\240COPY --FROM=%s /a /b\nE\n' "${G}" >Dockerfile.copy
  local f
  for f in body cont copy; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:3: not read, so not checked: this line looks like a base image inside a heredoc or a continued line"* ]]
  done
}

@test "the safety net leaves a continued flag and a short name alone" {
  printf 'FROM scratch AS b\nCOPY \\\n  --from=b /a /b\nRUN echo \\\n  FROM t\n' >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
}

@test "a tr that dies half way is a file that could not be read: exit 3" {
  mkdir "${BATS_TEST_TMPDIR}/trbin"
  printf '%s\n' '#!/usr/bin/env bash' 'printf "FROM scratch\n"' 'exit 1' >"${BATS_TEST_TMPDIR}/trbin/tr"
  chmod +x "${BATS_TEST_TMPDIR}/trbin/tr"
  printf 'FROM scratch\nFROM %s\n' "${G}" >Dockerfile.x
  PATH="${BATS_TEST_TMPDIR}/trbin:${PATH}" run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"Dockerfile.x: could not parse the Dockerfile"* ]]
}

@test "the file is read before it is parsed: no wait on a process substitution, whose status bash can lose" {
  run grep -nE '(^|[;&|[:space:]])wait([[:space:]]|$)' "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

@test "trailing newlines are kept: blank lines at the end, or no newline after the last line, read as the plain file" {
  local d
  for d in a b c; do mkdir "${d}"; done
  printf 'FROM %s\n' "${G}" >a/Dockerfile
  printf 'FROM %s\n\n\n' "${G}" >b/Dockerfile
  printf 'FROM %s' "${G}" >c/Dockerfile
  run --separate-stderr bash "${SCRIPT}" --list a/Dockerfile
  local want_status="${status}" want_out="${output//a\/Dockerfile/F}"
  [ "${want_status}" -eq 0 ]
  [[ "${output}" == *"${G}"* ]]
  [ "$(grep -c -F "${G}" <<<"${output}")" -eq 1 ]
  for d in b c; do
    run --separate-stderr bash "${SCRIPT}" --list "${d}/Dockerfile"
    [ "${status}" -eq "${want_status}" ]
    [ "${output//${d}\/Dockerfile/F}" == "${want_out}" ]
  done
}

# Fix round 3: measured with BuildKit v0.35.2. E is an image name (a distroless digest), S a stage name.

@test "outside quotes << or <<- before a blank, a tab or a quote is refused: BuildKit reads it as a heredoc" {
  local f=0 t
  for t in 'RUN cat << E' 'RUN cat <<- E' 'RUN cat << USER' 'RUN cat << CMD' 'RUN cat << "E"' 'RUN cat <<\tE' 'RUN cat 3<< E' 'COPY << E /x' 'RUN echo $(( 1 << 2 ))'; do
    f=$((f + 1))
    printf "FROM scratch AS b\n%b\nFROM scratch AS nosuchbase\nUSER\nCMD\nE\nFROM nosuchbase\n" "${t}" >"Dockerfile.${f}"
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:2: not read, so not checked: BuildKit versions read this differently: write <<EOF without a blank"* ]]
  done
}

@test "a here-string and << before a blank inside quotes are read" {
  printf 'FROM scratch AS b\nRUN cat <<< "hi"\nRUN cat <<<hi\nRUN echo "a << b" '"'"'c << d'"'"'\nCOPY --from=%s /a /b\n' "${G}" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  stub_called "${G}"
}

@test "after a backslash and a blank there is no heredoc: the line is refused" {
  local f=0 body
  for body in 'FROM \\\n  %s' 'FROM\f%s' 'COPY \\\n  --from=%s /a /b' 'COPY --fr"om"=%s /a /b' 'FROM $X'; do
    f=$((f + 1))
    printf 'ARG X=%s\nFROM scratch AS b\nRUN echo \\ <<E\n'"${body}"'\nRUN echo \\\nE\n' "${G}" "${G}" >"Dockerfile.${f}"
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:3: not read, so not checked: a line with a heredoc and a backslash before a blank"* ]]
  done
}

@test "the net sees a base image in a heredoc body: a backslash or backtick at the end, a quote, a variable, a flag" {
  local f=0 body
  for body in 'FROM \\\n  %s' 'FROM\f%s' 'COPY \\\n  --from=%s /a /b' 'COPY --fr"om"=%s /a /b' 'FROM $X' 'FROM scratch `' '  --from=b /a /b' 'RUN --mount=from=b,target=/m true'; do
    f=$((f + 1))
    printf 'ARG X=%s\nFROM scratch AS b\nRUN cat <<E\n'"${body}"'\nRUN echo \\\nE\n' "${G}" "${G}" >"Dockerfile.${f}"
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:4: not read, so not checked: this line looks like a base image"* ]]
  done
}

@test "non-ASCII bytes at the start of a word are refused in COPY, RUN, ADD and ONBUILD, anywhere in FROM and ARG" {
  printf 'FROM scratch AS b\nCOPY \240--from=%s /a /b\n' "${G}" >Dockerfile.a
  printf 'FROM scratch AS b\nCOPY \205--from=%s /a /b\n' "${G}" >Dockerfile.b
  printf 'FROM scratch AS b\nRUN \240--mount=from=%s,target=/m true\n' "${G}" >Dockerfile.c
  printf 'FROM scratch AS b\nONBUILD \302\240RUN <<E\nFROM scratch AS S\nE\nFROM S\n' >Dockerfile.d
  printf 'ARG \302\240TARGETARCH=x/evil:1\nFROM scratch AS b\n' >Dockerfile.e
  printf 'ARG X=1\302\240TARGETARCH=x/evil:1\nFROM scratch AS b\n' >Dockerfile.f
  printf 'FROM scratch AS b\nCOPY --chown=\303\240--from=%s /a /b\n' "${G}" >Dockerfile.g
  printf 'FROM scratch AS b\nFROM \302\240%s\n' "${G}" >Dockerfile.h
  local f
  for f in a b c d e f g h; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"not read, so not checked:"*"non-ASCII"* ]]
  done
}

@test "TARGETARCH= in an ARG counts only at the start of a word, anywhere else it is refused" {
  printf 'ARG X=1;TARGETARCH=x\nFROM scratch AS b\n' >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:1: not read, so not checked: TARGETARCH= in an ARG"* ]]
}

@test "a first word that is not an instruction, and a stage name outside [a-z][a-z0-9_.-]*, are refused" {
  printf 'FROM scratch AS b\nBUILD x\n' >Dockerfile.a
  printf 'FROM scratch AS example.invalid/evil:1\n' >Dockerfile.b
  printf 'FROM scratch AS 1x\n' >Dockerfile.c
  local f
  for f in a b c; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"not read, so not checked:"*"instruction"* || "${output}" == *"not read, so not checked: a stage name"* ]]
  done
}

@test "the net: a << that is not a heredoc here, and a later line that is its word, is refused" {
  printf 'FROM scratch AS b\nRUN echo "a << USER"\nUSER\nFROM scratch AS s\n' >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.x:3: not read, so not checked: line 2 has a << whose word <<USER"* ]]
}

@test "the net: a FROM after a line that ends in a backslash or a backtick that is not continued is refused" {
  printf 'FROM scratch AS b\nRUN echo a `\nFROM scratch AS s\n' >Dockerfile.tick
  printf 'FROM scratch AS b\nRUN echo a \\\302\240\nFROM scratch AS s\n' >Dockerfile.nbsp
  printf 'FROM scratch AS b\nRUN echo a \\\\\nFROM scratch AS s\n' >Dockerfile.two
  local f
  for f in tick nbsp two; do
    run bash "${SCRIPT}" "Dockerfile.${f}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"Dockerfile.${f}:3: not read, so not checked: this FROM follows a line that ends in a backslash or a backtick"* ]]
  done
}

@test "harmless: heredoc bodies with from x import y, FROM t WHERE, [a] and k=1" {
  {
    printf 'FROM %s\n' "${G}"
    printf 'RUN cat <<EOF > /x\n[a]\nk=1\nfrom x import y  # noqa: E402\nFROM t WHERE a::int = 1\nEOF\n'
  } >Dockerfile.x
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.x
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'Dockerfile.x\t%s' "${G}")" ]
}

@test "harmless: every instruction once, LABEL a=x\\ y, AS Builder with COPY --from=builder" {
  {
    printf 'FROM scratch AS Builder\nARG A=1\nENV B=2\nLABEL a=x\\ y\nWORKDIR /w\nUSER 1000\nEXPOSE 80\nVOLUME /v\n'
    printf 'SHELL ["/bin/sh","-c"]\nSTOPSIGNAL TERM\nHEALTHCHECK CMD true\nMAINTAINER me\nADD a /a\nCOPY a /a\nRUN true\n'
    printf 'ONBUILD RUN true\nCMD ["x"]\nENTRYPOINT ["x"]\nFROM scratch\nCOPY --from=builder /a /b\n'
  } >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  [ "${status}" -eq 0 ]
  run ! stub_called "cosign verify"
}

# The short list of accepted << forms, stage numbers and the nets. Measured with BuildKit v0.35.2: each "hidden" file
# makes BuildKit fetch example.invalid/evil:1 or nosuchbase-fx. Each text follows the line `FROM scratch AS b`.

# df_refused TEXT REASON: the file is refused with exit 1 and REASON. df_ok TEXT: it is accepted, and no image is found.
df() {
  printf 'FROM scratch AS b\n%b' "$1" >Dockerfile.x
  run bash "${SCRIPT}" Dockerfile.x
  echo "$1 -> ${status} ${output}"
}
df_refused() {
  df "$1"
  [ "${status}" -eq 1 ] && [[ "${output}" == *"$2"* ]]
}
df_ok() {
  df "$1"
  [ "${status}" -eq 0 ] && [[ "${output}" == *"0 verified, 0 skipped"* ]]
}

@test "ONBUILD: a flag or -- before the trigger word, and an unknown trigger word, are refused" {
  local r="Dockerfile.x:2: not read, so not checked: the word after ONBUILD is not an instruction"
  df_refused 'ONBUILD -- RUN <<USER\nFROM scratch AS nosuchbase-fx\nUSER\nFROM nosuchbase-fx\n' "${r}"
  df_refused 'ONBUILD -- COPY --from=example.invalid/evil:1 /a /b\nFROM b\n' "${r}"
  df_refused 'ONBUILD -- RUN --mount=from=example.invalid/evil:1,target=/m true\nFROM b\n' "${r}"
  df_refused 'ONBUILD --x RUN true\n' "${r}"
  df_refused 'ONBUILD BUILD x\n' "${r}"
}

@test "a heredoc word after an ONBUILD trigger that takes no heredoc, or after a JSON form, is refused" {
  local t
  for t in 'ONBUILD LABEL a=b <<E' 'ONBUILD ONBUILD RUN <<E' 'RUN ["true"] <<E' 'RUN -- ["true"] <<E' 'ONBUILD RUN [ ] <<E'; do
    df_refused "${t}"'\nFROM nosuchbase-fx\nLABEL b=\\\nE\n' "Dockerfile.x:2: not read, so not checked: << here"
  done
}

@test "digits are a stage number only in COPY --from; in FROM, ADD and --mount they are an image name" {
  df_refused 'FROM 1234\n' "Dockerfile.x:2: 1234 is not pinned by digest"
  df_refused 'RUN --mount=from=1234,target=/m true\n' "Dockerfile.x:2: 1234 is not pinned by digest"
  df_refused 'FROM scratch\nRUN --mount=from=0,target=/m true\n' "Dockerfile.x:3: 0 is not pinned by digest"
  df_refused 'ADD --from=0 /a /b\n' "Dockerfile.x:2: 0 is not pinned by digest"
  df_refused 'COPY --from=99999999999999999999 /a /b\n' "Dockerfile.x:2: 99999999999999999999 is not pinned by digest"
}

@test "COPY --from with a number: an existing stage is accepted, also 00 and 08, any other number is refused" {
  local r="not read, so not checked: no stage has the number"
  df_ok 'COPY a /a\nFROM scratch\nCOPY --from=0 /a /b\nCOPY --from=00 /a /b\n'
  df_refused 'COPY a /a\nFROM scratch\nCOPY --from=7 /a /b\n' "Dockerfile.x:4: ${r} 7"
  df_refused 'FROM scratch\nCOPY --from=2 /a /b\n' "${r} 2"
  df_refused 'COPY --from=08 /a /b\n' "${r} 08"
  df_ok 'FROM scratch\nFROM scratch\nFROM scratch\nFROM scratch\nFROM scratch\nFROM scratch\nFROM scratch\nFROM scratch\nCOPY --from=08 /a /b\n'
}

@test "four or more < in a row are refused" {
  local x op
  for op in '<<<<' '<<<<<' '<<<<<<'; do
    for x in 'F\\\nROM example.invalid/evil:1' 'FROM nosuchbase-fx' 'FROM --platform="$BUILDPLATFORM${X:+a b}" example.invalid/evil:1'; do
      df_refused "RUN cat ${op} <<E\n${x}\n"'LABEL b=\\\nE\n' "Dockerfile.x:2: not read, so not checked: four or more < in a row"
    done
  done
}

@test "a here-string and a heredoc on one line: the heredoc body is skipped" {
  df_ok 'RUN cat <<< <<E\nFROM nosuchbase-fx\nLABEL b=\\\nE\n'
}

@test "a \${ that is not plain is refused on every line with <<, also when no heredoc is accepted" {
  df_refused 'RUN echo "${x:-'"'\"'"'}" << \\USER\nFROM scratch AS nosuchbase-fx\nUSER\nFROM nosuchbase-fx\n' "Dockerfile.x:2: not read, so not checked: a line with a heredoc and a \${"
  df_refused 'RUN echo "${x:-1} << b"\n' "a line with a heredoc and a \${"
  df_refused 'RUN echo ${x:-1} <<< b\n' "a line with a heredoc and a \${"
  df_ok 'RUN echo ${x:-1}\n'
}

@test "an open quote and a backslash before a blank are refused on every line with <<" {
  df_refused "RUN cat <<< don't\n" "a line with a heredoc and an open quote"
  df_refused 'RUN cat <<< a\\ b\n' "a line with a heredoc and a backslash before a blank"
  df_refused 'RUN echo "a\\ b << c"\n' "a line with a heredoc and a backslash before a blank"
  df_ok "RUN echo 'a"'\\ b << c'"'\n"
  df_ok 'RUN echo "a\\"b << c"\n'
}

@test "a << glued to a word, or at the end of a line is refused" {
  local t
  for t in 'RUN echo <<E;' 'RUN echo <<<a<<E' 'RUN echo a <<' 'RUN echo "a"<<E' 'RUN echo "a <<"'; do
    df_refused "${t}"'\nE\n' "Dockerfile.x:2: not read, so not checked: << here"
  done
}

@test "harmless: a redirect or a command after the heredoc word, with a quoted \${NAME} or \$NAME" {
  df_ok 'RUN cat <<EOF >/x; echo "${HOME}"\nhi\nEOF\n'
  df_ok 'RUN cat <<EOF >"$HOME/x"\nhi\nEOF\n'
}

@test "<< EOF is refused once: its body gives no more errors" {
  df_refused 'RUN cat << EOF\nhello there\n[a]\nEOF\nRUN cat <<- "E"\nhello\n\tE\n' "Dockerfile.x:2: not read, so not checked: BuildKit versions read this differently"
  [ "$(grep -c '^::error::' <<<"${output}")" -eq 2 ]
}

@test "the net joins the lines of a heredoc body that end in a backslash, and tests every word after a quoted flag" {
  local r="this line looks like a base image"
  df_refused 'RUN cat <<E\nF\\\nROM example.invalid/evil:1\nE\n' "Dockerfile.x:4: not read, so not checked: ${r}"
  df_refused 'RUN cat <<E\nFR\\\n# c\n\nO\\\nM example.invalid/evil:1\nE\n' "Dockerfile.x:7: not read, so not checked: ${r}"
  df_refused 'RUN cat <<E\nFROM --platform="$BUILDPLATFORM${X:+a b}" example.invalid/evil:1\nE\n' "Dockerfile.x:3: not read, so not checked: ${r}"
  df_ok 'RUN cat <<E\necho a \\\n  b/c:1\nE\n'
}

@test "the net for a << that is no heredoc: backslashes are dropped, the word ends at a non-ASCII byte, any ONBUILD counts" {
  local r="line 2 has a << whose word <<USER"
  df_refused 'RUN echo "a << \\USER"\nUSER\n' "${r}"
  df_refused 'RUN echo "a << USER\0302\0240b"\nUSER\n' "${r}"
  df_refused 'ONBUILD LABEL a="b << USER"\nUSER\n' "${r}"
}

@test "an ARG whose name only ends in TARGETARCH is read; TARGETARCH itself, quoted too, is refused" {
  df_ok 'ARG DEFAULT_TARGETARCH=amd64\nARG X1TARGETARCH=amd64\n'
  df_refused 'ARG X=1,TARGETARCH=x\n' "TARGETARCH= in an ARG"
  df_refused 'ARG "TARGETARCH=x"\n' "an ARG may not set TARGETARCH"
  df_refused 'ARG TARGET"ARCH"=x\n' "an ARG may not set TARGETARCH"
}

@test "a backslash before a < outside quotes is refused: BuildKit then reads the rest as one word, not as a heredoc" {
  local t r="Dockerfile.x:2: not read, so not checked: a line with a heredoc and a backslash before a <"
  for t in 'RUN cat \\<<< <<E' 'COPY \\<<<\t<<E /x' 'ONBUILD RUN cat \\<<< <<E' 'RUN cat \\<<<< <<E' 'RUN echo \\<<E' 'RUN cat \\\\\\<<< <<E' 'RUN cat \\<\\\n<< <<E'; do
    df_refused "${t}"'\nFROM nosuchbase-fx\nLABEL b=\\\nE\n' "${r}"
  done
}

@test "a backslash before a < inside quotes is text" {
  df_ok 'RUN cat "\\<<<" <<E\nFROM nosuchbase-fx\nLABEL b=\\\nE\n'
  df_refused 'RUN grep "\\<word\\>" <<< "x"\nFROM example.invalid/evil:1\n' "Dockerfile.x:3: example.invalid/evil:1 is not pinned by digest"
}

@test "a line continued right before a << or a <<< leaves no backslash there" {
  df_ok 'RUN cat \\\n<<< <<E\nFROM nosuchbase-fx\nLABEL b=\\\nE\n'
  df_ok 'RUN cat <\\\n<E\nFROM nosuchbase-fx\nLABEL b=\\\nE\n'
}
