"""What CodeQL scans, and what a finding means (sast.py)."""

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from scan_repo import Repo

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "sast.py"
MAIN, HEAD = "a" * 40, "b" * 40
RULES = {
    "py/high": {"security-severity": "7.0"},
    "py/critical": {"security-severity": "9.8"},
    "py/medium": {"security-severity": "6.9"},
    "py/odd": {"security-severity": "much"},
    "py/plain": {},
}


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def finding(rule="py/high", mark="aaa:1", path="src/a.py", line=3, **more):
    place = {"artifactLocation": {"uri": path}, "region": {"startLine": line}}
    found = {
        "ruleId": rule,
        "message": {"text": "m"},
        "locations": [{"physicalLocation": place}],
        **more,
    }
    if mark:
        found["partialFingerprints"] = {"primaryLocationLineHash": mark}
    return found


def note(kind, *names, level="none"):
    """A diagnostic of CodeQL about each file, as its extractors report them."""
    return [
        {
            "descriptor": {"id": f"py/diagnostics/{kind}"},
            "level": level,
            "message": {"text": "m"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": name}}}],
        }
        for name in names
    ]


def ran(*notes):
    return [{"executionSuccessful": True, "toolExecutionNotifications": list(notes)}]


FILES = ("src/a.py", "src/b.py")
READ = note("successfully-extracted-files", *FILES)


def sarif(*results, rules=RULES, tool="CodeQL", **run):
    listed = [{"id": name, "properties": found} for name, found in rules.items()]
    # CodeQL lists its rules by query pack, beside the driver.
    driver = {"driver": {"name": tool}, "extensions": [{"name": "pack", "rules": listed}]}
    run = {"invocations": ran(*READ), **run}
    return {"version": "2.1.0", "runs": [{"tool": driver, "results": list(results), **run}]}


class Api:
    """The two calls of GitHub's API that sast.py makes."""

    def __init__(self):
        self.analyses, self.sarifs, self.status, self.asked = [], {}, 200, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                kind = self.headers["Accept"]
                outer.asked.append((self.path, self.headers["Authorization"], kind))
                body = b"{}"
                if outer.status == 200:
                    path, _, query = self.path.partition("?")
                    name = path.rsplit("/", 1)[1]
                    found = outer.analyses if name == "analyses" else outer.sarifs[int(name)]
                    body = json.dumps(found).encode()
                self.send_response(outer.status)
                if outer.status == 302:
                    self.send_header("Location", "/elsewhere")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def add(self, number, *results, commit=MAIN, category="/language:python"):
        """The newest analysis comes first, as GitHub lists them."""
        self.analyses.insert(0, {"id": number, "commit_sha": commit, "category": category})
        self.sarifs[number] = sarif(*results)


@pytest.fixture
def api():
    found = Api()
    yield found
    found.server.shutdown()
    found.server.server_close()


@pytest.fixture
def project(repo):
    repo.commit(dict.fromkeys(FILES, "x\n"))
    return repo


@pytest.fixture
def judge(tmp_path, api, project):
    def run(data, level="high", language="python", files=1, **env):
        folder, out = tmp_path / "sarif", tmp_path / "kept" / "codeql.sarif"
        folder.mkdir(exist_ok=True)
        for number in range(files):
            text = data if isinstance(data, str) else json.dumps(data)
            (folder / f"{number}.sarif").write_text(text)
        summary = tmp_path / "summary"
        summary.write_text("")
        env = {
            **project.env,
            **project.main(),
            "GITHUB_API_URL": api.url,
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_SHA": HEAD,
            "GITHUB_TOKEN": "t0ken",
            "GITHUB_STEP_SUMMARY": str(summary),
            **env,
        }
        argv = [sys.executable, str(SCRIPT), "judge", language, str(folder), level, str(out)]
        done = subprocess.run(argv, env=env, capture_output=True, text=True, cwd=project.path)
        done.summary, done.said = summary.read_text(), done.stdout + done.stderr
        done.kept = out.is_file()
        assert "Traceback" not in done.said and "t0ken" not in done.said + done.summary
        return done

    return run


# which findings block


@pytest.mark.parametrize(
    ("rule", "more", "code"),
    [
        ("py/high", {}, 1),
        ("py/critical", {}, 1),
        ("py/medium", {}, 0),
        ("py/medium", {"level": "error"}, 0),
        ("py/plain", {}, 0),
        ("py/plain", {"level": "error"}, 1),
        ("py/odd", {}, 1),
        ("py/unlisted", {}, 1),
        # A comment in the code cannot take a finding out.
        ("py/high", {"suppressions": [{"kind": "inSource"}]}, 1),
    ],
)
def test_a_new_finding_blocks_from_high(judge, api, rule, more, code):
    api.add(1)
    done = judge(sarif(finding(rule, **more)))
    assert done.returncode == code, done.said
    assert ("src/a.py:3" in done.summary) is (code == 1)
    assert done.kept


def test_a_rule_s_default_level_counts_when_the_result_has_none(judge, api):
    api.add(1)
    data = sarif(finding("py/x"), rules={"py/x": {}})
    rule = data["runs"][0]["tool"]["extensions"][0]["rules"][0]
    rule["defaultConfiguration"] = {"level": "error"}
    assert judge(data).returncode == 1


def test_a_profile_without_a_level_only_reports(judge, api):
    api.add(1)
    done = judge(sarif(finding()), level="none")
    assert done.returncode == 0 and "src/a.py:3" in done.summary and "::warning" in done.stdout


@pytest.mark.parametrize("level", ["", "low", "HIGH"])
def test_an_unknown_level_is_refused(judge, api, level):
    done = judge(sarif(), level=level)
    assert done.returncode == 2 and "the level is one of" in done.summary


# what is new


def test_a_finding_of_the_default_branch_is_not_new(judge, api):
    api.add(1, finding())
    assert judge(sarif(finding())).returncode == 0


def test_a_finding_that_moved_by_some_lines_or_to_another_file_is_not_new(judge, api):
    api.add(1, finding(line=3))
    assert judge(sarif(finding(line=40))).returncode == 0
    assert judge(sarif(finding(path="src/b.py"))).returncode == 0


def test_a_copy_of_a_known_finding_is_new(judge, api):
    api.add(1, finding())
    done = judge(sarif(finding(), finding(path="src/b.py")))
    assert done.returncode == 1 and "1 new" in done.summary


def test_the_rule_and_the_fingerprint_must_both_be_known(judge, api):
    api.add(1, finding())
    assert judge(sarif(finding(mark="bbb:1"))).returncode == 1
    assert judge(sarif(finding("py/critical"))).returncode == 1


def test_a_finding_without_a_fingerprint_is_new(judge, api):
    api.add(1, finding(mark=""))
    assert judge(sarif(finding(mark=""))).returncode == 1


def test_a_finding_that_was_fixed_and_comes_back_is_new(judge, api):
    api.add(1, finding())
    api.add(2)
    assert judge(sarif(finding())).returncode == 1


def test_only_the_same_language_is_compared(judge, api):
    api.add(1, finding())
    api.add(2, category="/language:javascript-typescript")
    assert judge(sarif(finding())).returncode == 0
    assert judge(sarif(finding()), language="javascript-typescript").returncode == 1


def test_an_analysis_of_another_workflow_counts_too(judge, api):
    api.add(1, finding(), category=".github/workflows/ci.yml:codeql/language:python")
    assert judge(sarif(finding())).returncode == 0


def test_an_analysis_of_this_commit_is_never_the_comparison(judge, api):
    """A second run on the default branch must not find what the first one uploaded."""
    api.add(1)
    api.add(2, finding(), commit=HEAD)
    assert judge(sarif(finding())).returncode == 1
    assert "1" == api.asked[-1][0].rsplit("/", 1)[1]


def test_the_default_branch_is_asked_with_the_token(judge, api):
    api.add(1)
    judge(sarif(finding()))
    (listing, token, _), (one, _, kind) = api.asked
    assert "ref=refs%2Fheads%2Fmain" in listing and "tool_name=CodeQL" in listing
    assert listing.startswith("/repos/o/r/code-scanning/analyses?")
    assert one == "/repos/o/r/code-scanning/analyses/1" and kind == "application/sarif+json"
    assert token == "Bearer t0ken"


@pytest.mark.parametrize("status", [403, 404, 302])
def test_without_the_comparison_every_finding_is_new_and_the_summary_says_so(judge, api, status):
    api.add(1, finding())
    api.status = status
    done = judge(sarif(finding(), finding("py/medium")))
    assert done.returncode == 1
    assert "every finding counts as new" in done.summary and str(status) in done.summary
    assert judge(sarif(finding("py/medium"))).returncode == 0
    assert not any("elsewhere" in path for path, _, _ in api.asked)


def test_the_first_run_of_a_project_has_nothing_to_compare_with(judge, api):
    done = judge(sarif(finding()))
    assert done.returncode == 1 and "every finding counts as new" in done.summary


def test_an_answer_of_another_shape_is_no_comparison(judge, api):
    api.add(1, finding())
    api.sarifs[1] = {"runs": "x"}
    assert judge(sarif(finding())).returncode == 1


# a scan that did not finish


def test_a_scan_without_a_finding_is_green(judge, api):
    done = judge(sarif())
    assert done.returncode == 0 and done.kept and api.asked == []


@pytest.mark.parametrize(
    "data",
    [
        "",
        "{",
        "[]",
        {"version": "2.1.0", "runs": []},
        {"version": "2.1.0"},
        sarif(tool="Other"),
        sarif(rules={}),
        sarif(invocations=[]),
        sarif(invocations=[{"executionSuccessful": False}]),
        sarif(invocations=ran(*READ, {"level": "error", "message": {"text": "no"}})),
        # An error about no file at all is one of the whole scan.
        sarif(
            invocations=ran(
                *READ,
                {
                    "descriptor": {"id": "py/diagnostics/extraction-errors"},
                    "level": "error",
                    "message": {"text": "no"},
                },
            )
        ),
        sarif(results=None),
        {"runs": sarif()["runs"] * 2},
    ],
)
def test_a_result_that_says_nothing_is_red(judge, api, data):
    done = judge(data, level="none")
    assert done.returncode == 2 and not done.kept, done.said
    assert "gave no verdict" in done.summary


@pytest.mark.parametrize("files", [0, 2])
def test_there_is_exactly_one_result_file(judge, api, files):
    done = judge(sarif(), files=files)
    assert done.returncode == 2 and "did not finish" in done.summary


# which languages


def languages(repo, event):
    out, summary = repo.path.parent / "out", repo.path.parent / "summary"
    out.write_text("")
    summary.write_text("")
    env = {**repo.env, **event, "GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)}
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "languages"],
        cwd=repo.path,
        env=env,
        capture_output=True,
        text=True,
    )
    done.found, done.summary = out.read_text(), summary.read_text()
    return done


@pytest.mark.parametrize(
    ("names", "found"),
    [
        (["a.py"], ["python"]),
        (["web/a.TSX"], ["javascript-typescript"]),
        (["a.py", "b/c.mjs", "d.go"], ["python", "javascript-typescript"]),
    ],
)
def test_the_languages_are_those_of_the_tracked_files(repo, names, found):
    repo.commit(dict.fromkeys(names, "x\n"))
    done = languages(repo, repo.main())
    assert done.returncode == 0, done.stderr
    assert done.found == f"languages={json.dumps(found)}\n"
    assert (".go" in done.summary) is ("d.go" in names)


def test_a_project_without_either_language_fails(repo):
    repo.commit({"main.tf": "x\n"})
    done = languages(repo, repo.main())
    assert done.returncode == 2 and done.found == "" and "nothing to scan" in done.summary


def test_a_language_that_the_pull_request_removes_is_named(repo):
    base = repo.commit({"a.py": "x\n", "b.js": "x\n"})
    repo.commit({"b.js": None})
    done = languages(repo, repo.pull_request(base))
    assert done.found == 'languages=["python"]\n'
    assert "javascript-typescript" in done.summary and "::warning" in done.stdout


# what the project could tell CodeQL


def clear(repo):
    summary = repo.path.parent / "summary"
    summary.write_text("")
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "clear"],
        cwd=repo.path,
        env={**repo.env, "GITHUB_STEP_SUMMARY": str(summary)},
        capture_output=True,
        text=True,
    )
    done.summary = summary.read_text()
    return done


def test_codeql_s_settings_of_the_project_are_removed_before_the_scan(repo):
    model = ".github/codeql/extensions/x/models/a.yml"
    switches = ["codeql-database.yml", "src/deep/codeql-database.yml"]
    kept = ["src/a.py", "src/codeql-database.yml.txt", ".github/codeql.yml"]
    repo.commit(dict.fromkeys([model, *switches, *kept], "x\n"))
    done = clear(repo)
    assert done.returncode == 0, done.stderr
    assert not (repo.path / ".github/codeql").exists()
    assert not any((repo.path / name).exists() for name in switches)
    assert all((repo.path / name).is_file() for name in kept)
    assert all(f"`{name}` is removed" in done.summary for name in [".github/codeql", *switches])


@pytest.mark.parametrize("name", [".github/codeql", "src/codeql-database.yml"])
@pytest.mark.parametrize("folder", [True, False])
def test_a_link_is_removed_and_its_target_is_not_touched(repo, name, folder):
    repo.commit({"kept/a.yml": "x\n", "src/a.py": "x\n", ".github/x": "x\n"})
    outside = repo.path.parent / "outside"
    outside.mkdir()
    (outside / "a.yml").write_text("x\n")
    targets = [repo.path / "kept", outside]
    for target in targets:
        link = repo.path / name
        link.symlink_to(target if folder else target / "a.yml")
        repo.commit()
        assert clear(repo).returncode == 0
        assert not link.is_symlink() and (target / "a.yml").read_text() == "x\n"


def test_a_link_inside_the_folder_is_not_followed(repo):
    repo.commit({"kept/a.yml": "x\n", ".github/codeql/x": "x\n"})
    (repo.path / ".github/codeql/link").symlink_to(repo.path / "kept")
    repo.commit()
    assert clear(repo).returncode == 0
    assert not (repo.path / ".github/codeql").exists()
    assert (repo.path / "kept/a.yml").is_file()


def test_nothing_to_remove_is_no_error(repo):
    repo.commit({"src/a.py": "x\n"})
    done = clear(repo)
    assert done.returncode == 0 and done.summary == ""


# what CodeQL did not read


def test_a_result_without_the_list_of_read_files_is_red(judge, api):
    for notes in ([], note("extraction-warnings", "src/a.py"), note("other", *FILES)):
        done = judge(sarif(invocations=ran(*notes)), level="none")
        assert done.returncode == 2 and "names no file that CodeQL read" in done.summary


UNREAD = {
    "missing": READ[1:],
    "warning": [*READ, *note("extraction-warnings", "src/a.py", level="warning")],
    "error": [*READ, *note("extraction-errors", "src/a.py", level="error")],
}


@pytest.mark.parametrize("kind", UNREAD)
def test_a_file_that_codeql_did_not_read_is_red_when_the_pull_request_changes_it(
    judge, api, project, kind
):
    base = project.git("rev-parse", "HEAD")
    project.commit({"src/a.py": "y\n"})
    data = sarif(invocations=ran(*UNREAD[kind]))
    for level in ("high", "none"):
        done = judge(data, level=level, **project.pull_request(base))
        assert done.returncode == 2 and "`src/a.py`" in done.summary, done.said
        assert "src/b.py" not in done.summary and "::error" in done.stdout
        # The findings are still uploaded.
        assert done.kept


@pytest.mark.parametrize("kind", UNREAD)
def test_an_unread_file_that_is_not_changed_is_a_warning(judge, api, project, kind):
    base = project.git("rev-parse", "HEAD")
    project.commit({"src/b.py": "y\n"})
    data = sarif(invocations=ran(*UNREAD[kind]))
    for event in (project.pull_request(base), project.main()):
        done = judge(data, **event)
        assert done.returncode == 0, done.said
        assert "`src/a.py`" in done.summary and "::warning" in done.stdout


def test_a_new_file_that_is_not_read_is_red(judge, api, project):
    base = project.git("rev-parse", "HEAD")
    project.commit({"src/c d.py": "y\n"})
    done = judge(sarif(), **project.pull_request(base))
    assert done.returncode == 2 and "`src/c d.py`" in done.summary
    # The list holds addresses, so a space is written as %20.
    read = [*READ, *note("successfully-extracted-files", "src/c%20d.py")]
    assert judge(sarif(invocations=ran(*read)), **project.pull_request(base)).returncode == 0


def test_towards_another_branch_changed_means_against_the_default_branch(judge, api, project):
    project.git("update-ref", "refs/remotes/origin/main", project.git("rev-parse", "HEAD"))
    base = project.commit({"src/a.py": "y\n"})
    project.commit({"src/b.py": "y\n"})
    event = {**project.pull_request(base), "BASE_REF": "other"}
    assert judge(sarif(invocations=ran(*READ[1:])), **event).returncode == 2


def test_a_link_with_the_name_of_a_source_file_counts_too(judge, api, project):
    """Python runs what it points at, whatever that file is called."""
    base = project.git("rev-parse", "HEAD")
    (project.path / "src/c.py").symlink_to("text.txt")
    project.commit({"src/text.txt": "y\n"})
    assert judge(sarif(), **project.pull_request(base)).returncode == 2


def test_only_what_codeql_always_leaves_out_may_be_missing(judge, api, project):
    base = project.git("rev-parse", "HEAD")
    out = ["node_modules/x/a.js", "web/node_modules/a.ts", "web/a.min.js", "web/a-min.js"]
    project.commit(dict.fromkeys(["web/a.js", *out], "y\n"))
    event, language = project.pull_request(base), "javascript-typescript"
    read = sarif(invocations=ran(*note("successfully-extracted-files", "web/a.js")))
    done = judge(read, language=language, **event)
    assert done.returncode == 0 and all(f"`{name}`" in done.summary for name in out)
    project.commit(dict.fromkeys(["dist/a.js", "web/amin.js"], "y\n"))
    done = judge(read, language=language, **event)
    assert done.returncode == 2 and "`dist/a.js`" in done.summary
    assert "`web/amin.js`" in done.summary


def test_a_known_finding_that_changed_its_file_is_named(judge, api):
    api.add(1, finding())
    done = judge(sarif(finding(path="src/b.py")))
    assert done.returncode == 0 and "::warning" in done.stdout
    assert "src/b.py:3" in done.summary and "src/a.py" in done.summary
    assert "::warning" not in judge(sarif(finding(line=9))).stdout


def test_wrong_arguments_are_misuse():
    for argv in ([], ["judge"], ["languages", "x"]):
        done = subprocess.run([sys.executable, str(SCRIPT), *argv], capture_output=True, text=True)
        assert done.returncode == 2 and "Usage:" in done.stderr
