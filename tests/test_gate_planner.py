"""scripts/gate_planner.py: the profiles, the overrides, base against pull request."""

import json
import re
import shutil
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import gate_planner  # noqa: E402

TODAY = date(2027, 1, 10)
CONTEXTS = ("pull_request", "main")
PROFILES = ("lite", "standard", "production")
WORDS = {"R": "required", "A": "advisory", "-": "off"}
# The policy of the platform design, written out here on purpose.
# Each profile is two letters: pull request, then main. R required, A advisory, - off.
TABLE = """
secret-scan          RR RR RR
workflow-hardening   RR RR RR
dependency-review    R- R- R-
signed-images        -R -R -R
chart-libraries      RR RR RR
lint                 RR RR RR
unit-tests           RR RR RR
pins                 RR RR RR
container-hardening  RR RR RR
shell-policy-tests   RR RR RR
migration-lint       RR RR RR
api-compatibility    AA RR RR
accessibility        AA RR RR
lighthouse           -- AA AA
integration-tests    -- RR RR
chart                -- AR RR
kind                 -- AR RR
live-suite           -- AA AR
sast                 AA RR RR
iac-scan             AA RR RR
kubernetes-scan      AA AA RR
sbom                 -R -R -R
vulnerability        -- -R -R
licences             -- -A -R
dast                 -- AA AR
advisory-scanners    AA AA AA
docs                 -- RR RR
scorecard            -- -A -R
pr-title             A- R- R-
ai-review            -- A- A-
"""
EXPECTED = {
    row[0]: {
        profile: dict(zip(CONTEXTS, (WORDS[c] for c in cell), strict=True))
        for profile, cell in zip(PROFILES, row[1:], strict=True)
    }
    for row in (line.split() for line in TABLE.strip().splitlines())
}
FLOOR = [
    "secret-scan",
    "workflow-hardening",
    "dependency-review",
    "signed-images",
    "chart-libraries",
]
ON_MAIN = ["signed-images", "sbom", "vulnerability", "licences", "scorecard"]
ON_PULL_REQUEST = ["dependency-review", "pr-title", "ai-review"]
ADR = "docs/decisions/0001-gate.md"


def entry(gate="lint", context="main", mode="advisory", days=30, **more):
    base = {
        "gate": gate,
        "context": context,
        "mode": mode,
        "reason": "a reason",
        "owner": "team",
        "expires": (TODAY + timedelta(days=days)).isoformat(),
        "adr": ADR,
    }
    base.update(more)
    return {key: value for key, value in base.items() if value is not None}


@pytest.fixture
def run(tmp_path, capsys):
    """Run the planner; a str is a file's text, anything else is written as YAML."""

    def write(name, value):
        path = tmp_path / name
        path.write_text(value if isinstance(value, str) else yaml.safe_dump(value))
        return str(path)

    def plan(
        context="main",
        project="profile: standard\n",
        overrides=None,
        base=None,
        base_overrides=None,
        extra=(),
    ):
        argv = ["plan", "--context", context, "--today", TODAY.isoformat()]
        argv += ["--project", write("project.yaml", project)]
        if overrides is not None:
            argv += ["--overrides", write("overrides.yaml", overrides)]
        if base is not None:
            argv += ["--base-project", write("base-project.yaml", base)]
            argv += ["--base-overrides", write("base.yaml", base_overrides or [])]
        elif "--base-absent" in extra and "--base-overrides" not in extra:
            argv += ["--base-overrides", write("base.yaml", base_overrides or [])]
        elif context == "pull_request" and "--base-absent" not in extra:
            argv += ["--base-project", write("base-project.yaml", project)]
            argv += ["--base-overrides", write("base.yaml", base_overrides or [])]
        code = gate_planner.main([*argv, *extra])
        out, err = capsys.readouterr()
        if code:
            assert code == 2 and out == "" and err.startswith("gate_planner: "), (code, out, err)
            return err
        assert out.count("\n") == 1 and err == ""
        return json.loads(out)

    return plan


def modes(plan, gate):
    return plan["gates"][gate]["mode"]


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("context", CONTEXTS)
def test_a_profile_is_the_table_cell_by_cell(run, profile, context):
    plan = run(context, f"profile: {profile}\n")
    assert sorted(plan["gates"]) == sorted(EXPECTED)
    for gate, cells in EXPECTED.items():
        cell = plan["gates"][gate]
        assert cell["mode"] == cells[profile][context], (gate, profile, context)
        if cell["mode"] != "off":
            assert cell["reason"] == f"profile {profile}"
        elif gate in ON_MAIN and context == "pull_request":
            assert cell["reason"] == "runs on main"
        elif gate in ON_PULL_REQUEST and context == "main":
            assert cell["reason"] == "runs on pull requests"
        else:
            assert cell["reason"] == f"not in the {profile} profile"
    assert plan["profile"] == profile and plan["context"] == context


def test_the_gate_list_and_the_floor():
    listed = yaml.safe_load((ROOT / "policy" / "gates.yaml").read_text())["gates"]
    assert [g["id"] for g in listed] == list(EXPECTED)
    assert [g["id"] for g in listed if g.get("floor")] == FLOOR
    assert {g["id"]: g["only"] for g in listed if "only" in g} == {
        **{gate: "main" for gate in ON_MAIN},
        **{gate: "pull_request" for gate in ON_PULL_REQUEST},
    }
    assert all(g["description"] for g in listed)


def test_each_profile_is_at_least_as_strict_as_the_one_below():
    # A base file that cannot be read counts as production, so production must be the maximum.
    order = ["off", "advisory", "required"]
    for cells in EXPECTED.values():
        for context in CONTEXTS:
            ranks = [order.index(cells[p][context]) for p in PROFILES]
            assert ranks == sorted(ranks)


@pytest.mark.parametrize(
    ("profile", "level", "vex", "sast", "score"),
    [
        ("lite", "high", False, "none", None),
        ("standard", "high", False, "none", None),
        ("production", "medium", True, "high", 6.0),
    ],
)
def test_the_settings_of_a_profile(run, profile, level, vex, sast, score):
    plan = run("main", f"profile: {profile}\n")
    assert plan["settings"] == {
        "vulnerability": {"fail_level": level, "vex": vex},
        "sast": {"fail_level": sast},
        "scorecard": {"threshold": score},
    }


def test_a_pull_request_cannot_lower_the_limits_of_its_base(run):
    plan = run("pull_request", "profile: lite\n", base="profile: production\n")
    assert plan["settings"]["sast"] == {"fail_level": "high"}
    assert plan["settings"]["scorecard"] == {"threshold": 6.0}


def test_no_profile_means_standard(run):
    assert run("main", "name: x\nfrontends: []\ndockerfiles: []\ndocs_site: d\n")["profile"] == (
        "standard"
    )


@pytest.mark.parametrize(
    "text",
    [
        "",
        "- a\n",
        "profile: none\n",
        "profile:\n",
        "profile: [lite]\n",
        "profil: lite\n",
        "profile: lite\nprofile: production\n",
        "name: a\n<<: {profile: lite}\n",
        "profile: 'lite\n",
        "profile: lite\n---\nprofile: lite\n",
    ],
)
def test_a_project_file_that_cannot_be_understood_is_refused(run, text):
    assert "project.yaml" in run("main", text)


def test_a_missing_file_is_refused(run, tmp_path):
    missing = str(tmp_path / "none.yaml")
    assert "none.yaml" in run(extra=["--project", missing])
    assert "none.yaml" in run(extra=["--overrides", missing])


def policy_copy(tmp_path, monkeypatch, name, change):
    policy = tmp_path / "policy"
    shutil.copytree(ROOT / "policy", policy)
    data = yaml.safe_load((policy / name).read_text())
    change(data)
    (policy / name).write_text(yaml.safe_dump(data, sort_keys=False))
    monkeypatch.setattr(gate_planner, "POLICY", policy)


def cell(gate, context, value):
    return lambda data: data["gates"][gate].__setitem__(context, value)


@pytest.mark.parametrize(
    "change",
    [
        cell("secret-scan", "main", {"mode": "advisory"}),
        cell("secret-scan", "pull_request", {"mode": "off", "reason": "no"}),
        cell("workflow-hardening", "main", {"mode": "off", "reason": "no"}),
        cell("dependency-review", "pull_request", {"mode": "advisory"}),
        cell("signed-images", "main", {"mode": "advisory"}),
        cell("sbom", "pull_request", {"mode": "required"}),
        cell("sbom", "pull_request", {"mode": "off", "reason": "not today"}),
        cell("ai-review", "pull_request", {"mode": "required"}),
        cell("lint", "main", {"mode": "off"}),
        cell("lint", "main", {"mode": "off", "reason": " "}),
        cell("lint", "main", {"mode": "off", "reason": "runs on main"}),
        cell("lint", "main", {"mode": "require"}),
        cell("lint", "main", {"mode": False}),
        cell("lint", "main", {"mode": "required", "reason": "x"}),
        lambda data: data["gates"].pop("lint"),
        lambda data: data["gates"]["lint"].pop("main"),
        lambda data: data["gates"].__setitem__("new-gate", data["gates"]["lint"]),
        lambda data: data["settings"]["vulnerability"].__setitem__("fail_level", "critical"),
        lambda data: data["settings"]["vulnerability"].__setitem__("vex", "yes"),
        lambda data: data["settings"]["scorecard"].__setitem__("threshold", "7"),
        lambda data: data["settings"].pop("scorecard"),
        lambda data: data["settings"].pop("sast"),
        lambda data: data["settings"]["sast"].__setitem__("fail_level", "medium"),
        lambda data: data.__setitem__("extra", 1),
    ],
)
def test_a_profile_file_that_breaks_a_rule_is_refused(run, tmp_path, monkeypatch, change):
    policy_copy(tmp_path, monkeypatch, "profiles/standard.yaml", change)
    assert "standard.yaml" in run()


def test_a_gate_listed_twice_is_refused(run, tmp_path, monkeypatch):
    policy_copy(tmp_path, monkeypatch, "gates.yaml", lambda d: d["gates"].append(d["gates"][0]))
    assert "gates.yaml" in run()


@pytest.mark.parametrize(
    ("bad", "words"),
    [
        (entry("secret-scan"), "floor"),
        (entry("secret-scan", mode="required"), "floor"),
        (entry("signed-images"), "floor"),
        (entry("dependency-review", "pull_request"), "floor"),
        (entry("workflow-hardening"), "floor"),
        (entry("chart-libraries"), "floor"),
        (entry("chart-libraries", "pull_request", "off"), "floor"),
        (entry(days=0), "expired"),
        (entry(days=-1), "expired"),
        (entry(days=91), "90 days"),
        (entry(adr=None), "adr"),
        (entry("lighthouse", mode="off", adr=None), "adr"),
        (entry(adr=""), "adr"),
        (entry(adr="http://example.com/a"), "adr"),
        (entry(adr="https://"), "adr"),
        (entry(adr="/etc/a.md"), "adr"),
        (entry(adr="docs/../../a.md"), "adr"),
        (entry(adr="see the wiki"), "adr"),
        (entry(adr="docs/a.md\n"), "adr"),
        (entry("new-gate"), "unknown gate"),
        (entry(["lint"]), "gate"),
        (entry(context="release"), "context"),
        (entry(mode="optional"), "mode"),
        (entry(mode=False), "quotes"),
        (entry(extra="x"), "unknown key"),
        (entry(reason=""), "reason"),
        (entry(reason="  "), "reason"),
        (entry(reason="two\nlines"), "reason"),
        (entry(reason="a\u2028b"), "reason"),
        (entry(reason=None), "reason"),
        (entry(owner=""), "owner"),
        (entry(owner=7), "owner"),
        (entry(expires="soon"), "expires"),
        (entry(expires="2027-02-30"), "expires"),
        (entry(expires="20270201"), "expires"),
        (entry(expires=None), "expires"),
        (entry("sbom", "pull_request", "required"), "cannot run"),
        (entry("sbom", "pull_request", "off"), "cannot run"),
        (entry("pr-title", "main", "required"), "cannot run"),
        ("lint", "entry 1"),
    ],
)
def test_an_override_that_breaks_a_rule_is_refused(run, bad, words):
    error = run(overrides=[bad])
    assert words in error and "entry 1" in error, error


@pytest.mark.parametrize("text", ["", "a: b\n", "- [\n", "overrides: []\n"])
def test_an_overrides_file_that_is_not_a_list_is_refused(run, text):
    assert "overrides.yaml" in run(overrides=text)


@pytest.mark.parametrize("context", CONTEXTS)
def test_a_dated_override_lowers_the_kubernetes_scan_of_production(run, context):
    lower = entry("kubernetes-scan", context)
    base = {}
    if context == "pull_request":
        base = {"base": "profile: production\n", "base_overrides": [lower]}
    plan = run(context, "profile: production\n", overrides=[lower], **base)
    assert modes(plan, "kubernetes-scan") == "advisory"


def test_the_same_gate_and_context_twice_is_refused(run):
    assert "twice" in run(overrides=[entry(), entry(mode="off")])


@pytest.mark.parametrize(
    "good",
    [
        entry(days=1),
        entry(days=90),
        entry(adr="https://example.com/adr/1?x=2#y"),
        entry(adr="adr-0001.md"),
        entry("lighthouse", mode="required", adr=None),
        entry("lint", mode="required", adr=None),
    ],
)
def test_a_good_override_is_applied(run, good):
    plan = run(overrides=[good])
    assert modes(plan, good["gate"]) == good["mode"]
    assert plan["gates"][good["gate"]]["reason"] == f"override until {good['expires']}"
    assert plan["overrides"] == [{**good, "from": "main"}]


def test_an_unquoted_date_is_read_as_a_date(run):
    text = yaml.safe_dump([entry()]).replace(f"'{entry()['expires']}'", entry()["expires"])
    assert f": {entry()['expires']}" in text
    assert modes(run(overrides=text), "lint") == "advisory"


def test_an_override_changes_only_its_context(run):
    plan = run(overrides=[entry(context="pull_request")])
    assert modes(plan, "lint") == "required"
    assert plan["overrides"][0]["context"] == "pull_request"


# Base against pull request.


@pytest.mark.parametrize(("base", "head"), [("production", "lite"), ("lite", "production")])
def test_the_stricter_profile_wins_in_both_directions(run, base, head):
    plan = run("pull_request", f"profile: {head}\n", base=f"profile: {base}\n")
    for gate, cells in EXPECTED.items():
        assert modes(plan, gate) == cells["production"]["pull_request"], gate
    assert plan["profile"] == "production"
    assert plan["settings"]["vulnerability"] == {"fail_level": "medium", "vex": True}
    side = "from the base" if base == "production" else "from the pull request"
    assert plan["gates"]["docs"]["reason"] == f"{side}: profile production"
    assert plan["gates"]["lint"]["reason"] == f"profile {head}"


@pytest.mark.parametrize("side", ["overrides", "base_overrides"])
def test_the_stricter_override_wins_in_both_directions(run, side):
    tighten = entry("lighthouse", "pull_request", "required", adr=None)
    plan = run("pull_request", **{side: [tighten]})
    assert modes(plan, "lighthouse") == "required"
    assert plan["overrides"][0]["from"] == ("base" if side == "base_overrides" else "pull_request")


@pytest.mark.parametrize("side", ["overrides", "base_overrides"])
def test_a_relaxation_needs_both_sides(run, side):
    relax = entry(context="pull_request")
    assert modes(run("pull_request", **{side: [relax]}), "lint") == "required"
    both = run("pull_request", overrides=[relax], base_overrides=[relax])
    assert modes(both, "lint") == "advisory"
    assert both["overrides"] == [{**relax, "from": "both"}]


def test_no_base_counts_as_the_default_profile(run):
    # Without a project file, main runs the standard profile.
    plan = run("pull_request", "profile: lite\n", extra=["--base-absent"])
    assert plan["profile"] == "standard" and modes(plan, "docs") == "required"
    assert "--base-absent" in plan["notes"][0]


def test_no_base_project_still_keeps_what_the_base_overrides_tighten(run, tmp_path):
    path = tmp_path / "kept.yaml"
    path.write_text(yaml.safe_dump([entry("lighthouse", "pull_request", "required")]))
    plan = run("pull_request", extra=["--base-absent", "--base-overrides", str(path)])
    assert modes(plan, "lighthouse") == "required"


@pytest.mark.parametrize(
    "extra",
    [
        ["--base-project", "x"],
        ["--base-overrides", "x"],
        [],
        ["--base-absent"],
        ["--base-absent", "--base-project", "x"],
    ],
)
def test_a_pull_request_needs_the_base(tmp_path, capsys, extra):
    project = tmp_path / "p.yaml"
    project.write_text("profile: lite\n")
    argv = ["plan", "--context", "pull_request", "--project", str(project)]
    assert gate_planner.main([*argv, "--today", "2027-01-10", *extra]) == 2
    out, err = capsys.readouterr()
    assert out == "" and "base" in err


@pytest.mark.parametrize("flag", [["--base-absent"], ["--base-project", "x"]])
def test_main_takes_no_base(run, flag):
    assert "base" in run("main", extra=flag)


@pytest.mark.parametrize("base", ["profile: nothing\n", "profil: lite\n", "[\n", " "])
def test_a_broken_base_project_counts_as_production(run, base):
    plan = run("pull_request", "profile: lite\n", base=base)
    assert plan["profile"] == "production" and modes(plan, "docs") == "required"
    assert "base-project.yaml" in plan["notes"][0] and "production" in plan["notes"][0]


@pytest.mark.parametrize("kind", ["missing", "empty", "directory", "device"])
@pytest.mark.parametrize(
    ("flag", "absent"),
    [("--base-project", False), ("--base-overrides", False), ("--base-overrides", True)],
)
def test_a_base_file_that_was_not_provided_is_refused(run, tmp_path, flag, absent, kind):
    path = tmp_path / "wired"
    if kind == "empty":
        path.write_text("")
    elif kind == "directory":
        path.mkdir()
    elif kind == "device":
        path = Path("/dev/null")
    # The helper adds good base files first; argparse takes the later ones.
    extra = [flag, str(path), *(["--base-absent"] if absent else [])]
    base = None if absent else "profile: lite\n"
    error = run("pull_request", base=base, extra=extra)
    assert flag in error and "not a file" in error


def test_base_overrides_are_judged_by_the_base_profile(run):
    # Under the head's lite profile this would be a tightening and need no adr.
    bad = entry("docs", "pull_request", "advisory", adr=None)
    plan = run("pull_request", "profile: lite\n", base="profile: standard\n", base_overrides=[bad])
    assert modes(plan, "docs") == "required"
    assert "adr" in plan["notes"][0]


@pytest.mark.parametrize(
    ("one", "two", "expected"),
    [(5, 7, 7), (7, 5, 7), (None, 3, 3), (0, None, 0), (None, None, None)],
)
def test_the_stricter_threshold_is_the_higher_number(one, two, expected):
    def settings(threshold):
        return {
            "vulnerability": {"fail_level": "high", "vex": False},
            "sast": {"fail_level": "none"},
            "scorecard": {"threshold": threshold},
        }

    found = gate_planner.stricter_settings(settings(one), settings(two))
    assert found["scorecard"]["threshold"] == expected


@pytest.mark.parametrize(
    "bad",
    [
        entry(context="pull_request", days=-1),
        entry(context="pull_request", days=91),
        entry(context="pull_request", adr=None),
        entry("secret-scan", "pull_request", "off"),
        entry("new-gate", "pull_request"),
        "text",
    ],
)
def test_a_bad_base_override_is_dropped_alone(run, bad):
    good = entry("lighthouse", "pull_request", "required", adr=None)
    plan = run("pull_request", base_overrides=[bad, good])
    assert modes(plan, "lint") == "required"
    assert modes(plan, "lighthouse") == "required"
    assert modes(plan, "secret-scan") == "required"
    assert len(plan["notes"]) == 1 and "entry 1" in plan["notes"][0]


def test_an_expired_base_override_that_tightened_no_longer_holds(run):
    old = entry("lighthouse", "pull_request", "required", days=-1, adr=None)
    plan = run("pull_request", base_overrides=[old])
    assert modes(plan, "lighthouse") == "advisory"
    assert "expired" in plan["notes"][0]
    assert "expired" in run("pull_request", overrides=[old], base_overrides=[old])


@pytest.mark.parametrize("text", ["[\n", "a: b\n", ""])
def test_base_overrides_that_cannot_be_read_are_all_dropped(run, text):
    plan = run("pull_request", base="profile: standard\n", base_overrides=text or " ")
    assert plan["overrides"] == [] and "base.yaml" in plan["notes"][0]


@pytest.mark.parametrize("order", [1, -1])
def test_a_repeated_base_override_never_relaxes(run, order):
    pair = [
        entry("lighthouse", "pull_request", "required"),
        entry("lighthouse", "pull_request", "off"),
    ]
    plan = run("pull_request", base_overrides=pair[::order])
    assert modes(plan, "lighthouse") == "required"
    assert "twice" in plan["notes"][0]
    relaxing = [entry(context="pull_request"), entry(context="pull_request", mode="off")]
    plan = run("pull_request", overrides=[relaxing[0]], base_overrides=relaxing[::order])
    assert modes(plan, "lint") == "required"


@pytest.mark.parametrize("side", ["project", "overrides"])
def test_the_pull_request_side_is_strict(run, side):
    bad = "profile: nope\n" if side == "project" else [entry(days=-1)]
    assert side in run("pull_request", base="profile: standard\n", **{side: bad})


# What does not apply.


REASONS = (
    "no-backend no-database no-frontend no-chart no-images no-docs no-iac paths-unchanged".split()
)
MAY_SWITCH_OFF = {
    "no-backend": "api-compatibility integration-tests dast",
    "no-database": "migration-lint",
    "no-frontend": "accessibility lighthouse",
    "no-chart": "chart kind dast",
    "no-images": "signed-images sbom vulnerability licences dast container-hardening live-suite",
    "no-docs": "docs",
    "no-iac": "iac-scan",
    "paths-unchanged": "lint unit-tests container-hardening shell-policy-tests migration-lint "
    "api-compatibility accessibility lighthouse integration-tests chart kind live-suite dast "
    "iac-scan docs",
}


@pytest.mark.parametrize("gate", list(EXPECTED))
def test_every_pair_of_gate_reason_and_context(run, gate):
    for reason in REASONS:
        for context in CONTEXTS:
            allowed = gate in MAY_SWITCH_OFF[reason].split()
            if reason == "paths-unchanged" and context == "main":
                allowed = False
            found = run(context, extra=["--not-applicable", f"{gate}={reason}"])
            if allowed:
                assert found["gates"][gate] == {"mode": "off", "reason": reason}
            else:
                assert "not-applicable" in found, (gate, reason, context)


@pytest.mark.parametrize(
    ("gate", "value"),
    [
        ("lint", ["because"]),
        ("lint", "no-docs"),
        ("lint", ["no-docs", "no-docs"]),
        ("secret-scan", ["no-images"]),
        ("dependency-review", ["paths-unchanged"]),
        ("signed-images", ["no-images", "no-backend"]),
    ],
)
def test_the_gate_list_refuses_a_bad_not_applicable(run, tmp_path, monkeypatch, gate, value):
    def change(data):
        next(g for g in data["gates"] if g["id"] == gate)["not_applicable"] = value

    policy_copy(tmp_path, monkeypatch, "gates.yaml", change)
    assert "gates.yaml" in run()


@pytest.mark.parametrize(
    ("gate", "key", "value"),
    [
        ("lint", "max", "most"),
        ("secret-scan", "max", "advisory"),
        ("lint", "not_applicable", None),
        ("signed-images", "workflow", "another"),
        ("lint", "workflow", "reusable-build-sign-attest"),  # it also runs on a pull request
        ("signed-images", "only", None),
    ],
)
def test_the_gate_list_refuses_a_bad_field(run, tmp_path, monkeypatch, gate, key, value):
    def change(data):
        item = next(g for g in data["gates"] if g["id"] == gate)
        if value is None:
            del item[key]
        else:
            item[key] = value

    policy_copy(tmp_path, monkeypatch, "gates.yaml", change)
    assert "gates.yaml" in run()


def test_ai_review_is_never_required(run):
    bad = entry("ai-review", "pull_request", "required", adr=None)
    assert "at most advisory" in run("pull_request", overrides=[bad])
    plan = run("pull_request", base_overrides=[bad])
    assert modes(plan, "ai-review") == "advisory" and "at most advisory" in plan["notes"][0]


@pytest.mark.parametrize("key", ["reason", "owner"])
def test_text_with_nothing_to_read_is_refused(run, key):
    bad = entry(context="pull_request", **{key: "\u200b\ufeff"})
    assert f"bad {key}" in run("pull_request", overrides=[bad])
    plan = run("pull_request", base_overrides=[bad])
    assert modes(plan, "lint") == "required" and f"bad {key}" in plan["notes"][0]


def test_the_summary_says_when_a_value_is_empty():
    assert gate_planner.code("") == "`(empty)`"
    assert gate_planner.code("\u200b") == "`(empty)`"


def test_not_applicable_beats_an_override(run):
    plan = run(
        overrides=[entry("lighthouse", mode="required")],
        extra=["--not-applicable", "lighthouse=no-frontend"],
    )
    assert modes(plan, "lighthouse") == "off"


def test_signed_images_may_be_off_without_images(run):
    plan = run(extra=["--not-applicable", "signed-images=no-images"])
    assert modes(plan, "signed-images") == "off"


@pytest.mark.parametrize(
    "value",
    [
        "secret-scan=paths-unchanged",
        "secret-scan=no-images",
        "workflow-hardening=no-backend",
        "dependency-review=paths-unchanged",
        "signed-images=paths-unchanged",
        "signed-images=no-backend",
        "new-gate=no-backend",
        "lint=because",
        "lint=",
        "lint",
    ],
)
def test_not_applicable_is_refused(run, value):
    for context in CONTEXTS:
        assert "not-applicable" in run(context, extra=["--not-applicable", value])


def test_not_applicable_twice_for_one_gate_is_refused(run):
    extra = ["--not-applicable", "lint=paths-unchanged"] * 2
    assert "twice" in run("pull_request", extra=extra)


@pytest.mark.parametrize("today", ["2027-1-10", "20270110", "today", "2027-02-30"])
def test_today_must_be_a_date(run, today):
    assert "today" in run(extra=["--today", today])


def test_bad_arguments_print_no_workflow_command(capsys):
    with pytest.raises(SystemExit) as stop:
        gate_planner.main(["plan", "--context", "x\n::error::y"])
    assert stop.value.code == 2
    out, err = capsys.readouterr()
    assert out == "" and "::" not in err


def test_an_error_prints_no_workflow_command(run):
    error = run(overrides=[entry(**{"::add-mask::x\n::error::y ##[debug]": "1"})])
    assert "::" not in error and "#[" not in error and error.count("\n") == 1


def test_the_json_holds_no_runner_command(run, tmp_path, capsys):
    project = tmp_path / "p.yaml"
    project.write_text("profile: lite\n")
    path = tmp_path / "o.yaml"
    path.write_text(yaml.safe_dump([entry(reason="##[error]x")]))
    argv = ["plan", "--context", "main", "--project", str(project), "--overrides", str(path)]
    assert gate_planner.main([*argv, "--today", TODAY.isoformat()]) == 0
    out = capsys.readouterr().out
    assert "#[" not in out
    assert json.loads(out)["overrides"][0]["reason"] == "##[error]x"


# The command line.


def cli(*args, stdin=None):
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gate_planner.py"), *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        cwd="/",
    )


def test_the_plan_is_one_sorted_line(tmp_path):
    project = tmp_path / "p.yaml"
    project.write_text("profile: lite\n")
    args = ("plan", "--context", "main", "--project", str(project), "--today", "2027-01-10")
    result = cli(*args)
    assert result.returncode == 0, result.stderr
    plan = json.loads(result.stdout)
    assert result.stdout == json.dumps(plan, sort_keys=True) + "\n"
    assert sorted(plan) == ["context", "gates", "notes", "overrides", "profile", "settings"]
    summary = cli("summary", stdin=result.stdout)
    assert summary.returncode == 0, summary.stderr
    assert "`lite`" in summary.stdout and "`main`" in summary.stdout
    for heading in ("### Required", "### Advisory", "### Off"):
        assert heading in summary.stdout


@pytest.mark.parametrize("text", ["", "{", "[]", "{}", '{"profile": "lite"}'])
def test_summary_refuses_a_broken_plan(text):
    result = cli("summary", stdin=text)
    assert result.returncode == 2 and result.stdout == ""


HOSTILE = "`x` **b** <img src=x> [l](https://evil.example) @someone | ::error::boo ##[warning]y"


def test_the_summary_escapes_text_from_the_project(run, capsys, monkeypatch):
    hostile = entry(reason=HOSTILE, owner="``` " + HOSTILE)
    plan = run("pull_request", base="[\n", overrides=[{**hostile, "context": "pull_request"}])
    plan["notes"].append("a\n## heading\r::stop-commands::t")
    plan["overrides"][0]["adr"] = "https://evil.example/`\n<script>"
    monkeypatch.setattr(sys, "stdin", __import__("io").StringIO(json.dumps(plan)))
    assert gate_planner.main(["summary"]) == 0
    out = capsys.readouterr().out
    assert "::" not in out and "#[" not in out
    for line in out.splitlines():
        # Outside code spans only the summary's own words are left.
        outside = re.sub(r"`[^`]*`", "", line)
        assert line.count("`") % 2 == 0, line
        assert not re.search(r"[<>\[\]|@*]|https", outside), line
        assert not line.startswith("## heading")
    assert "Overrides" in out and "Notes" in out


def test_expiring_lists_what_ends_soon(tmp_path):
    path = tmp_path / "o.yaml"
    entries = [
        entry("lint", days=-3),
        entry("docs", days=0),
        entry("sast", days=14),
        entry("kind", days=15),
        entry("chart", expires="soon"),
        "text",
    ]
    path.write_text(yaml.safe_dump(entries))
    args = ("expiring", "--overrides", str(path), "--today", TODAY.isoformat())
    result = cli(*args)
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) == 5
    assert "`lint`" in lines[0] and "ended" in lines[0]
    assert "`docs`" in lines[1] and "ended" in lines[1]
    assert "`sast`" in lines[2] and "ends" in lines[2]
    assert "no valid end date" in lines[3] and "no valid end date" in lines[4]
    assert "kind" not in result.stdout
    assert "`kind`" in cli(*args, "--days", "15").stdout


def test_expiring_with_nothing_and_with_no_file(tmp_path):
    path = tmp_path / "o.yaml"
    path.write_text("[]\n")
    result = cli("expiring", "--overrides", str(path), "--today", "2027-01-10")
    assert result.returncode == 0 and "No override" in result.stdout
    for text in ("[\n", "a: b\n"):
        path.write_text(text)
        result = cli("expiring", "--overrides", str(path), "--today", "2027-01-10")
        assert result.returncode == 2 and result.stdout == ""


def report(tmp_path, entries, project="profile: production\n"):
    names = {"project.yaml": project, "o.yaml": entries}
    for name, text in names.items():
        (tmp_path / name).write_text(text if isinstance(text, str) else yaml.safe_dump(text))
    args = ("--project", str(tmp_path / "project.yaml"), "--overrides", str(tmp_path / "o.yaml"))
    return cli("report", *args, "--today", TODAY.isoformat())


def test_the_report_names_every_override_with_reason_and_end(tmp_path):
    entries = [
        entry("kind", days=40, reason="late one"),
        entry("sast", days=3, reason="soon one"),
        entry("lint", days=0, reason="old one"),
        entry("docs", adr=None, reason="no record"),
        entry("secret-scan", reason="on the floor"),
        "text",
    ]
    result = report(tmp_path, entries)
    assert result.returncode == 0, result.stderr
    active, rest = result.stdout.split("### No longer valid")
    expired, broken = rest.split("### Refused")
    # The next one to end comes first.
    assert active.index("soon one") < active.index("late one")
    assert (TODAY + timedelta(days=3)).isoformat() in active and "14 days" in active
    assert "old one" in expired and "ended" in expired
    assert "no record" in broken and "adr" in broken and "on the floor" in broken
    assert "entry 6" in broken
    # One annotation for what needs somebody.
    assert result.stderr.count("::warning") == 1 and "4" in result.stderr


def test_the_report_of_an_empty_file_and_of_one_that_cannot_be_read(tmp_path):
    result = report(tmp_path, "[]\n")
    assert result.returncode == 0 and "None." in result.stdout and result.stderr == ""
    for text in ("[\n", "a: b\n", ""):
        result = report(tmp_path, text)
        assert result.returncode == 2 and result.stdout == ""
    assert report(tmp_path, "[]\n", project="profile: nope\n").returncode == 2


def test_the_report_repeats_an_entry_that_is_there_twice_as_refused(tmp_path):
    result = report(tmp_path, [entry("kind"), entry("kind")])
    assert "twice" in result.stdout.split("### Refused")[1]


def test_text_of_an_override_stays_text_in_the_report(tmp_path):
    hostile = entry("kind", reason=HOSTILE, owner="``` " + HOSTILE)
    result = report(tmp_path, [hostile, {**hostile, "expires": "x " + HOSTILE}, HOSTILE])
    assert result.returncode == 0 and "::" not in result.stdout and "#[" not in result.stdout
    assert all(line.count("`") % 2 == 0 for line in result.stdout.splitlines())


# The schema of the overrides file.


def schema_accepts(schema, value):
    """Enough of JSON Schema for this one file."""
    kind = {"array": list, "object": dict, "string": str}[schema["type"]]
    if not isinstance(value, kind):
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
        return False
    if kind is list:
        return all(schema_accepts(schema["items"], item) for item in value)
    if kind is dict:
        assert schema["additionalProperties"] is False
        properties = schema["properties"]
        return set(schema["required"]) <= set(value) <= set(properties) and all(
            schema_accepts(properties[k], v) for k, v in value.items()
        )
    return True


SCHEMA = json.loads((ROOT / "policy" / "overrides.schema.json").read_text())


@pytest.mark.parametrize(
    "example",
    [
        entry(),
        entry(adr="https://example.com/a"),
        entry(secret="x"),
        entry("secret-scan"),
        entry("new-gate"),
        entry(context="release"),
        entry(mode="optional"),
        entry(mode=False),
        entry(reason=" "),
        entry(reason="a\nb"),
        entry(reason=None),
        entry(owner=None),
        entry(owner=1),
        entry(expires="1 May"),
        entry(expires=None),
        entry(adr="ftp://x"),
        entry(adr="../a.md"),
        "text",
    ],
)
def test_the_schema_and_the_planner_agree(run, example):
    accepted = schema_accepts(SCHEMA, [example])
    assert isinstance(run(overrides=[example]), dict) == accepted


@pytest.mark.parametrize(
    "example",
    [
        [entry(days=-1)],
        [entry(days=91)],
        [entry(adr=None)],
        [entry(expires="2027-02-30")],
        [entry("sbom", "pull_request")],
        [entry(), entry()],
    ],
)
def test_the_planner_refuses_more_than_a_schema_can(run, example):
    assert schema_accepts(SCHEMA, example)
    assert isinstance(run(overrides=example), str)


def test_the_schema_lists_the_gates_an_override_may_name():
    gates = SCHEMA["items"]["properties"]["gate"]["enum"]
    assert gates == [gate for gate in EXPECTED if gate not in FLOOR]


# The document.


def test_the_table_of_the_document_is_the_policy():
    text = (ROOT / "docs" / "gates.md").read_text()
    rows = [
        [c.strip() for c in line.strip("|").split("|")]
        for line in text.splitlines()
        if line.startswith("| `")
    ]
    found = {row[0].strip("`"): row[1:] for row in rows if len(row) == 7}
    profiles = {
        name: yaml.safe_load((ROOT / "policy" / "profiles" / f"{name}.yaml").read_text())
        for name in PROFILES
    }
    expected = {
        gate: [profiles[p]["gates"][gate][c]["mode"] for p in PROFILES for c in CONTEXTS]
        for gate in profiles["lite"]["gates"]
    }
    assert found == expected
