"""The admission policies that `policy/generate/admission_policy.py` writes.

The golden files hold the whole text. Whether a signed image is admitted cannot be judged offline:
policy/tests/kind-proof.sh does that on a kind cluster.
"""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "policy" / "generate" / "admission_policy.py"
GOLDEN = ROOT / "policy" / "tests" / "golden"
sys.path[:0] = [str(SCRIPT.parent), str(ROOT / "policy" / "tests")]
import admission_policy  # noqa: E402
import image_release  # noqa: E402
import kind_modes  # noqa: E402
import kind_proof  # noqa: E402
import kind_variant  # noqa: E402

PROFILES = ("lite", "standard", "production")
CASES = {name: (name, []) for name in PROFILES}
CASES["own-signer"] = ("standard", ["--accept-own-signer"])
FILES = ("verify-images.yaml", "deny-image-aliases.yaml")
NEEDED = {
    "lite": {"test-summary"},
    "standard": {"test-summary", "vulnerability-scan"},
    "production": {"dast", "licences", "test-summary", "vulnerability-scan"},
}


def run(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=60
    )


def spec(profile, own=False):
    files = admission_policy.render(profile, "Acme/Shop", own)
    return yaml.safe_load(files["verify-images.yaml"])["spec"]


@pytest.mark.parametrize("case", CASES)
def test_the_golden_files_are_what_the_generator_writes(tmp_path, case):
    profile, extra = CASES[case]
    done = run("--profile", profile, "--repository", "Acme/Shop", "--out", str(tmp_path), *extra)
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
    for name in FILES:
        assert (tmp_path / name).read_text() == (GOLDEN / case / name).read_text(), name


def test_stdout_holds_both_policies_and_no_placeholder():
    done = run("--profile", "standard", "--repository", "Acme/Shop")
    assert done.returncode == 0, done.stderr
    kinds = [doc["kind"] for doc in yaml.safe_load_all(done.stdout)]
    assert kinds == ["ImageValidatingPolicy", "ValidatingPolicy"]
    assert "<" not in done.stdout
    assert done.stdout == run("--profile", "standard", "--repository", "Acme/Shop").stdout


@pytest.mark.parametrize(
    "args",
    [
        ("--profile", "standard", "--repository", "shop"),
        ("--profile", "standard", "--repository", "Acme/Shop/x"),
        ("--profile", "standard", "--repository", "Acme/Sh'op"),
        ("--profile", "standard", "--repository", "Acme/Shop\n"),
        ("--profile", "standard", "--repository", "Acme/.."),
        ("--profile", "strict", "--repository", "Acme/Shop"),
        ("--profile", "../standard", "--repository", "Acme/Shop"),
    ],
)
def test_a_bad_repository_or_profile_is_refused_with_one_line(tmp_path, args):
    done = run(*args, "--out", str(tmp_path / "out"))
    assert (done.returncode, done.stdout) == (2, "")
    assert len(done.stderr.splitlines()) == 1
    assert not (tmp_path / "out").exists()


def test_two_projects_get_two_policy_names():
    repositories = ("Acme/a-b", "Acme/a.b", "Acme/" + "x" * 90)
    names = [admission_policy.names(one) for one in repositories]
    assert len({name for pair in names for name in pair}) == 6
    assert all(len(name) <= 63 for pair in names for name in pair)


@pytest.mark.parametrize("profile", PROFILES)
def test_the_statements_follow_the_profile(profile):
    found = spec(profile)
    types = {a["name"]: a["intoto"]["type"] for a in found["attestations"]}
    ours = {url.split("/")[-2] for url in types.values() if "/attestations/" in url}
    assert ours == NEEDED[profile]
    assert types["provenance"] == "https://slsa.dev/provenance/v1"
    assert types["sbom"] == "https://cyclonedx.org/bom"
    expressions = [v["expression"] for v in found["validations"]]
    for kind in NEEDED[profile]:
        one = f"extractPayload(i, attestations.{admission_policy.camel(kind)}).?predicate"
        for test in (
            f"{one}.?result.orValue('') == 'passed'",
            f"{one}.?profile.orValue('') == '{profile}'",
            f"{one}.?candidate.orValue(false) == false",
        ):
            assert any(e.endswith(f"&& {test})") for e in expressions), test


def test_dast_is_asked_of_the_backend_alone():
    found = spec("production")
    backend = next(v["expression"] for v in found["variables"] if v["name"] == "backendImages")
    assert backend == (
        "variables.allImages.filter(i, i == 'ghcr.io/acme/shop/backend'"
        " || i.startsWith('ghcr.io/acme/shop/backend:')"
        " || i.startsWith('ghcr.io/acme/shop/backend@'))"
    )
    for check in found["validations"]:
        dast = "attestations.dast" in check["expression"]
        assert check["expression"].startswith("variables.backendImages.") == dast, check
    assert "backendImages" not in json.dumps(spec("standard"))


@pytest.mark.parametrize("own", [False, True])
def test_the_policy_denies_fails_closed_and_pins_the_digest(own):
    found = spec("production", own)
    assert found["validationActions"] == ["Deny"]
    assert found["failurePolicy"] == "Fail"
    assert found["validationConfigurations"] == {
        "mutateDigest": True,
        "verifyDigest": True,
        "required": True,
    }
    resources = found["matchConstraints"]["resourceRules"][0]["resources"]
    assert resources == ["pods", "pods/ephemeralcontainers"]
    assert found["matchImageReferences"] == [{"glob": "ghcr.io/acme/shop/*"}]
    assert "ephemeralContainers" in found["variables"][0]["expression"]
    for attestor in found["attestors"]:
        cosign = attestor["cosign"]
        assert cosign["ctlog"] == {"url": "https://rekor.sigstore.dev"}
        keyless = cosign["keyless"]
        assert keyless["additionalExtensions"] == {"githubWorkflowRepository": "Acme/Shop"}
        assert keyless["identities"][0]["issuer"] == "https://token.actions.githubusercontent.com"


def test_without_the_option_nothing_of_the_own_signer_is_there():
    text = "".join(admission_policy.render("production", "Acme/Shop", False).values())
    assert "reusable-build.yml" not in text
    assert "attestors.own" not in text
    assert "platformImages" not in text
    assert [a["name"] for a in spec("production")["attestors"]] == ["platform"]


def matches(pattern, text):
    """As Kyverno's RE2 reads it: `$` is the very end of the text, unlike in Python."""
    return re.search(re.sub(r"\$$", r"\\Z", pattern), text) is not None


BUILD = "https://github.com/lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml"


@pytest.mark.parametrize(
    ("identity", "admitted"),
    [
        (f"{BUILD}@refs/tags/v1.2.3", True),
        (f"{BUILD}@refs/tags/v0.0.0", True),
        (f"{BUILD}@refs/tags/v10.20.30", True),
        (f"{BUILD}@{'a' * 40}", False),
        (f"{BUILD}@refs/heads/main", False),
        (f"{BUILD}@refs/tags/v1.2.3-rc.1", False),
        (f"{BUILD}@refs/tags/v1.2", False),
        (f"{BUILD}@refs/tags/v01.2.3", False),
        (f"{BUILD}@refs/tags/v1.2.3\n", False),
        (f"{BUILD}@refs/tags/v1.2.3x", False),
        (f"x{BUILD}@refs/tags/v1.2.3", False),
        (f"{BUILD.replace('reusable-build-sign-attest', 'other')}@refs/tags/v1.2.3", False),
        (f"{BUILD.replace('/pipelines/', '/other/')}@refs/tags/v1.2.3", False),
        (f"{BUILD.replace('github.com', 'github.example')}@refs/tags/v1.2.3", False),
        (f"{BUILD.replace('github.com', 'githubXcom')}@refs/tags/v1.2.3", False),
        (f"{BUILD.replace('.yml', 'Xyml')}@refs/tags/v1.2.3", False),
    ],
)
def test_only_a_final_tag_of_the_shared_build_workflow_signs(identity, admitted):
    (attestor,) = spec("lite")["attestors"]
    pattern = attestor["cosign"]["keyless"]["identities"][0]["subjectRegExp"]
    assert pattern.startswith("^") and pattern.endswith("$")
    assert matches(pattern, identity) is admitted


OWN = "https://github.com/Acme/Shop/.github/workflows/reusable-build.yml"


@pytest.mark.parametrize(
    ("identity", "admitted"),
    [
        (f"{OWN}@refs/heads/main", True),
        (f"{OWN}@refs/tags/v1", True),
        (f"{OWN}@refs/heads/feature", False),
        (f"{OWN.replace('Acme/Shop', 'Acme/Other')}@refs/heads/main", False),
        (f"{OWN}@refs/heads/main\n", False),
    ],
)
def test_the_own_signer_is_as_the_template_has_it(identity, admitted):
    pattern = spec("lite", True)["attestors"][1]["cosign"]["keyless"]["identities"][0]
    assert matches(pattern["subjectRegExp"], identity) is admitted


@pytest.mark.parametrize("profile", PROFILES)
def test_the_kind_variant_differs_only_in_signer_and_registry(profile):
    files = admission_policy.render(profile, "Acme/Shop", False)
    real = yaml.safe_load(files["verify-images.yaml"])
    test = kind_variant.variant(real, "ghcr.io/acme/shop/", "reg:5000/p/", {"platform": "KEY"})
    assert test["spec"].pop("attestors") == [
        {
            "name": "platform",
            "cosign": {
                "key": {"data": "KEY"},
                "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True},
            },
        }
    ]
    real["spec"].pop("attestors")
    assert "ghcr.io" not in json.dumps(test)
    assert json.dumps(test).replace("reg:5000/p/", "ghcr.io/acme/shop/") == json.dumps(real)


def test_the_kind_variant_has_no_key_for_a_second_signer():
    real = yaml.safe_load(admission_policy.render("lite", "Acme/Shop", True)["verify-images.yaml"])
    with pytest.raises(KeyError):
        kind_variant.variant(real, "ghcr.io/acme/shop/", "reg:5000/p/", {"platform": "KEY"})


def alias(repository="Acme/Shop"):
    files = admission_policy.render("standard", repository, False)
    return yaml.safe_load(files["deny-image-aliases.yaml"])


def test_the_path_is_matched_with_the_project_s_name_escaped_and_written_once():
    found = alias("Acme/a.b")["spec"]
    text = json.dumps([found["variables"], found["validations"]])
    pattern = r"r'^(ghcr\.io|docker\.pkg\.github\.com)\.?(:[0-9]+)?/acme/a\.b/'"
    assert text.count(json.dumps(pattern)[1:-1]) == 1, text
    assert len({v["message"] for v in found["validations"]}) == 2
    assert "volumes" in json.dumps(found["variables"])


def test_the_kind_alias_policy_differs_only_in_the_registry():
    real = alias()
    test = kind_variant.alias(real["metadata"]["name"], "reg:5000", "p")
    text = json.dumps(real).replace("ghcr.io/acme/shop/", "reg:5000/p/")
    old = r"(ghcr\.io|docker\.pkg\.github\.com)\.?(:[0-9]+)?/acme/shop/"
    new = r"(reg)\.?(:[0-9]+)?/p/"
    assert text.replace(json.dumps(old)[1:-1], json.dumps(new)[1:-1]) == json.dumps(test)


def test_every_predicate_is_the_test_summary_or_a_kind_of_the_image_workflow():
    gates = admission_policy.gate_planner.load_gates()
    for path in (ROOT / "policy" / "predicates").glob("*.schema.json"):
        kind = path.name.removesuffix(".schema.json")
        assert kind == "test-summary" or image_release.KINDS.get(kind) in gates, kind


def test_a_predicate_without_a_gate_is_not_left_out_silently(tmp_path, monkeypatch):
    shutil.copytree(ROOT / "policy" / "predicates", tmp_path, dirs_exist_ok=True)
    (tmp_path / "licences-extra.schema.json").write_text('{"$id": "https://example.invalid/x"}')
    monkeypatch.setattr(admission_policy, "PREDICATES", tmp_path)
    with pytest.raises(admission_policy.gate_planner.PlanError, match="licences-extra"):
        admission_policy.statements("lite")


def test_the_kind_proof_tries_the_own_signer_and_what_it_must_not_open():
    found = {case: refusal for case, _, _, refusal in kind_proof.own_signer_cases()}
    assert [case for case, refusal in found.items() if refusal is None] == ["own", "platform"]
    assert found["own-no-provenance"] == found["other-key"] == kind_proof.NO_SIGNATURE
    pods = {case: refusal for case, _, refusal in kind_proof.own_signer_pods("reg:5000")}
    assert pods["own-and-platform"] is None
    assert pods["own-and-unsigned"] == kind_proof.NO_SIGNATURE


def test_the_kind_proof_has_the_cases_of_the_security_review():
    found = {case: refusal for case, _, _, refusal in kind_proof.cases("standard")}
    assert found["foreign-failed-statement"] is None
    assert found["no-signature"] == kind_proof.OBSERVE
    for case in ("weak-profile-scan", "candidate-scan", "no-result-field-scan"):
        assert "vulnerability-scan statement" in found[case]
    pods = {case: refusal for case, _, refusal, _ in kind_proof.pod_cases("reg:5000", "sha256:0")}
    assert [case for case, refusal in pods.items() if refusal is None] == [
        "tag-and-digest",
        "volume-foreign",
    ]
    assert len(pods) == 7


def test_an_observed_case_never_fails_the_run():
    done = subprocess.CompletedProcess([], 1, "", "no")
    assert kind_proof.judge(done, "x", "p", kind_proof.OBSERVE) is None


def test_kyverno_judges_the_alias_policy():
    pinned = ROOT / ".tools" / "bin" / "kyverno"
    kyverno = str(pinned) if pinned.exists() else shutil.which("kyverno")
    if not kyverno:
        pytest.skip("kyverno is not installed (make tools)")
    done = subprocess.run(
        [kyverno, "test", str(ROOT / "policy" / "tests" / "kyverno"), "--require-tests"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "16 tests passed and 0 tests failed" in done.stdout


ENVIRONMENTS = ("preview", "dev", "qa", "prod")
# (profile, environment): the level. Written out, so that a lowered environments.yaml is red.
LEVELS = {
    "lite": ("lite", "lite", "standard", "production"),
    "standard": ("standard", "standard", "standard", "production"),
    "production": ("production", "production", "production", "production"),
}
STRICTER = [("lite", "qa"), ("lite", "prod"), ("standard", "prod")]


def options(environment, *namespaces):
    found = ["--environment", environment]
    for one in namespaces or (f"shop-{environment}",):
        found += ["--namespace", one]
    return found


def generate(profile, out, *extra):
    args = ["--profile", profile, "--repository", "Acme/Shop", "--out", str(out)]
    done = run(*args, *extra)
    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
    return {path.name: path.read_text() for path in out.iterdir()}


@pytest.mark.parametrize("profile", PROFILES)
def test_the_level_is_the_stricter_of_profile_and_environment(profile):
    floors = admission_policy.load_environments()
    found = tuple(admission_policy.level(profile, one, floors) for one in ENVIRONMENTS)
    assert found == LEVELS[profile]
    ranks = [admission_policy.gate_planner.PROFILES.index(one) for one in found]
    assert ranks == sorted(ranks)


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("environment", ENVIRONMENTS)
def test_a_third_policy_only_when_stricter_and_the_two_others_stay(tmp_path, profile, environment):
    plain = generate(profile, tmp_path / "plain")
    found = generate(profile, tmp_path / "with", *options(environment))
    third = found.pop(f"verify-images-{environment}.yaml", None)
    assert found == plain
    assert (third is not None) == ((profile, environment) in STRICTER)


@pytest.mark.parametrize(("profile", "environment"), STRICTER)
def test_the_golden_third_policy(tmp_path, profile, environment):
    name = f"verify-images-{environment}.yaml"
    found = generate(profile, tmp_path, *options(environment, f"shop-{environment}", "shop-2"))
    assert found[name] == (GOLDEN / profile / name).read_text()


@pytest.mark.parametrize(("profile", "environment"), STRICTER)
def test_the_third_policy_is_the_level_s_policy_for_the_named_namespaces(profile, environment):
    level = LEVELS[profile][ENVIRONMENTS.index(environment)]
    files = admission_policy.render(profile, "Acme/Shop", False, environment, ["a", "b"])
    found = yaml.safe_load(files[f"verify-images-{environment}.yaml"])
    selector = found["spec"]["matchConstraints"].pop("namespaceSelector")
    assert selector == {
        "matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["a", "b"]}
        ]
    }
    plain = yaml.safe_load(admission_policy.render(level, "Acme/Shop", False)["verify-images.yaml"])
    name = found["metadata"].pop("name")
    assert name.startswith(f"verify-images-{environment}-")
    assert name != plain["metadata"].pop("name")
    hint = f"{environment} asks for the profile {level}: set it in project.yaml and release again"
    wanted = sorted(
        (one["expression"], one["message"].replace(f"is not of the profile {level}", "HINT"))
        for one in plain["spec"].pop("validations")
    )
    got = found["spec"].pop("validations")
    assert sorted(
        (one["expression"], re.sub(f"the [a-z-]+ statement HINT|{hint}", "HINT", one["message"]))
        for one in got
    ) == sorted((e, re.sub("the [a-z-]+ statement HINT", "HINT", m)) for e, m in wanted)
    assert found == plain
    # The first refusal of an image of a weaker profile names what to do: the test summary is
    # judged before the statements that such an image does not have.
    of_statements = [one["message"] for one in got[3:]]
    assert of_statements[:3] == [
        "no test-summary statement (docs/admission.md)",
        "the test-summary statement does not say passed (docs/admission.md)",
        f"{hint} (docs/admission.md)",
    ]


def test_the_third_policy_s_name_fits_and_is_the_project_s_own():
    repositories = ("Acme/a-b", "Acme/a.b", "Acme/" + "x" * 90)
    names = [
        admission_policy.environment_name(one, environment)
        for one in repositories
        for environment in ENVIRONMENTS
    ]
    assert len(set(names)) == 12
    assert all(len(name) <= 63 and not name.endswith("-") for name in names)


def test_the_own_signer_stays_in_the_third_policy_of_qa():
    files = admission_policy.render("lite", "Acme/Shop", True, "qa", ["shop-qa"])
    found = yaml.safe_load(files["verify-images-qa.yaml"])["spec"]
    assert [one["name"] for one in found["attestors"]] == ["platform", "own"]


def test_stdout_holds_the_third_policy_too():
    done = run("--profile", "lite", "--repository", "Acme/Shop", *options("qa"))
    assert done.returncode == 0, done.stderr
    kinds = [doc["kind"] for doc in yaml.safe_load_all(done.stdout)]
    assert kinds == ["ImageValidatingPolicy", "ValidatingPolicy", "ImageValidatingPolicy"]


@pytest.mark.parametrize(
    "args",
    [
        ("--environment", "stage", "--namespace", "shop"),
        ("--environment", "production", "--namespace", "shop"),
        ("--environment", "qa"),
        ("--namespace", "shop"),
        ("--environment", "qa", "--environment", "prod", "--namespace", "shop"),
        ("--environment", "qa", "--namespace", "Shop"),
        ("--environment", "qa", "--namespace", "shop_qa"),
        ("--environment", "qa", "--namespace", "shop\n"),
        ("--environment", "qa", "--namespace", "shop-"),
        ("--environment", "qa", "--namespace", ""),
        ("--environment", "qa", "--namespace", "x" * 64),
        ("--environment", "qa", "--namespace", "shop", "--namespace", "shop"),
        ("--environment", "", "--namespace", "shop"),
        ("--environment", "prod", "--namespace", "shop", "--accept-own-signer"),
    ],
)
def test_bad_environment_options_are_refused_with_one_line(tmp_path, args):
    out = str(tmp_path / "o")
    done = run("--profile", "lite", "--repository", "Acme/Shop", "--out", out, *args)
    assert (done.returncode, done.stdout) == (2, "")
    assert len(done.stderr.splitlines()) == 1
    assert done.stderr.startswith("admission_policy: ")
    assert not (tmp_path / "o").exists()


def test_a_stale_third_file_of_the_same_environment_is_removed_and_nothing_else(tmp_path):
    keep = ["verify-images-prod.yaml", "verify-images-dev.yaml", "other.yaml"]
    for name in ["verify-images-qa.yaml", *keep]:
        (tmp_path / name).write_text("old")
    found = generate("standard", tmp_path, *options("qa"))
    assert sorted(found) == sorted([*FILES, *keep])
    assert all(found[name] == "old" for name in keep)


def test_without_an_environment_no_file_is_removed(tmp_path):
    (tmp_path / "verify-images-qa.yaml").write_text("old")
    assert generate("standard", tmp_path)["verify-images-qa.yaml"] == "old"


GOOD = "environments: {preview: lite, dev: lite, qa: standard, prod: production}\n"


@pytest.mark.parametrize(
    "text",
    [
        GOOD.replace("qa: standard", "qa: strict"),
        GOOD.replace("qa: standard, ", ""),
        GOOD.replace("qa: standard", "qa: standard, stage: lite"),
        GOOD.replace("qa: standard", "qa: standard, qa: lite"),
        GOOD.replace("qa: standard", "qa: [standard]"),
        GOOD + "other: 1\n",
        "environments: []\n",
        "",
    ],
)
def test_the_environments_file_is_read_strictly(tmp_path, monkeypatch, text):
    path = tmp_path / "environments.yaml"
    path.write_text(GOOD)
    monkeypatch.setattr(admission_policy, "ENVIRONMENTS", path)
    assert admission_policy.load_environments()["qa"] == "standard"
    path.write_text(text)
    with pytest.raises(admission_policy.gate_planner.PlanError, match="environments.yaml"):
        admission_policy.load_environments()


def test_the_kind_proof_tries_each_level_in_each_environment():
    found = kind_proof.environment_cases()
    assert len(found) == len(set(found)) == 24
    answers = {(profile, place, case): refusal for profile, place, case, refusal in found}
    places = ("dev", "qa", "prod", "default")
    admitted = {
        "lite": ["dev", "default"],
        "standard": ["dev", "qa", "default"],
        "production": ["dev", "qa", "prod", "default"],
    }
    for profile in PROFILES:
        assert [p for p in places if answers[profile, p, "good"] is None] == admitted[profile]
        for place in places:
            assert answers[profile, place, "unsigned"] == kind_proof.NO_SIGNATURE
    assert "qa asks for the profile standard" in answers["lite", "qa", "good"]
    assert "prod asks for the profile production" in answers["standard", "prod", "good"]


# The modes, the fences and the second rule.
DIGEST = "sha256:" + "a" * 64
HELPER = f"docker.io/library/postgres@{DIGEST}"
QA = options("qa", "shop-qa")
FENCE = ["--only-namespaces", *QA]
IMAGES = [*QA, "--allow-below", "ghcr.io/acme/", "--allow-image", HELPER]
VARIANTS = {
    "audit": ["--mode", "audit", "--namespace-label", "example.com/image-rules=on", *FENCE],
    "unreachable-allow": ["--unreachable", "allow"],
    "allow-images": IMAGES,
}


def documents(*extra, profile="standard"):
    done = run("--profile", profile, "--repository", "Acme/Shop", *extra)
    assert done.returncode == 0, done.stderr
    return list(yaml.safe_load_all(done.stdout))


@pytest.mark.parametrize("case", VARIANTS)
def test_the_golden_files_of_the_options(tmp_path, case):
    found = generate("standard", tmp_path, *VARIANTS[case])
    golden = {path.name: path.read_text() for path in (GOLDEN / case).iterdir()}
    assert found == golden


def test_the_defaults_named_give_today_s_output():
    plain = run("--profile", "standard", "--repository", "Acme/Shop").stdout
    named = run(
        *("--profile", "standard", "--repository", "Acme/Shop"),
        *("--mode", "enforce", "--unreachable", "refuse"),
    )
    assert named.stdout == plain


def test_audit_reports_lets_pods_start_and_changes_no_image():
    images, aliases = (doc["spec"] for doc in documents("--mode", "audit"))
    for found in (images, aliases):
        assert found["validationActions"] == ["Audit"]
        assert found["failurePolicy"] == "Ignore"
        assert found["webhookConfiguration"] == {"timeoutSeconds": 5}
    assert images["validationConfigurations"] == {
        "mutateDigest": False,
        "verifyDigest": False,
        "required": True,
    }


@pytest.mark.parametrize(("value", "policy"), [("refuse", "Fail"), ("allow", "Ignore")])
def test_unreachable_sets_the_failure_policy_and_nothing_else(value, policy):
    plain = documents()
    found = documents("--unreachable", value)
    for one, other in zip(found, plain, strict=True):
        assert one["spec"].pop("failurePolicy") == policy
        other["spec"].pop("failurePolicy")
        assert one == other


def test_the_webhook_timeout_is_an_option_of_both_modes():
    for extra in ((), ("--mode", "audit")):
        for doc in documents(*extra, "--webhook-timeout", "12"):
            assert doc["spec"]["webhookConfiguration"] == {"timeoutSeconds": 12}


@pytest.mark.parametrize("profile", PROFILES)
def test_only_namespaces_fences_every_policy_and_names_it_for_the_environment(tmp_path, profile):
    found = generate(profile, tmp_path, "--only-namespaces", *options("qa", "a", "b"))
    assert sorted(found) == ["deny-image-aliases-qa.yaml", "verify-images-qa.yaml"]
    plain = generate(profile, tmp_path / "plain")
    for text in found.values():
        doc = yaml.safe_load(text)
        assert doc["spec"]["matchConstraints"]["namespaceSelector"] == {
            "matchExpressions": [
                {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["a", "b"]}
            ]
        }
        name = doc["metadata"]["name"]
        assert "-qa-" in name and len(name) <= 63
        assert all(name not in other for other in plain.values())
    level = admission_policy.level(profile, "qa", admission_policy.load_environments())
    assert f"orValue('') == '{level}'" in found["verify-images-qa.yaml"]
    assert ("qa asks for the profile" in found["verify-images-qa.yaml"]) == (level != profile)


def test_the_label_is_a_second_fence_of_every_policy():
    label = ("--namespace-label", "example.com/image-rules=on")
    for extra in ((), ("--only-namespaces", *options("prod"))):
        for doc in documents(*label, *extra, profile="lite"):
            selector = doc["spec"]["matchConstraints"]["namespaceSelector"]
            assert selector["matchLabels"] == {"example.com/image-rules": "on"}


def rule(*extra):
    found = documents(*IMAGES, *extra)
    assert [doc["kind"] for doc in found[-2:]] == [
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
    ]
    return found[-2], found[-1]


def test_the_second_rule_is_kubernetes_own_and_fails_closed():
    policy, binding = rule()
    assert policy["apiVersion"] == binding["apiVersion"] == "admissionregistration.k8s.io/v1"
    assert policy["spec"]["failurePolicy"] == "Fail"
    (match,) = policy["spec"]["matchConstraints"]["resourceRules"]
    assert match["resources"] == ["pods", "pods/ephemeralcontainers"]
    assert match["operations"] == ["CREATE", "UPDATE"]
    text = json.dumps(policy["spec"]["variables"])
    for field in ("containers", "initContainers", "ephemeralContainers", "volumes"):
        assert field in text
    assert "ghcr.io/acme/" in text and HELPER in text
    assert binding["spec"]["policyName"] == policy["metadata"]["name"]
    assert binding["spec"]["validationActions"] == ["Deny"]
    assert binding["spec"]["matchResources"]["namespaceSelector"]["matchExpressions"] == [
        {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["shop-qa"]}
    ]


def test_the_second_rule_follows_the_mode_and_the_label_but_not_unreachable():
    policy, binding = rule("--only-namespaces", "--mode", "audit", "--namespace-label", "a=b")
    assert policy["spec"]["failurePolicy"] == "Fail"
    assert binding["spec"]["validationActions"] == ["Warn", "Audit"]
    assert binding["spec"]["matchResources"]["namespaceSelector"]["matchLabels"] == {"a": "b"}
    found = rule("--only-namespaces", "--unreachable", "allow")
    assert found[0]["spec"]["failurePolicy"] == "Fail"


def test_the_second_rule_is_written_only_when_asked_for(tmp_path):
    assert "allow-images-qa.yaml" not in generate("standard", tmp_path / "a", *QA)
    found = generate("standard", tmp_path / "b", *QA, "--allow-image", HELPER)
    assert "allow-images-qa.yaml" in found


@pytest.mark.parametrize(
    "args",
    [
        ("--mode", "warn"),
        ("--unreachable", "ignore"),
        ("--mode", "audit", "--unreachable", "refuse"),
        ("--webhook-timeout", "0"),
        ("--webhook-timeout", "31"),
        ("--webhook-timeout", "5s"),
        ("--only-namespaces",),
        ("--namespace-label", "noequals"),
        ("--namespace-label", "a=b c"),
        ("--namespace-label", "a b=c"),
        ("--namespace-label", "=c"),
        ("--namespace-label", "a=b\n"),
        ("--allow-below", "ghcr.io/acme/"),
        ("--allow-image", HELPER),
        (*QA, "--allow-below", "ghcr.io/acme"),
        (*QA, "--allow-below", "acme/"),
        (*QA, "--allow-below", "ghcr.io/ac'me/"),
        (*QA, "--allow-below", "ghcr.io//"),
        (*QA, "--allow-below", "ghcr.io/acme/\n"),
        (*QA, "--allow-image", "docker.io/library/postgres:17"),
        (*QA, "--allow-image", f"docker.io/library/postgres@{DIGEST}\n"),
        (*QA, "--allow-image", "x@sha256:abc"),
    ],
)
def test_bad_options_of_the_modes_and_the_fences_are_refused(tmp_path, args):
    out = str(tmp_path / "o")
    done = run("--profile", "lite", "--repository", "Acme/Shop", "--out", out, *args)
    assert (done.returncode, done.stdout) == (2, "")
    assert len(done.stderr.splitlines()) == 1
    assert done.stderr.startswith("admission_policy: ")
    assert not (tmp_path / "o").exists()


def test_audit_and_refuse_says_why():
    done = run(
        *("--profile", "lite", "--repository", "Acme/Shop"),
        *("--mode", "audit", "--unreachable", "refuse"),
    )
    assert "audit" in done.stderr and "allow" in done.stderr


def test_the_kind_proof_tries_every_way_round_the_second_rule():
    found = {case: admitted for case, _, admitted in kind_modes.rule_cases("x@sha256:0")}
    assert [case for case, admitted in found.items() if admitted] == [
        "below-with-digest",
        "below-tag-and-digest",
        "listed-helper",
        "image-volume-below",
    ]
    for case in ("init-container", "image-volume", "no-registry", "longer-name"):
        assert found[case] is False


def test_the_kind_proof_reads_a_webhook_s_namespaces_as_the_api_server_does():
    selector = {
        "matchExpressions": [{"key": "name", "operator": "NotIn", "values": ["kyverno"]}],
        "matchLabels": {"a": "b"},
    }
    assert kind_modes.matches(None, {})
    assert kind_modes.matches(selector, {"name": "shop", "a": "b"})
    assert not kind_modes.matches(selector, {"name": "kyverno", "a": "b"})
    assert not kind_modes.matches(selector, {"name": "shop"})


# Without --only-namespaces every run writes the same cluster-wide policies.
LOOSENING = [
    ("--mode", "audit"),
    ("--unreachable", "allow"),
    ("--namespace-label", "a=b"),
    ("--webhook-timeout", "5"),
]


@pytest.mark.parametrize("extra", LOOSENING)
def test_an_environment_s_run_cannot_change_the_shared_policies(tmp_path, extra):
    out = str(tmp_path / "o")
    args = ("--profile", "lite", "--repository", "Acme/Shop", "--out", out, *options("dev"))
    done = run(*args, *extra)
    assert (done.returncode, done.stdout) == (2, "")
    assert len(done.stderr.splitlines()) == 1
    option = " ".join(extra) if extra[0] in ("--mode", "--unreachable") else extra[0]
    assert f"{option} needs --only-namespaces" in done.stderr
    assert "every namespace" in done.stderr
    assert not (tmp_path / "o").exists()
    assert run(*args, *extra, "--only-namespaces").returncode == 0


@pytest.mark.parametrize("fence", [["--only-namespaces"], []])
def test_a_dev_audit_run_leaves_prod_s_files_as_they_were(tmp_path, fence):
    before = generate("lite", tmp_path, *fence, *options("prod"))
    after = generate("lite", tmp_path, "--only-namespaces", "--mode", "audit", *options("dev"))
    assert {name: after[name] for name in before} == before
    assert len(after) == len(before) + 2
    for text in before.values():
        assert yaml.safe_load(text)["spec"]["validationActions"] == ["Deny"]
    names = {yaml.safe_load(text)["metadata"]["name"] for text in after.values()}
    assert len(names) == len(after)
