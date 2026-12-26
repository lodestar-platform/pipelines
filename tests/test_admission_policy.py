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
