"""The deletion guard: what a change removes, and when that needs an approval."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "deletion_guard.py"
ACTION = ROOT / ".github" / "actions" / "check-deletions" / "action.yml"
LABEL = "lodestar-platform.github.io/protected"
REASON = "retire the old worker"
OPTIONS = "argocd.argoproj.io/sync-options"
KEEP = "helm.sh/resource-policy"


def obj(name, kind="ConfigMap", api="v1", namespace="team-a", labels=None, notes=None):
    metadata = {"name": name}
    if namespace:
        metadata["namespace"] = namespace
    if labels:
        metadata["labels"] = labels
    if notes:
        metadata["annotations"] = notes
    return {"apiVersion": api, "kind": kind, "metadata": metadata}


def many(count, prefix="c"):
    return [obj(f"{prefix}{number}") for number in range(count)]


def write(folder: Path, files) -> Path:
    """A set: a list of objects in one file, or {relative path: list of objects or text}."""
    if isinstance(files, list):
        files = {"all.yaml": files}
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else yaml.safe_dump_all(content)
        path.write_text(text)
    return folder


class Run:
    def __init__(self, result, outputs: str, summary: str):
        self.code = result.returncode
        self.out = result.stdout
        self.err = result.stderr
        self.summary = summary
        self.outputs = parse_outputs(outputs)
        self.verdict = self.outputs.get("verdict")
        self.removed = self.outputs.get("removed")
        self.text = self.outputs.get("text", "")


def parse_outputs(written: str) -> dict:
    found, lines = {}, written.split("\n")
    while lines:
        line = lines.pop(0)
        if "<<" in line:
            key, _, end = line.partition("<<")
            body = []
            while (part := lines.pop(0)) != end:
                body.append(part)
            found[key] = "\n".join(body)
        elif line:
            key, _, value = line.partition("=")
            found[key] = value
    return found


def guard(tmp_path: Path, old=None, new=None, **settings) -> Run:
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8"}
    if old is not None:
        env["OLD_SET"] = str(write(tmp_path / "old", old))
    if new is not None:
        env["NEW_SET"] = str(write(tmp_path / "new", new))
    env.update({key.upper(): str(value) for key, value in settings.items()})
    for key, name in (("GITHUB_OUTPUT", "out"), ("GITHUB_STEP_SUMMARY", "summary")):
        (tmp_path / name).write_text("")
        env[key] = str(tmp_path / name)
    result = subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return Run(result, (tmp_path / "out").read_text(), (tmp_path / "summary").read_text())


def fine(run: Run, removed: int, verdict="fine"):
    assert (run.code, run.verdict, run.removed) == (0, verdict, str(removed)), run.out + run.err


def missing(run: Run, removed: int, why: str):
    assert (run.code, run.verdict, run.removed) == (1, "approval-missing", str(removed)), run.out
    assert why in run.text, run.text


def refused(run: Run, why: str):
    assert (run.code, run.verdict) == (1, "refused"), run.out + run.err
    assert why in run.text, run.text


def cannot_tell(run: Run, why: str):
    assert (run.code, run.verdict, run.removed) == (2, "cannot-tell", ""), run.out + run.err
    assert why in run.text, run.text


# --- the counts, at their edges


def test_nothing_removed_is_fine(tmp_path):
    fine(guard(tmp_path, many(3), many(4)), 0)


@pytest.mark.parametrize(("count", "code"), [(10, 0), (11, 1)])
def test_more_than_ten_objects_need_an_approval(tmp_path, count, code):
    run = guard(tmp_path, many(100), many(100)[count:])
    assert (run.code, run.removed) == (code, str(count)), run.out
    assert ("more than 10 objects" in run.text) == bool(code)


@pytest.mark.parametrize(
    ("before", "gone", "code"),
    [(4, 1, 0), (8, 2, 0), (40, 10, 0), (3, 1, 1), (7, 2, 1), (39, 10, 1), (1, 1, 1)],
)
def test_more_than_a_quarter_of_an_app_needs_an_approval(tmp_path, before, gone, code):
    new = many(before)[gone:] + [obj("other", "Secret")]
    run = guard(tmp_path, many(before), new)
    assert (run.code, run.removed) == (code, str(gone)), run.out
    assert ("more than 25% of the app" in run.text) == bool(code)


def test_an_added_object_does_not_make_the_share_smaller(tmp_path):
    missing(guard(tmp_path, many(3), many(3)[1:] + many(50, "n")), 1, "more than 25%")


def two_apps(a, b):
    return {"one/all.yaml": a, "two/all.yaml": b}


APPS = "one=first\ntwo=second"


def test_the_share_is_counted_for_each_app(tmp_path):
    old = two_apps(many(3, "a"), many(100, "b"))
    new = two_apps(many(3, "a")[1:], many(100, "b"))
    missing(guard(tmp_path, old, new, apps=APPS), 1, "app first")


def test_without_the_mapping_the_whole_set_is_one_app(tmp_path):
    old = two_apps(many(3, "a"), many(100, "b"))
    fine(guard(tmp_path, old, two_apps(many(3, "a")[1:], many(100, "b"))), 1)


def test_the_longest_folder_wins(tmp_path):
    old = {"x/a.yaml": many(10, "a"), "x/y/b.yaml": many(2, "b")}
    new = {"x/a.yaml": many(10, "a"), "x/y/b.yaml": many(1, "b")}
    missing(guard(tmp_path, old, new, apps="x=outer\nx/y/=inner"), 1, "app inner")


def test_a_folder_is_not_a_prefix_of_a_name(tmp_path):
    old = {"ab/a.yaml": many(2)}
    cannot_tell(guard(tmp_path, old, old, apps="a=first"), "belongs to no app")


def test_an_object_outside_every_app_is_cannot_tell(tmp_path):
    old = {"one/a.yaml": many(2, "a"), "three.yaml": many(2, "t")}
    cannot_tell(guard(tmp_path, old, old, apps="one=first"), "three.yaml")


def test_the_root_folder_takes_the_rest(tmp_path):
    old = {"one/a.yaml": many(2, "a"), "three.yaml": many(2, "t")}
    fine(guard(tmp_path, old, old, apps="one=first\n.=rest"), 0)


@pytest.mark.parametrize(
    "apps",
    ["one", "=first", "one=", "/one=first", "one/../two=first", "one=a b", "one=a\none=b"],
)
def test_a_wrong_mapping_is_cannot_tell(tmp_path, apps):
    cannot_tell(guard(tmp_path, many(2), many(2), apps=apps), "apps")


def test_two_folders_may_be_one_app(tmp_path):
    old = {"one/a.yaml": many(2, "a"), "two/b.yaml": many(2, "b")}
    new = {"one/a.yaml": many(2, "a")[1:], "two/b.yaml": many(2, "b")}
    fine(guard(tmp_path, old, new, apps="one=same\ntwo=same"), 1)


def test_a_move_to_another_app_counts_for_the_app_it_leaves(tmp_path):
    old = two_apps(many(3, "a"), many(3, "b"))
    new = two_apps(many(3, "a")[1:], many(3, "b") + [many(1, "a")[0]])
    run = guard(tmp_path, old, new, apps=APPS)
    missing(run, 1, "app first")
    assert "moved" in run.text


# --- protected kinds and the label

KINDS = [
    ("Namespace", "v1"),
    ("PersistentVolumeClaim", "v1"),
    ("StatefulSet", "apps/v1"),
    ("CustomResourceDefinition", "apiextensions.k8s.io/v1"),
    ("Application", "argoproj.io/v1alpha1"),
    ("AppProject", "argoproj.io/v1alpha1"),
]


@pytest.mark.parametrize(("kind", "api"), KINDS)
def test_a_protected_kind_needs_an_approval(tmp_path, kind, api):
    old = many(20) + [obj("kept", kind, api)]
    missing(guard(tmp_path, old, many(20)), 1, "protected")


@pytest.mark.parametrize("value", ["true", "false", ""])
def test_an_object_with_the_label_needs_an_approval(tmp_path, value):
    old = many(20) + [obj("kept", labels={LABEL: value})]
    missing(guard(tmp_path, old, many(20)), 1, "protected")


def test_the_label_is_read_in_the_old_set_only(tmp_path):
    old = many(20) + [obj("gone")]
    fine(guard(tmp_path, old, many(20)[:19] + [obj("c19", labels={LABEL: "true"})]), 1)


def test_the_labels_name_is_an_input(tmp_path):
    old = many(20) + [obj("kept", labels={"example.org/keep": "true"})]
    fine(guard(tmp_path, old, many(20)), 1)
    missing(guard(tmp_path, old, many(20), protected_label="example.org/keep"), 1, "protected")


def test_an_empty_label_name_is_cannot_tell(tmp_path):
    cannot_tell(guard(tmp_path, many(2), many(2), protected_label=""), "protected-label")


@pytest.mark.parametrize(
    ("before", "after", "what"),
    [
        ({"labels": {LABEL: "true"}}, {}, "label"),
        ({"labels": {LABEL: "true"}}, {"labels": {LABEL: "false"}}, "label"),
        ({"notes": {OPTIONS: "Prune=false,Delete=false"}}, {}, "Prune=false"),
        ({"notes": {OPTIONS: "Prune=false, Delete=false"}}, {"notes": {OPTIONS: "Prune=false"}},
         "Delete=false"),
        ({"notes": {OPTIONS: "Delete=false,Prune=false"}}, {"notes": {OPTIONS: "Delete=false"}},
         "Prune=false"),
        ({"notes": {OPTIONS: "Prune=false"}}, {"notes": {OPTIONS: "Prune=confirm"}}, "Prune=false"),
        ({"notes": {OPTIONS: "Prune=confirm"}}, {}, "Prune=confirm"),
        ({"notes": {OPTIONS: "Delete=confirm"}}, {}, "Delete=confirm"),
        ({"notes": {KEEP: "keep"}}, {}, "resource-policy"),
        ({"notes": {KEEP: " Keep "}}, {}, "resource-policy"),
        ({"labels": {LABEL: "None"}}, {}, "label"),
        ({"notes": {KEEP: "keep"}}, {"notes": {KEEP: "delete"}}, "resource-policy"),
    ],
)  # fmt: skip
def test_protection_removed_needs_an_approval(tmp_path, before, after, what):
    run = guard(tmp_path, many(20) + [obj("kept", **before)], many(20) + [obj("kept", **after)])
    missing(run, 1, "protection removed")
    assert what in run.text


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("Prune=false,Delete=false", "Delete=false,ServerSideApply=true,Prune=false"),
        ("Prune=confirm,Delete=confirm", "Prune=false,Delete=false"),
    ],
)
def test_protection_that_stays_or_grows_is_fine(tmp_path, before, after):
    old, new = obj("kept", notes={OPTIONS: before}), obj("kept", notes={OPTIONS: after})
    fine(guard(tmp_path, [old], [new]), 0)


def test_protection_removed_counts_for_the_ten(tmp_path):
    kept = [obj(f"k{n}", notes={KEEP: "keep"}) for n in range(5)]
    old = many(100) + kept
    new = many(100)[6:] + [obj(f"k{n}") for n in range(5)]
    missing(guard(tmp_path, old, new), 11, "more than 10 objects")


# --- the empty set, emptied apps and decommission


@pytest.mark.parametrize("settings", [{}, {"allow_deletions": REASON}])
def test_an_empty_new_set_is_always_refused(tmp_path, settings):
    refused(guard(tmp_path, many(2), {}, **settings), "the new set is empty")


def test_a_new_set_of_comments_only_is_empty(tmp_path):
    refused(guard(tmp_path, many(2), {"a.yaml": "# nothing\n---\n"}), "the new set is empty")


@pytest.mark.parametrize("new_folder", [{}, {"two/all.yaml": "# nothing\n"}])
def test_an_emptied_app_is_always_refused(tmp_path, new_folder):
    old = two_apps(many(9, "a"), many(1, "b"))
    new = {"one/all.yaml": many(9, "a"), **new_folder}
    run = guard(tmp_path, old, new, apps=APPS, allow_deletions=REASON)
    refused(run, "app second has no object left")


def test_decommission_lifts_the_refusal_and_nothing_else(tmp_path):
    old = two_apps(many(9, "a"), many(1, "b"))
    new = {"one/all.yaml": many(9, "a")}
    missing(guard(tmp_path, old, new, apps=APPS, decommission="second"), 1, "more than 25%")
    run = guard(tmp_path, old, new, apps=APPS, decommission="second", allow_deletions=REASON)
    fine(run, 1, "approved")
    assert "decommission: second" in run.text


def test_decommission_of_the_only_app_lets_the_set_be_empty(tmp_path):
    run = guard(tmp_path, many(2), {}, apps=".=shop", decommission="shop", allow_deletions=REASON)
    fine(run, 2, "approved")


@pytest.mark.parametrize("name", ["first", "secon", "Second", "gone"])
def test_decommission_needs_the_exact_name_of_an_emptied_app(tmp_path, name):
    old = two_apps(many(9, "a"), many(1, "b"))
    new = {"one/all.yaml": many(9, "a")}
    run = guard(tmp_path, old, new, apps=APPS, decommission=name, allow_deletions=REASON)
    refused(run, "decommission")


@pytest.mark.parametrize("apps", [APPS, ""])
def test_decommission_that_empties_nothing_is_refused(tmp_path, apps):
    old = two_apps(many(9, "a"), many(1, "b"))
    refused(guard(tmp_path, old, old, apps=apps, decommission="second"), "no emptied app")


THREE = "one=first\ntwo=second\nthree=third"


def three_apps(a, b, c):
    return {"one/all.yaml": a, "two/all.yaml": b, "three/all.yaml": c}


@pytest.mark.parametrize("names", ["second third", "third second", " second  third ", "second\nthird"])
def test_decommission_takes_several_names(tmp_path, names):
    old = three_apps(many(9, "a"), many(1, "b"), many(2, "c"))
    new = {"one/all.yaml": many(9, "a")}
    missing(guard(tmp_path, old, new, apps=THREE, decommission=names), 3, "more than 25%")
    run = guard(tmp_path, old, new, apps=THREE, decommission=names, allow_deletions=REASON)
    fine(run, 3, "approved")
    for name in names.split():
        assert name in next(line for line in run.text.splitlines() if "decommission: " in line)


def test_decommission_of_every_app_lets_the_set_be_empty(tmp_path):
    old = two_apps(many(2, "a"), many(2, "b"))
    run = guard(tmp_path, old, {}, apps=APPS, decommission="first second", allow_deletions=REASON)
    fine(run, 4, "approved")


@pytest.mark.parametrize(
    ("names", "why"),
    [
        ("second", "app third has no object left"),
        ("second third first", "decommission names first, which is no emptied app"),
        ("second third gone", "decommission names gone, which is no emptied app"),
        ("second,third", "which is no emptied app"),
    ],
)
def test_several_names_must_be_exactly_the_emptied_apps(tmp_path, names, why):
    old = three_apps(many(9, "a"), many(1, "b"), many(2, "c"))
    new = {"one/all.yaml": many(9, "a")}
    run = guard(tmp_path, old, new, apps=THREE, decommission=names, allow_deletions=REASON)
    refused(run, why)


def test_a_name_twice_in_decommission_cannot_be_read(tmp_path):
    old = two_apps(many(9, "a"), many(1, "b"))
    new = {"one/all.yaml": many(9, "a")}
    run = guard(
        tmp_path, old, new, apps=APPS, decommission="second second", allow_deletions=REASON
    )
    assert run.verdict == "cannot-tell"
    assert "decommission: a name twice" in run.text


def test_decommission_covers_the_named_app_only(tmp_path):
    old = two_apps(many(2, "a"), many(2, "b"))
    run = guard(tmp_path, old, {}, apps=APPS, decommission="first", allow_deletions=REASON)
    refused(run, "app second has no object left")


# --- the approval


def test_an_approval_allows_and_is_written(tmp_path):
    run = guard(tmp_path, many(20), many(20)[11:], allow_deletions=REASON)
    fine(run, 11, "approved")
    assert f"reason: {REASON}" in run.text
    assert "more than 10 objects" in run.text
    assert "ConfigMap c10" in run.text
    assert REASON in run.summary


@pytest.mark.parametrize(("length", "code"), [(9, 2), (10, 0), (200, 0), (201, 2)])
def test_a_reason_has_10_to_200_characters(tmp_path, length, code):
    run = guard(tmp_path, many(2), many(2)[1:], allow_deletions="r" * length)
    assert run.code == code, run.out


@pytest.mark.parametrize(
    "reason", ["a reason\nand a second", "a reason\twith a tab", " " * 12, "short    " + " " * 20]
)
def test_a_reason_is_one_printable_line(tmp_path, reason):
    cannot_tell(guard(tmp_path, many(2), many(2), allow_deletions=reason), "allow-deletions")


def test_a_reason_cannot_be_a_workflow_command(tmp_path):
    run = guard(tmp_path, many(2), many(2)[1:], allow_deletions="x ##[error]y ```z")
    fine(run, 1, "approved")
    assert "##[" not in run.out + run.summary
    assert run.summary.count("```") == 2


# --- the first render


def test_a_first_render_has_no_old_set(tmp_path):
    fine(guard(tmp_path, None, many(2), first="true"), 0)
    fine(guard(tmp_path, None, many(2), first="true", old_set=tmp_path / "nothing"), 0)


@pytest.mark.parametrize("old", [many(2), {}])
def test_first_is_refused_when_an_old_set_is_there(tmp_path, old):
    refused(guard(tmp_path, old, many(2), first="true"), "first")


def test_a_first_render_that_is_empty_is_refused(tmp_path):
    refused(guard(tmp_path, None, {}, first="true"), "the new set is empty")


def test_first_is_true_or_false(tmp_path):
    cannot_tell(guard(tmp_path, many(2), many(2), first="yes"), "first")


# --- identity


def test_a_moved_file_is_no_deletion(tmp_path):
    fine(guard(tmp_path, {"a/x.yaml": many(2)}, {"b/c/y.yml": many(2)}), 0)


def test_an_api_version_change_is_no_deletion(tmp_path):
    old = [obj("x", "Ingress", "networking.k8s.io/v1beta1")]
    fine(guard(tmp_path, old, [obj("x", "Ingress", "networking.k8s.io/v1")]), 0)


@pytest.mark.parametrize(
    "changed",
    [
        obj("y", "Deployment", "apps/v1"),
        obj("x", "Deployment", "other.io/v1"),
        obj("x", "DaemonSet", "apps/v1"),
        obj("x", "Deployment", "apps/v1", namespace="team-b"),
    ],
)
def test_another_name_group_kind_or_namespace_is_a_deletion(tmp_path, changed):
    old = many(20) + [obj("x", "Deployment", "apps/v1")]
    fine(guard(tmp_path, old, many(20) + [changed]), 1)


def test_a_missing_namespace_takes_the_default_and_the_report_says_so(tmp_path):
    old = many(20) + [obj("x", namespace="")]
    new = many(20) + [obj("x", namespace="shop")]
    run = guard(tmp_path, old, new, default_namespace="shop")
    fine(run, 0)
    assert "1 object in the old set states no namespace: read as shop" in run.text
    fine(guard(tmp_path, old, new), 1)


def test_a_wrong_default_namespace_is_cannot_tell(tmp_path):
    cannot_tell(guard(tmp_path, many(2), many(2), default_namespace="A b"), "default-namespace")


@pytest.mark.parametrize("side", ["old", "new"])
def test_two_objects_with_one_identity_are_refused(tmp_path, side):
    twice = {"a.yaml": [obj("x")], "b.yaml": [obj("x", api="v2")]}
    sets = {"old": [obj("x")], "new": [obj("x")], side: twice}
    cannot_tell(guard(tmp_path, sets["old"], sets["new"]), "b.yaml")


def test_the_default_namespace_can_make_two_one(tmp_path):
    twice = [obj("x", namespace=""), obj("x", namespace="shop")]
    cannot_tell(guard(tmp_path, twice, twice, default_namespace="shop"), "twice")


def test_a_list_is_unpacked(tmp_path):
    listed = {"apiVersion": "v1", "kind": "List", "items": many(3)}
    fine(guard(tmp_path, [listed], many(3)), 0)
    inner = {"apiVersion": "v1", "kind": "ConfigMapList", "items": many(3)}
    outer = {"apiVersion": "v1", "kind": "List", "items": [inner]}
    fine(guard(tmp_path, [outer], many(3)), 0)
    missing(guard(tmp_path, [listed], many(3)[1:]), 1, "more than 25%")


def test_a_named_kind_that_ends_in_list_is_one_object(tmp_path):
    named = obj("x", "AllowList", "example.org/v1") | {"items": ["a"]}
    fine(guard(tmp_path, [named], [named]), 0)


# --- cannot tell


@pytest.mark.parametrize(
    "content",
    [
        "a: [\n",
        "just text\n",
        "- a\n",
        "apiVersion: v1\nmetadata: {name: x}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {}\n",
        "apiVersion: v1\nkind: ConfigMap\n",
        "kind: ConfigMap\nmetadata: {name: x}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: 1}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, namespace: 1}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {generateName: x-}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, generateName: x-}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\nmetadata: {name: y}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, labels: [a]}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, annotations: a}\n",
        "apiVersion: v1\nkind: List\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, annotations: "
        "{argocd.argoproj.io/sync-options: [Prune=false]}}\n",
        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, annotations: "
        "{helm.sh/resource-policy: 1}}\n",
        "apiVersion: v1\nkind: List\nitems: [1]\n",
        "&a\napiVersion: v1\nkind: List\nitems: [*a]\n",
    ],
)
@pytest.mark.parametrize("side", ["old", "new"])
def test_what_cannot_be_read_is_refused_with_the_files_name(tmp_path, side, content):
    sets = {"old": many(2), "new": many(2), side: {"bad.yaml": content}}
    cannot_tell(guard(tmp_path, sets["old"], sets["new"]), "bad.yaml")


def test_a_parser_error_shows_no_value(tmp_path):
    run = guard(tmp_path, {"a.yaml": "password: hunter2: x\n"}, many(1))
    assert run.code == 2
    assert "hunter2" not in run.out + run.err + run.summary + run.text


def test_a_file_that_is_not_a_manifest_file_is_refused(tmp_path):
    new = {"a.yaml": many(2), "notes.txt": "x"}
    cannot_tell(guard(tmp_path, many(2), new), "notes.txt")


def test_json_is_a_manifest(tmp_path):
    new = {"a.json": '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c0",'
                     '"namespace":"team-a"}}'}  # fmt: skip
    fine(guard(tmp_path, many(1), new), 0)


def test_a_set_may_be_one_file(tmp_path):
    one = tmp_path / "one.yaml"
    one.write_text(yaml.safe_dump_all(many(2)))
    fine(guard(tmp_path, None, many(2), old_set=one), 0)


@pytest.mark.parametrize("where", ["file", "folder", "set"])
def test_a_symlink_is_refused(tmp_path, where):
    real = write(tmp_path / "real", {"sub/a.yaml": many(2)})
    new = write(tmp_path / "linked", many(2, "z"))
    if where == "file":
        (new / "link.yaml").symlink_to(real / "sub/a.yaml")
    elif where == "folder":
        (new / "link").symlink_to(real / "sub")
    else:
        new = tmp_path / "set-link"
        new.symlink_to(real)
    cannot_tell(guard(tmp_path, many(2), None, new_set=new), "symlink")


def test_a_symlink_on_the_way_to_a_set_is_refused(tmp_path):
    write(tmp_path / "real/manifests", many(2))
    (tmp_path / "dev").symlink_to(tmp_path / "real")
    cannot_tell(guard(tmp_path, many(2), None, new_set=tmp_path / "dev/manifests"), "symlink")


@pytest.mark.parametrize("settings", [{}, {"old_set": "nothing"}, {"old_set": ""}])
def test_a_missing_old_set_is_cannot_tell(tmp_path, settings):
    cannot_tell(guard(tmp_path, None, many(2), **settings), "old")


def test_an_old_set_without_objects_is_cannot_tell(tmp_path):
    cannot_tell(guard(tmp_path, {}, many(2)), "old set holds no object")


def test_a_missing_new_set_is_cannot_tell(tmp_path):
    cannot_tell(guard(tmp_path, many(2), None, new_set=tmp_path / "nothing"), "new")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")
def test_any_other_error_is_cannot_tell(tmp_path):
    new = write(tmp_path / "closed", {"sub/a.yaml": many(2)})
    (new / "sub").chmod(0)
    try:
        cannot_tell(guard(tmp_path, many(2), None, new_set=new), "PermissionError")
    finally:
        (new / "sub").chmod(0o755)


# --- drill D3


def test_three_tenant_applications_removed_at_once(tmp_path):
    apps = [
        obj(f"t{n}", "Application", "argoproj.io/v1alpha1", "argocd", {LABEL: "true"})
        for n in range(3)
    ]
    old = many(40) + apps
    run = guard(tmp_path, old, many(40))
    missing(run, 3, "protected")
    for n in range(3):
        assert f"argocd Application.argoproj.io t{n}" in run.text
    fine(guard(tmp_path, old, many(40), allow_deletions=REASON), 3, "approved")


# --- the output


def test_the_text_has_at_most_60_lines_and_counts_the_rest(tmp_path):
    old = two_apps(many(200, "a"), many(200, "b"))
    new = two_apps(many(200, "a")[150:], many(200, "b")[150:])
    run = guard(tmp_path, old, new, apps=APPS, default_namespace="x", allow_deletions=REASON)
    lines = run.text.split("\n")
    assert len(lines) == 60
    listed = sum(line.startswith("  removed:") for line in lines)
    assert f"and {300 - listed} more" in run.text
    assert run.removed == "300"


def test_many_apps_do_not_push_the_objects_out(tmp_path):
    old = {f"a{n}/a.yaml": many(2, f"a{n}-") for n in range(80)}
    new = {f"a{n}/a.yaml": many(2, f"a{n}-")[1:] for n in range(80)}
    apps = "\n".join(f"a{n}=app{n}" for n in range(80))
    run = guard(tmp_path, old, new, apps=apps)
    assert run.code == 1
    assert len(run.text.split("\n")) <= 60
    assert "  removed:" in run.text


def test_protected_objects_are_listed_first(tmp_path):
    old = many(100) + [obj("zz", "Namespace", namespace="")]
    run = guard(tmp_path, old, many(1), allow_deletions=REASON)
    assert "Namespace zz" in run.text


HOSTILE = "x\n::error::pwn ##[warning]y `z` [a](http://e) <img> @team #1 | *b*"


@pytest.mark.parametrize("field", ["name", "namespace", "kind", "apiVersion"])
def test_a_hostile_name_stays_a_name(tmp_path, field):
    bad = obj("x")
    if field in ("name", "namespace"):
        bad["metadata"][field] = HOSTILE
    else:
        bad[field] = HOSTILE + "/v1"
    run = guard(tmp_path, many(2) + [bad], many(2))
    assert run.code in (0, 1), run.err
    for text in (run.out, run.text):
        for word in ("::", "##[", "`", "](", "<img", "@team", "#1", "|", "*"):
            assert word not in text, text
    assert not any(line.startswith("::") for line in run.out.splitlines())
    assert len([line for line in run.text.split("\n") if "pwn" in line]) == 1
    assert run.summary.count("```") == 2


def test_a_long_name_is_cut(tmp_path):
    run = guard(tmp_path, many(2) + [obj("n" * 5000)], many(2))
    assert max(map(len, run.text.split("\n"))) < 500


def test_a_hostile_file_name_stays_a_name(tmp_path):
    new = {"a.yaml": many(2), "::error::`x`\n##[y].txt": "x"}
    run = guard(tmp_path, many(2), new)
    assert run.code == 2
    for word in ("::", "##[", "`x"):
        assert word not in run.out + run.err + run.text


def test_no_value_is_printed(tmp_path):
    secret = obj("s", "Secret") | {"stringData": {"password": "hunter2"}}
    run = guard(tmp_path, many(2) + [secret], many(2))
    assert "hunter2" not in run.out + run.text + run.summary


# --- the action


def action() -> dict:
    return yaml.safe_load(ACTION.read_text())


def test_the_action_gives_every_input_to_the_script():
    loaded = action()
    (step,) = [s for s in loaded["runs"]["steps"] if s.get("id") == "guard"]
    env = {key: value for key, value in step["env"].items() if key != "OWN"}
    assert env == {
        key: "${{ inputs." + name + " }}"
        for key, name in (
            ("OLD_SET", "old"),
            ("NEW_SET", "new"),
            ("APPS", "apps"),
            ("DEFAULT_NAMESPACE", "default-namespace"),
            ("PROTECTED_LABEL", "protected-label"),
            ("ALLOW_DELETIONS", "allow-deletions"),
            ("DECOMMISSION", "decommission"),
            ("FIRST", "first"),
        )
    }
    assert loaded["inputs"]["protected-label"]["default"] == LABEL
    assert loaded["inputs"]["first"]["default"] == "false"
    assert sorted(loaded["outputs"]) == ["removed", "text", "verdict"]
    for name, output in loaded["outputs"].items():
        assert output["value"] == "${{ steps.guard.outputs." + name + " }}"
    assert "yaml-venv.sh" in loaded["runs"]["steps"][0]["run"]


@pytest.mark.parametrize(("reason", "status"), [("", 1), (REASON, 0)])
def test_the_actions_shell_runs_the_guard(tmp_path, reason, status):
    (step,) = [s for s in action()["runs"]["steps"] if s.get("id") == "guard"]
    python = tmp_path / "deletions-venv/bin/python"
    python.parent.mkdir(parents=True)
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    python.chmod(0o755)
    write(tmp_path / "work/old", many(2))
    write(tmp_path / "work/new", many(2)[1:])
    out = tmp_path / "out"
    out.touch()
    env = {name: "" for name in step["env"]}
    env |= {
        "PATH": os.environ["PATH"],
        "OWN": str(ROOT),
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(out),
        "OLD_SET": "old",
        "NEW_SET": "new",
        "PROTECTED_LABEL": LABEL,
        "ALLOW_DELETIONS": reason,
        "FIRST": "false",
    }
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path / "work",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == status, result.stdout + result.stderr
    assert parse_outputs(out.read_text())["removed"] == "1"
