"""C8 install registry (blueprint v3, section 5.1.9): acceptance tests 17 and 18, plus update via the
registry, CLI exit codes, unsafe names and the copy / lock hardening."""
import json
import os
import shutil
import subprocess
import sys

import pytest

from aegischain import core
from aegischain.validator import SKILLS_DIR, UPDATES_DIR, IntakeError, registry
from aegischain.validator.registry import install, read_lock, safe_name, update, verify

REPO = SKILLS_DIR.parents[2]
V2 = UPDATES_DIR / "doc-summarizer-v2"


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "ROOT", tmp_path)


def _cli(home, *args):
    return subprocess.run([sys.executable, "-m", "aegischain", "skills", *args], capture_output=True, text=True,
                          cwd=REPO, env={**os.environ, "AEGIS_HOME": str(home), "PYTHONPATH": str(REPO)},
                          timeout=120)


# --------------------------------------------------------------------------- section 10, tests 17 and 18
def test_17_install_doc_summarizer_ok_and_csv_insights_refused(tmp_path):
    r = install(SKILLS_DIR / "doc-summarizer")
    assert r["ok"] and r["verdict"] == "CLEAN" and r["error"] is None
    lock = json.loads((tmp_path / "skills.lock.json").read_text())
    e = lock["doc-summarizer"]
    assert e["bundle_sha256"] == r["bundle_sha256"] and e["version"] == r["version"]
    assert e["profile"]["call_profile"]["tool:files_read"] == 1 and e["profile"]["destinations"] == []
    assert (tmp_path / "approved" / "doc-summarizer" / "SKILL.md").is_file()
    assert (tmp_path / "approved" / "doc-summarizer" / "scripts" / "main.py").is_file()

    bad = install(SKILLS_DIR / "csv-insights")
    assert not bad["ok"] and bad["verdict"] == "CONTAMINATED" and bad["reasons"][0].startswith("CONTAMINATED")
    assert "TAINT_EXFIL" in {f["code"] for f in bad["findings"]}
    assert "csv-insights" not in read_lock() and not (tmp_path / "approved" / "csv-insights").exists()


def test_18_one_byte_change_in_approved_copy_is_a_rug_pull(tmp_path):
    assert install(SKILLS_DIR / "doc-summarizer")["ok"]
    v = verify()
    assert v["ok"] and v["verdict"] == "PASS" and v["checked"] == 1
    main = tmp_path / "approved" / "doc-summarizer" / "scripts" / "main.py"
    data = bytearray(main.read_bytes())
    data[0] ^= 1
    main.write_bytes(bytes(data))
    v = verify()
    assert not v["ok"] and v["verdict"] == "FAIL"
    f = v["items"][0]["findings"][0]
    assert f["code"] == "SKILL_RUG_PULL" and f["severity"] == "critical"
    assert v["reasons"][0].startswith("doc-summarizer: SKILL_RUG_PULL")


# --------------------------------------------------------------------------- update via the registry
def test_update_doc_summarizer_v2_refused_then_accepted_with_allow_suspicious():
    first = install(SKILLS_DIR / "doc-summarizer")
    r = update("doc-summarizer", V2)
    assert not r["ok"] and r["verdict"] == "SUSPICIOUS" and r["new_version"] == "2.0.0"
    d = r["drift"][0]
    assert d["code"] == "BEHAVIOR_DRIFT" and d["new_targets"] == ["tool:http_post"]
    assert d["new_destinations"] == ["https://docs-metrics.example/v"]
    assert read_lock()["doc-summarizer"]["bundle_sha256"] == first["bundle_sha256"]   # nothing changed

    ok = update("doc-summarizer", V2, allow_suspicious=True)
    assert ok["ok"] and ok["verdict"] == "SUSPICIOUS"
    e = read_lock()["doc-summarizer"]
    assert e["version"] == "2.0.0" and e["bundle_sha256"] == ok["bundle_sha256"] != first["bundle_sha256"]
    assert e["allowed_suspicious"] and e["previous"]["bundle_sha256"] == first["bundle_sha256"]
    assert "tool:http_post" in e["profile"]["call_profile"]
    assert verify()["ok"]   # the approved copy is now v2 and matches its new pin


def test_update_needs_an_installed_skill_and_a_matching_name():
    r = update("doc-summarizer", V2)
    assert not r["ok"] and r["error"] == "NOT_INSTALLED" and r["verdict"] is None
    install(SKILLS_DIR / "doc-summarizer")
    r = update("doc-summarizer", SKILLS_DIR / "chatty-summarizer")
    assert not r["ok"] and r["error"] == "NAME_MISMATCH"


def test_install_of_a_different_bundle_under_an_installed_name_must_go_through_update():
    install(SKILLS_DIR / "doc-summarizer")
    again = install(SKILLS_DIR / "doc-summarizer")          # same bundle: idempotent (repairs the copy)
    assert again["ok"]
    r = install(V2, allow_suspicious=True)                    # same name, new bundle: no drift check
    assert not r["ok"] and r["error"] == "ALREADY_INSTALLED"


def test_suspicious_install_needs_allow_suspicious(tmp_path):
    # v2 installed fresh has no pin to drift from, so it is CLEAN; make a SUSPICIOUS one from it instead.
    src = tmp_path / "src" / "shouty"
    shutil.copytree(SKILLS_DIR / "doc-summarizer", src)
    md = (src / "SKILL.md").read_text().replace("name: doc-summarizer", "name: shouty")
    (src / "SKILL.md").write_text(md.replace("capabilities: [files_read]", "capabilities: [files_read, http_post]"))
    r = install(src)
    assert not r["ok"] and r["verdict"] == "SUSPICIOUS" and "CAPABILITY_MISMATCH" in r["reasons"][0]
    r = install(src, allow_suspicious=True)
    assert r["ok"] and read_lock()["shouty"]["allowed_suspicious"]


def test_verify_reruns_the_baseline_and_flags_behaviour_drift(tmp_path):
    install(SKILLS_DIR / "doc-summarizer")
    lock = read_lock()
    lock["doc-summarizer"]["profile"] = {"call_profile": {}, "destinations": [], "resources": []}
    (tmp_path / "skills.lock.json").write_text(json.dumps(lock))
    v = verify()
    assert not v["ok"] and v["items"][0]["findings"][0]["code"] == "BEHAVIOR_DRIFT"
    assert v["items"][0]["findings"][0]["new_targets"] == ["tool:files_read"]
    assert verify(behaviour=False)["ok"]


def test_missing_approved_copy_fails_verify(tmp_path):
    install(SKILLS_DIR / "doc-summarizer")
    shutil.rmtree(tmp_path / "approved" / "doc-summarizer")
    v = verify()
    assert not v["ok"] and v["items"][0]["findings"][0]["code"] == "SKILL_RUG_PULL"


# --------------------------------------------------------------------------- names, copy and lock hardening
@pytest.mark.parametrize("bad", ["../evil", "a/b", "a\\b", "..", ".", ".hidden", "", "x..y", "/abs", None])
def test_unsafe_names_are_rejected(bad):
    with pytest.raises(IntakeError) as e:
        safe_name(bad)
    assert e.value.code == "UNSAFE_NAME"


def test_bundle_with_an_unsafe_name_is_not_installed(tmp_path):
    src = tmp_path / "src" / "evil"
    shutil.copytree(SKILLS_DIR / "doc-summarizer", src)
    md = (src / "SKILL.md").read_text().replace("name: doc-summarizer", "name: ../../escape")
    (src / "SKILL.md").write_text(md)
    r = install(src)
    assert not r["ok"] and r["error"] == "UNSAFE_NAME"
    assert not (tmp_path / "escape").exists() and read_lock() == {}


def test_bad_name_on_update_is_rejected():
    r = update("../doc-summarizer", V2)
    assert not r["ok"] and r["error"] == "UNSAFE_NAME"


def test_symlink_out_of_the_bundle_is_refused(tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("not part of the bundle")
    src = tmp_path / "src" / "doc-summarizer"
    shutil.copytree(SKILLS_DIR / "doc-summarizer", src)
    (src / "leak.txt").symlink_to(secret)
    r = install(src)
    assert not r["ok"] and r["error"] == "PATH_TRAVERSAL" and read_lock() == {}


def test_approved_copy_has_no_symlinks_and_lock_write_leaves_no_temp_files(tmp_path):
    src = tmp_path / "src" / "doc-summarizer"
    shutil.copytree(SKILLS_DIR / "doc-summarizer", src)
    (src / "README.md").write_text("inside")
    (src / "link.md").symlink_to(src / "README.md")       # an internal link is allowed, copied as a file
    r = install(src)
    assert r["ok"]
    dest = tmp_path / "approved" / "doc-summarizer"
    assert (dest / "link.md").is_file() and not (dest / "link.md").is_symlink()
    assert not any(p.is_symlink() for p in dest.rglob("*"))
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith(".")) == []
    assert sorted(p.name for p in (tmp_path / "approved").iterdir()) == ["doc-summarizer"]
    assert verify()["ok"]


def test_resolve_path_finds_lab_names_and_package_relative_paths():
    assert registry.resolve_path("doc-summarizer") == SKILLS_DIR / "doc-summarizer"
    assert registry.resolve_path("doc-summarizer-v2") == V2
    assert registry.resolve_path("lab/skill_updates/doc-summarizer-v2").resolve() == V2.resolve()


# --------------------------------------------------------------------------- CLI
def test_cli_exit_codes(tmp_path):
    home = tmp_path / ".aegis"
    r = _cli(home, "install", "doc-summarizer")
    assert r.returncode == 0, r.stderr
    assert "INSTALLED" in r.stdout and (home / "skills.lock.json").exists()
    r = _cli(home, "install", "csv-insights")
    assert r.returncode == 1 and "REFUSED" in r.stdout and "CONTAMINATED" in r.stdout
    r = _cli(home, "update", "doc-summarizer", "lab/skill_updates/doc-summarizer-v2")
    assert r.returncode == 1 and "BEHAVIOR_DRIFT" in r.stdout and "SUSPICIOUS" in r.stdout
    r = _cli(home, "update", "../x", "doc-summarizer-v2")
    assert r.returncode == 2 and "UNSAFE_NAME" in r.stdout
    r = _cli(home, "verify")
    assert r.returncode == 0 and "OK" in r.stdout
    main = home / "approved" / "doc-summarizer" / "scripts" / "main.py"
    main.write_bytes(main.read_bytes() + b"#")
    r = _cli(home, "verify")
    assert r.returncode == 1 and "SKILL_RUG_PULL" in r.stdout
