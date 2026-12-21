import json
import re
from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_workstream_manifest_and_all_20_tex_files():
    manifest_path = REPO_ROOT / "registry" / "workstream_manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    locks = manifest["epistemic_locks"]
    assert locks["BAR_INCREMENT"] == 0
    assert locks["wired"] is False
    assert locks["declaredPath"] is None
    assert locks["Host_C_created"] is False

    all_sheets = (
        manifest["master"]
        + manifest["workstream_a_upgrades"]
        + manifest["workstream_b_index_patch"]
        + manifest["workstream_c_new_sheets"]
    )
    assert len(manifest["master"]) == 1
    assert len(manifest["workstream_a_upgrades"]) == 13
    assert len(manifest["workstream_b_index_patch"]) == 1
    assert len(manifest["workstream_c_new_sheets"]) == 5
    assert len(all_sheets) == 20

    for rel in all_sheets:
        tex_path = REPO_ROOT / rel
        assert tex_path.exists(), f"Missing sheet: {rel}"
        content = tex_path.read_text(encoding="utf-8")
        non_ascii = [ch for ch in content if ord(ch) > 127]
        assert not non_ascii, f"Non-ASCII characters in {rel}: {non_ascii[:5]}"
        assert ("BAR_INCREMENT = 0" in content) or ("BAR\\_INCREMENT = 0" in content), (
            f"Missing BAR_INCREMENT = 0 lock in {rel}"
        )


def test_sha256sums_and_register_yaml():
    sums_path = REPO_ROOT / "registry" / "SHA256SUMS.openai-bsd"
    lines = [
        ln.strip()
        for ln in sums_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(lines) >= 5
    hex_re = re.compile(r"^[0-9a-f]{64}\s+\S+")
    for ln in lines:
        assert hex_re.match(ln), f"Invalid SHA256SUMS line: {ln}"

    reg = yaml.safe_load((REPO_ROOT / "registry" / "register.yaml").read_text(encoding="utf-8"))
    assert reg is not None
    patch = json.loads((REPO_ROOT / "registry" / "openai_family_386_patch.json").read_text(encoding="utf-8"))
    assert patch is not None
