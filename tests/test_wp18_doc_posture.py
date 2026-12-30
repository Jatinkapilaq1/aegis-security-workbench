"""WP-18 - documentation/flag consistency checks (DOC-ONLY stage).

No lockfile, hash, binary or dependency-manifest mutation is asserted or performed.
The tests only verify that the published posture matches the actual flag defaults and
records the required AUTH REQUIRED / legal boundaries.
"""
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
DOC = REPO / "docs" / "release-hardening" / "WP18_PLATFORM_DEPENDENCY_POSTURE.md"
README = REPO / "README.md"
SETTINGS = REPO / "config" / "settings.py"
REQ = REPO / "requirements.txt"


def _read(p):
    return p.read_text(encoding="utf-8")


class TestPlatformPosture:
    def test_doc_exists_and_names_validated_platform(self):
        doc = _read(DOC)
        assert "Windows 11" in doc
        assert "3.12.10" in doc
        assert "AMD64" in doc

    def test_no_universal_compatibility_claim(self):
        doc = _read(DOC).lower()
        assert "**not** a claim of universal platform compatibility" in doc
        assert "no universal platform compatibility claim" in doc

    def test_readme_points_to_posture_and_is_precise(self):
        readme = _read(README)
        assert "WP18_PLATFORM_DEPENDENCY_POSTURE.md" in readme
        assert "CPython 3.12.10" in readme
        assert "Python 3.12+" not in readme


class TestCapabilityMatrixConsistency:
    def test_feature_defaults_match_documentation(self):
        settings = _read(SETTINGS)
        doc = _read(DOC)
        sse = re.search(r'FEATURE_SSE\s*=\s*_parse_feature_flag\("AEGIS_FEATURE_SSE",\s*(True|False)\)', settings)
        cti = re.search(r'FEATURE_CTI\s*=\s*_parse_feature_flag\("AEGIS_FEATURE_CTI",\s*(True|False)\)', settings)
        assert sse and sse.group(1) == "True"
        assert cti and cti.group(1) == "False"
        assert "| SSE (`AEGIS_FEATURE_SSE`) | ON |" in doc
        assert "| CTI / intelligence (`AEGIS_FEATURE_CTI`) | OFF |" in doc

    def test_absent_engines_are_labeled(self):
        doc = _read(DOC)
        assert "| `nuclei` | **Absent here** |" in doc
        assert "| `sqlmap` | **Absent here** |" in doc
        assert "backend/operator-only" in doc.lower()

    def test_no_world_ready_claim(self):
        doc = _read(DOC).lower()
        assert "not world-ready" in doc
        assert "no campaign 2 / r6.2 requirement" in doc


class TestDependencyAndLegalBoundaries:
    def test_runtime_and_test_dependencies_classified(self):
        doc = _read(DOC)
        req = _read(REQ)
        assert "**Runtime / service dependencies:**" in doc
        assert "**Test-only dependencies:**" in doc
        for name in ("pytest", "httpx", "fastapi", "reportlab"):
            assert re.search(rf"^{re.escape(name)}==", req, re.MULTILINE)

    def test_auth_required_boundaries_recorded(self):
        doc = _read(DOC)
        assert "AUTH REQUIRED" in doc
        assert "LEGAL_REVIEW_REQUIRED" in doc
        assert "No lockfile or hash artifact exists or was touched" in doc
        for phrase in ("creating/modifying lockfiles", "generating or verifying hashes",
                       "provisioning binaries"):
            assert phrase in doc
