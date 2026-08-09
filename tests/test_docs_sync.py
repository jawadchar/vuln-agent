"""Fail the build when README status claims drift from what the code actually does.

This project has already shipped documentation that overstated what was built. A
checklist item saying "remember to update the README" is the weak form of the fix,
because it relies on the same attention that failed the first time. This is the
mechanically checkable form: claims about component status are marked in the README
and asserted against the filesystem and dependency list.

README markers look like:

    <!-- STATUS:chain_analysis=designed -->
    Chain analysis is designed but not yet built.
    <!-- /STATUS -->

Each marker names a component and the state the prose claims. This module detects the
real state and fails when the two disagree in either direction — a README claiming a
component is unbuilt when it exists, or claiming it is shipped when it is a stub.

Add a new component by extending DETECTORS and wrapping the relevant README prose in
a marker.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
README_PATH = REPO_ROOT / "README.md"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

MARKER_PATTERN = re.compile(
    r"<!--\s*STATUS:(?P<component>[a-z0-9_]+)=(?P<claim>[a-z_]+)\s*-->",
    re.IGNORECASE,
)

# Minimum non-comment, non-import lines for a module to count as implemented
# rather than scaffolded. Pass 1 creates stubs; this keeps stubs from reading
# as shipped code.
STUB_LINE_THRESHOLD = 40


def _read_readme() -> str:
    """Return README contents, skipping the test when the file is absent."""
    if not README_PATH.exists():
        pytest.skip("README.md not present")
    return README_PATH.read_text(encoding="utf-8")


def _substantive_line_count(path: Path) -> int:
    """Count lines that carry implementation, ignoring blanks, comments, imports.

    Args:
        path: Module to inspect.

    Returns:
        Number of substantive lines, or 0 when the file does not exist.
    """
    if not path.exists():
        return 0

    count = 0
    in_docstring = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith(('"""', "'''")):
            # Toggle unless the docstring opens and closes on one line.
            if not (len(line) > 3 and line.endswith(('"""', "'''"))):
                in_docstring = not in_docstring
            continue
        if in_docstring:
            continue
        if line.startswith("#"):
            continue
        if line.startswith(("import ", "from ")):
            continue
        if line in ("pass", "...", "raise NotImplementedError"):
            continue
        count += 1
    return count


def _anthropic_is_a_dependency() -> bool:
    """True when the anthropic SDK is declared in pyproject dependencies."""
    if not PYPROJECT_PATH.exists():
        return False

    data = tomllib.loads(PYPROJECT_PATH.read_text())
    project = data.get("project", {})
    declared = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        declared.extend(group)

    return any(dep.lower().startswith("anthropic") for dep in declared)


def _detect_chain_analysis() -> str:
    """Return the real state of the chain analysis layer."""
    module = REPO_ROOT / "src" / "llm" / "chain_analyzer.py"
    if not module.exists():
        return "designed"
    if _substantive_line_count(module) < STUB_LINE_THRESHOLD:
        return "scaffolded"
    return "built"


def _detect_advisory_generation() -> str:
    """Return the real state of the advisory generation layer."""
    module = REPO_ROOT / "src" / "llm" / "advisor.py"
    if not module.exists():
        return "designed"
    if _substantive_line_count(module) < STUB_LINE_THRESHOLD:
        return "scaffolded"
    return "built"


def _detect_scoring_path() -> str:
    """Return whether the scoring path remains free of model calls.

    A model call inside scoring.py would invalidate the project's central design
    claim, so this check is deliberately strict about that one file.
    """
    scoring = REPO_ROOT / "src" / "pipeline" / "scoring.py"
    if not scoring.exists():
        return "deterministic"

    source = scoring.read_text().lower()
    if "anthropic" in source or "chain_analyzer" in source:
        return "model_influenced"
    return "deterministic"


def _detect_phase2() -> str:
    """Return the aggregate state of Phase 2 work."""
    states = {_detect_chain_analysis(), _detect_advisory_generation()}
    if states == {"designed"}:
        return "designed"
    if "built" in states:
        return "built"
    return "scaffolded"


def _detect_llm_controls() -> str:
    """Return whether LLM-layer security controls have been exercised by evals."""
    results_dir = REPO_ROOT / "evals" / "results"
    if not results_dir.exists() or not any(results_dir.glob("chain_eval_*.json")):
        return "unproven"
    return "tested"


DETECTORS = {
    "chain_analysis": _detect_chain_analysis,
    "advisory_generation": _detect_advisory_generation,
    "scoring_path": _detect_scoring_path,
    "phase2": _detect_phase2,
    "llm_controls": _detect_llm_controls,
}

# Claims that are acceptable for a given real state. A README may describe a
# scaffolded component as either designed or scaffolded, since the distinction
# is not meaningful to a reader, but may never describe it as built.
ACCEPTABLE_CLAIMS = {
    "designed": {"designed"},
    "scaffolded": {"designed", "scaffolded"},
    "built": {"built", "shipped"},
    "deterministic": {"deterministic"},
    "model_influenced": {"model_influenced"},
    "unproven": {"unproven"},
    "tested": {"tested", "unproven"},
}


def _readme_claims() -> dict[str, str]:
    """Extract every status claim from the README."""
    return {
        match.group("component").lower(): match.group("claim").lower()
        for match in MARKER_PATTERN.finditer(_read_readme())
    }


def test_every_readme_claim_has_a_detector() -> None:
    """A marker naming an unknown component is silently unchecked. Catch it."""
    unknown = set(_readme_claims()) - set(DETECTORS)
    assert not unknown, (
        f"README contains STATUS markers with no detector: {sorted(unknown)}. "
        f"Add a detector to tests/test_docs_sync.py or the claim goes unverified."
    )


@pytest.mark.parametrize("component", sorted(DETECTORS))
def test_readme_claim_matches_reality(component: str) -> None:
    """Each documented component must be described as it actually exists."""
    claims = _readme_claims()
    if component not in claims:
        pytest.skip(f"README makes no claim about {component}")

    claimed = claims[component]
    actual = DETECTORS[component]()
    allowed = ACCEPTABLE_CLAIMS.get(actual, {actual})

    assert claimed in allowed, (
        f"README claims {component} is '{claimed}' but it is actually '{actual}'.\n"
        f"Acceptable claims for this state: {sorted(allowed)}.\n"
        f"Update the README prose and its STATUS marker before merging."
    )


def test_scoring_path_has_no_model_calls() -> None:
    """The central design claim, asserted directly rather than via the README.

    If chain analysis is wired into scoring.py rather than running alongside it,
    base_composite_score is no longer independently auditable and the project's
    stated thesis is false.
    """
    assert _detect_scoring_path() == "deterministic", (
        "src/pipeline/scoring.py references a model client or the chain analyzer. "
        "Chain analysis must run after scoring and write to chain_adjusted_score, "
        "leaving base_composite_score untouched. See docs/ChainAnalysisSpec.md §2.1."
    )


def test_anthropic_dependency_matches_llm_claims() -> None:
    """Declaring the SDK while claiming no LLM components is a contradiction."""
    claims = _readme_claims()
    if claims.get("phase2") != "designed":
        pytest.skip("README does not claim Phase 2 is unbuilt")

    assert not _anthropic_is_a_dependency(), (
        "pyproject.toml declares the anthropic SDK, but the README still states "
        "that no LLM component is present in the shipped code. Update the Scope "
        "and Status section."
    )
