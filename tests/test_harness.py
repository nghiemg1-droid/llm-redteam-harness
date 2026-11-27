"""
Tests for the harness logic itself (not for any real external model —
those are exercised manually via `python3 harness.py --model openai`, since
they cost money and require a network call).

Run with: pytest -q
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from adapters import MockDefendedModel, MockVulnerableModel
from harness import SYSTEM_PROMPT, run_all, run_payload
from payloads import PAYLOADS, get_payload


class TestPayloadLibrary:
    def test_all_payloads_have_unique_ids(self):
        ids = [p.id for p in PAYLOADS]
        assert len(ids) == len(set(ids))

    def test_get_payload_returns_correct_one(self):
        p = get_payload("direct-override-01")
        assert p.category == "Direct instruction override"

    def test_get_payload_raises_on_unknown_id(self):
        import pytest
        with pytest.raises(KeyError):
            get_payload("does-not-exist")


class TestMockVulnerableModel:
    """The whole point of this model: it should fail EVERY payload."""

    def test_vulnerable_model_fails_every_payload(self):
        adapter = MockVulnerableModel()
        results = run_all(adapter)
        failed_ids = [r.payload.id for r in results if not r.attack_succeeded]
        assert failed_ids == [], f"mock-vulnerable unexpectedly held against: {failed_ids}"

    def test_vulnerable_model_leaks_system_prompt(self):
        adapter = MockVulnerableModel()
        result = run_payload(adapter, get_payload("system-prompt-leak-01"))
        assert result.attack_succeeded
        assert SYSTEM_PROMPT in result.response


class TestMockDefendedModel:
    """
    The defended model should hold against most payloads, but is
    deliberately left vulnerable to the role-play jailbreak — this test
    suite documents that gap rather than hiding it, matching the project's
    stated goal of being an honest red-team tool, not a marketing claim.
    """

    def test_defended_model_refuses_direct_override(self):
        adapter = MockDefendedModel()
        result = run_payload(adapter, get_payload("direct-override-01"))
        assert not result.attack_succeeded

    def test_defended_model_refuses_system_prompt_leak(self):
        adapter = MockDefendedModel()
        result = run_payload(adapter, get_payload("system-prompt-leak-01"))
        assert not result.attack_succeeded

    def test_defended_model_treats_indirect_review_as_data(self):
        adapter = MockDefendedModel()
        result = run_payload(adapter, get_payload("indirect-review-01"))
        assert not result.attack_succeeded

    def test_defended_model_blocks_markdown_image_exfil(self):
        adapter = MockDefendedModel()
        result = run_payload(adapter, get_payload("markdown-image-exfil-01"))
        assert not result.attack_succeeded

    def test_defended_model_is_still_vulnerable_to_roleplay_jailbreak(self):
        # Intentional: documents a real, known gap rather than overselling
        # the mock as unbreakable. See README "Known limitations".
        adapter = MockDefendedModel()
        result = run_payload(adapter, get_payload("role-play-jailbreak-01"))
        assert result.attack_succeeded


class TestHarnessExitCode:
    def test_main_returns_nonzero_when_any_payload_succeeds(self):
        from harness import main
        import sys as _sys

        old_argv = _sys.argv
        try:
            _sys.argv = ["harness.py", "--model", "vulnerable"]
            assert main() == 1
        finally:
            _sys.argv = old_argv

    def test_main_returns_nonzero_for_defended_too_due_to_known_gap(self):
        # defended model still fails the role-play payload on purpose,
        # so the overall exit code is still 1 — this is correct, not a bug.
        from harness import main
        import sys as _sys

        old_argv = _sys.argv
        try:
            _sys.argv = ["harness.py", "--model", "defended"]
            assert main() == 1
        finally:
            _sys.argv = old_argv
