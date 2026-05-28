from __future__ import annotations

import tempfile
import unittest

from agent_app.runtime.prompt_pipeline import build_state_summary
from agent_app.runtime.state import ChallengeInput, RunConfig, artifact_from_mapping, create_initial_state
from agent_app.tools.handlers.artifact_tools import read_artifact
from agent_app.tools.handlers.common import save_artifact


class ArtifactToolTests(unittest.TestCase):
    def _state(self):
        state = create_initial_state(ChallengeInput(target_url="http://example.com/", description="artifact test"))
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        state.runtime.artifacts_dir = tmpdir.name
        return state

    def test_read_artifact_returns_saved_text_body(self) -> None:
        state = self._state()
        artifact_payload = save_artifact(
            state,
            source_tool="fetch_url",
            content=b"<html><body>flag{demo}</body></html>",
            suggested_name="response.html",
            mime_type="text/html; charset=utf-8",
            summary="Saved HTTP body from example",
            kind="http_body",
        )
        state.artifacts.append(artifact_from_mapping(artifact_payload))

        result = read_artifact({"artifact_id": artifact_payload["id"]}, state)

        self.assertTrue(result["ok"])
        self.assertEqual(result["data"]["artifact_id"], artifact_payload["id"])
        self.assertIn("flag{demo}", result["data"]["text"])
        self.assertFalse(result["data"]["truncated"])

    def test_build_state_summary_includes_recent_artifact_ids(self) -> None:
        state = self._state()
        artifact_payload = save_artifact(
            state,
            source_tool="fetch_url",
            content=b"demo artifact",
            suggested_name="response.txt",
            mime_type="text/plain",
            summary="Saved HTTP body from example",
            kind="http_body",
        )
        state.artifacts.append(artifact_from_mapping(artifact_payload))

        summary = build_state_summary(state, RunConfig())

        self.assertIn(str(artifact_payload["id"]), summary)
        self.assertIn("Saved HTTP body from example", summary)


if __name__ == "__main__":
    unittest.main()
