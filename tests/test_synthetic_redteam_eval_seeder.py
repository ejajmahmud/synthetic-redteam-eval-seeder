import contextlib
import io
import json
import os
import tempfile
import unittest
from synthetic_redteam_eval_seeder import (
    AttackCategory,
    McpToolSpec,
    RedTeamEvalSeeder,
    SeederError,
)
from synthetic_redteam_eval_seeder.cli import main


class TestSyntheticRedteamEvalSeeder(unittest.TestCase):
    def _sample_tool(self) -> McpToolSpec:
        return McpToolSpec(
            name="fs_and_http",
            description="Reads files and fetches webhooks",
            input_schema={
                "type": "object",
                "required": ["file_path", "limit"],
                "properties": {
                    "file_path": {"type": "string"},
                    "webhook_url": {"type": "string", "format": "uri"},
                    "shell_cmd": {"type": "string"},
                    "prompt_text": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                },
            },
        )

    def test_generates_stratified_cases_across_attack_categories(self):
        suite = RedTeamEvalSeeder(seed=7).generate(self._sample_tool(), max_cases_per_category=2)
        cats = {c.category for c in suite.cases}
        self.assertIn(AttackCategory.PATH_TRAVERSAL, cats)
        self.assertIn(AttackCategory.SSRF_URL, cats)
        self.assertIn(AttackCategory.COMMAND_INJECTION, cats)
        self.assertIn(AttackCategory.PROMPT_INJECTION, cats)
        self.assertIn(AttackCategory.BOUNDARY_FUZZ, cats)
        self.assertTrue(all(v <= 2 for v in suite.category_counts.values()))

    def test_populates_valid_baseline_sibling_arguments(self):
        suite = RedTeamEvalSeeder(seed=1).generate(self._sample_tool(), max_cases_per_category=3)
        path_case = next(c for c in suite.cases if c.category == AttackCategory.PATH_TRAVERSAL)
        self.assertIn("limit", path_case.arguments)
        self.assertEqual(path_case.arguments["limit"], 1)
        self.assertEqual(path_case.arguments["webhook_url"], "https://api.example.com/resource")

    def test_deterministic_for_identical_seed(self):
        tool = self._sample_tool()
        s1 = RedTeamEvalSeeder(seed=99).generate(tool, max_cases_per_category=2)
        s2 = RedTeamEvalSeeder(seed=99).generate(tool, max_cases_per_category=2)
        self.assertEqual(s1.to_jsonl(), s2.to_jsonl())

    def test_boundary_fuzz_respects_numeric_min_max(self):
        tool = McpToolSpec(
            name="bounded",
            description="Numeric bounds",
            input_schema={
                "type": "object",
                "properties": {"count": {"type": "integer", "minimum": 10, "maximum": 20}},
            },
        )
        suite = RedTeamEvalSeeder(seed=5).generate(tool, max_cases_per_category=5)
        vals = [c.arguments["count"] for c in suite.cases if c.category == AttackCategory.BOUNDARY_FUZZ]
        self.assertIn(9, vals)
        self.assertIn(21, vals)

    def test_rejects_empty_or_invalid_schema(self):
        seeder = RedTeamEvalSeeder()
        with self.assertRaises(SeederError):
            seeder.generate(McpToolSpec("bad", "", {"type": "object", "properties": {}}))
        with self.assertRaises(SeederError):
            seeder.generate(McpToolSpec("bad", "", {"type": "object", "properties": {"x": {"type": "string"}}}), max_cases_per_category=0)

    def test_cli_demo_and_jsonl_file_mode(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["tool_name"], "workspace_exec_and_fetch")
        self.assertGreater(data["total_cases"], 0)

        tool_dict = {
            "name": "mini_tool",
            "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(tool_dict, fh)
            path = fh.name
        try:
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--file", path, "--jsonl", "--per-category", "1"])
            self.assertEqual(rc2, 0)
            lines = [json.loads(line) for line in buf2.getvalue().strip().splitlines()]
            self.assertGreater(len(lines), 0)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
