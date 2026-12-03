"""Regression checks for the gateway contract drift detector."""

import tempfile
import textwrap
import unittest
from pathlib import Path

from scripts.gateway_sync_check import check, client_prefixes, operations


API = "/gvm/public/v1"
PROBES = "/gvm"
TOOLS = {"openvas_list_targets": "targets", "openvas_test_connection": "system"}


def spec(root_server: str, probe_server: str = "/", probe_path: str = "/gvm/health") -> str:
    return textwrap.dedent(
        f"""\
        openapi: 3.1.0
        info:
          title: fixture
          version: 9.9.9
        servers:
          - url: {root_server}
        paths:
          /targets:
            get:
              operationId: getTargets
              tags: [Targets]
          {probe_path}:
            servers:
              - url: {probe_server}
            get:
              operationId: getHealth
              tags: [System]
        """
    )


class GatewaySyncCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, source: str) -> str:
        directory = tempfile.mkdtemp(dir=self.tmp.name)
        Path(directory, "openapi.yaml").write_text(source, encoding="utf-8")
        return directory

    def problems(self, source: str) -> list[str]:
        return check(self.write(source), TOOLS, API, PROBES)[3]

    def test_effective_url_joins_the_nearest_server_base(self) -> None:
        _, ops = operations(self.write(spec("/gvm/public/v1")))
        self.assertEqual(
            [(method, url) for method, url, _, _ in ops],
            [("GET", "/gvm/health"), ("GET", "/gvm/public/v1/targets")],
        )

    def test_absolute_server_url_contributes_only_its_path(self) -> None:
        _, ops = operations(self.write(spec("https://gw.example:8443/gvm/public/v1/")))
        self.assertIn(("GET", "/gvm/public/v1/targets"), [op[:2] for op in ops])

    def test_matching_layout_has_no_drift(self) -> None:
        self.assertEqual(self.problems(spec("/gvm/public/v1")), [])

    def test_root_server_base_change_is_drift(self) -> None:
        problems = self.problems(spec("/gvm/public/v2"))
        self.assertTrue(
            any(p.startswith("ROUTE") and "/gvm/public/v2/targets" in p for p in problems),
            problems,
        )

    def test_path_level_server_base_change_is_drift(self) -> None:
        problems = self.problems(spec("/gvm/public/v1", probe_server="/internal"))
        self.assertTrue(
            any(p.startswith("ROUTE") and "/internal/gvm/health" in p for p in problems),
            problems,
        )

    def test_probe_path_change_is_drift(self) -> None:
        problems = self.problems(spec("/gvm/public/v1", probe_path="/health"))
        self.assertTrue(any(p.startswith("ROUTE") and " /health " in p for p in problems), problems)

    def test_probe_moved_under_the_api_base_is_reported_not_a_crash(self) -> None:
        problems = self.problems(spec("/gvm/public/v1", probe_server="/gvm/public/v1", probe_path="/health"))
        self.assertTrue(
            any(p.startswith("MISSING") and "/health" in p for p in problems), problems
        )
        self.assertTrue(
            any(p.startswith("STALE") and "openvas_test_connection" in p for p in problems),
            problems,
        )

    def test_unknown_collection_is_missing_not_a_crash(self) -> None:
        source = spec("/gvm/public/v1").replace("/targets:", "/widgets:")
        problems = self.problems(source)
        self.assertTrue(
            any(p.startswith("MISSING") and "/widgets" in p for p in problems), problems
        )

    def test_prefixes_come_from_the_gateway_client(self) -> None:
        self.assertEqual(client_prefixes(), (API, PROBES))


if __name__ == "__main__":
    unittest.main()
