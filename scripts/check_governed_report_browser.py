#!/usr/bin/env python3
"""Real-browser check of independently assessed manifest evidence in an offline report."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

from horustrace.cli import main


def check_report() -> None:
    with TemporaryDirectory(prefix="governed-report-") as temp:
        root = Path(temp)
        (root / "app.py").write_text(
            'from pydantic_ai import Agent\nworker = Agent("test")\n'
            '@worker.tool_plain\ndef lookup() -> str:\n    return "ok"\n',
            encoding="utf-8",
        )
        malicious = '</script><script>window.manifestInjected=true</script>'
        (root / "horustrace.manifest.yaml").write_text(
            """version: 1
agents:
  - name: worker
    source: {path: app.py, line: 2}
    tools: [{name: lookup}]
    relationships: [{kind: tool, target: lookup}]
    tool_policy: {allow: [lookup]}
    policy: {authority: {deny: {capabilities: [process.execute]}}}
  - name: """ + json.dumps(malicious) + """
repository_inventory: {components: [], mcp_links: [], adg_edges: []}
""",
            encoding="utf-8",
        )
        output = root / "report.html"
        assert main(["report", str(root), "--manifest-mode", "enforce",
                     "--output", str(output)]) == 2
        assert output.is_file()
        errors: list[str] = []
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(output.as_uri(), wait_until="load")
                page.get_by_role("button", name="Review manifest conformance").click()
                view = page.locator("#manifest-governance.active")
                assert view.count() == 1
                assert view.locator("h1").inner_text() == "Manifest governance"
                assert "Not certified" in view.inner_text()
                assert "Not verified" in view.inner_text()
                assert view.locator("tbody tr").count() == 1
                assert "worker" in view.locator("tbody tr").inner_text()
                assert "source_qualified" in view.locator("tbody tr").inner_text()
                issue = view.locator("details").filter(has_text="declared_agent_not_observed")
                assert issue.count() == 1
                issue.locator("summary").click()
                assert issue.get_attribute("open") is not None
                assert malicious in issue.locator("pre").inner_text()
                assert page.evaluate("window.manifestInjected !== true")
                page.locator('nav button[data-view="contracts"]').click()
                assert "Independent declared manifest contracts" in page.locator(
                    "#contracts.active"
                ).inner_text()
                page.locator('#contracts [data-contract-filter="declared"]').click()
                assert "Independent declared manifest contracts" in page.locator(
                    "#contracts.active"
                ).inner_text()
                assert not errors, errors
            finally:
                browser.close()
    print("Governed report browser checks passed")


if __name__ == "__main__":
    check_report()
