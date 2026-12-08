"""record_property writes to JUnit XML only - pytest-html does not surface it in the report body on its own.
This hook copies each test's user_properties (owasp_aitg_id, verdict, evidence...) into the HTML report itself,
as the documented pytest-html "extra content" mechanism, so the OWASP tagging is actually visible in
reports/audit_report.html and not just in a JUnit file nobody opens.
"""
import pytest
import pytest_html


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.when == "call":
        extras = getattr(report, "extras", [])
        for name, value in item.user_properties:
            extras.append(pytest_html.extras.text(f"{name} = {value}"))
        report.extras = extras
