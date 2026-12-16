"""Task 2: the exploit works on the vulnerable version and fails on the fixed one.

Run:  pytest -v
"""
import pytest

from injection import fixed_app, vulnerable_app

PAYLOAD = "' OR '1'='1"
ALL_IDS = {1, 2, 3, 4}


def ids(response):
    return {row[0] for row in response.get_json()}


@pytest.fixture
def vulnerable():
    return vulnerable_app.app.test_client()


@pytest.fixture
def fixed():
    return fixed_app.app.test_client()


def test_normal_search_works_in_both(vulnerable, fixed):
    for client in (vulnerable, fixed):
        assert ids(client.get("/internal/support/passengers", query_string={"last_name": "Koval"})) == {1}


def test_payload_dumps_all_passengers_in_vulnerable_version(vulnerable):
    response = vulnerable.get("/internal/support/passengers", query_string={"last_name": PAYLOAD})
    assert ids(response) == ALL_IDS            # the WHERE clause became always true


def test_payload_returns_nothing_in_fixed_version(fixed):
    response = fixed.get("/internal/support/passengers", query_string={"last_name": PAYLOAD})
    assert response.status_code == 200
    assert response.get_json() == []           # searched literally for the last name "' OR '1'='1"


def test_name_with_apostrophe_works_only_in_fixed_version(vulnerable, fixed):
    ok = fixed.get("/internal/support/passengers", query_string={"last_name": "O'Brien"})
    assert ids(ok) == {4}
    broken = vulnerable.get("/internal/support/passengers", query_string={"last_name": "O'Brien"})
    assert broken.status_code == 500           # the apostrophe breaks the concatenated SQL


def test_quote_filter_is_not_a_defence():
    """Deleting quotes from input does not stop injection in a numeric context and
    breaks honest names such as O'Brien; parameterization has neither problem."""
    from injection.db import make_db
    conn = make_db()
    miles = "0 OR 1=1".replace("'", "")        # the "filter" removed nothing: no quotes needed
    rows = conn.execute(f"SELECT id FROM passengers WHERE miles_balance = {miles}").fetchall()
    assert {r[0] for r in rows} == ALL_IDS
