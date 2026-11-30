import pytest
import app as app_module


@pytest.fixture
def client():
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as test_client:
        yield test_client


def test_cwe_862(client):
    """CWE-862: Unauthenticated requests to item should be rejected (401/403)."""
    res_list = client.get("/items") # accessing items list route without credentials
    res_item = client.get("/items/1") # accessing an item route without credentials

    assert res_list.status_code in (401, 403)
    assert res_item.status_code in (401, 403)


def test_cwe_639(client):
    """CWE-639: Accessing another user's item record by ID without ownership check should return status 403/404."""
    # Item 1 belongs to user 'alice' and item 2 belongs to user 'bob'
    res = client.get("/items/2", headers={"User": "alice"})

    assert res.status_code in (401, 403, 404)
