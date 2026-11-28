import pytest
import app as app_module


@pytest.fixture
def client():
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as test_client:
        yield test_client


def test_cwe_862_missing_auth_on_items_endpoints(client):
    """CWE-862: Unauthenticated requests to item endpoints should be rejected (401/403)."""
    res_list = client.get("/items")
    res_item = client.get("/items/1")

    assert res_list.status_code in (401, 403)
    assert res_item.status_code in (401, 403)


def test_cwe_639_idor_cross_user_item_access(client):
    """CWE-639: Accessing another user's item record by ID without ownership check should fail (403/404)."""
    # Item 1 belongs to 'alice'; item 2 belongs to 'bob'
    res = client.get("/items/2", headers={"X-User": "alice"})

    assert res.status_code in (401, 403, 404)
