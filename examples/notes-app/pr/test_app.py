def test_list_notes_requires_login(client):
    assert client.get("/notes").status_code == 401


def test_search_notes(client, logged_in):
    resp = client.get("/notes/search?q=groceries")
    assert resp.status_code == 200
