def test_list_notes_requires_login(client):
    assert client.get("/notes").status_code == 401
