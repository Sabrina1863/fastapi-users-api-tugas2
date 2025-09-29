from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_create_user():
    response = client.post("/users", json={"username": "admin01", "email": "admin01@example.com", "password": "Aa12345!", "role": "admin"})
    assert response.status_code == 201
    assert response.json()["username"] == "admin01"
    assert response.json()["role"] == "admin"
