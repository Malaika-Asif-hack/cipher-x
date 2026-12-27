from app import create_app


def test_role_checkout_migration_restart(tmp_path):
    config = {"TESTING": True, "DATABASE": str(tmp_path / "test.sqlite3")}
    app = create_app(config)
    client = app.test_client()
    client.get("/secure")
    with client.session_transaction() as s:
        token = s["csrf"]
    client.environ_base["HTTP_X_CSRF_TOKEN"] = token

    def post(path, data):
        return client.post("/api/v3/" + path, json=data)

    assert post("setup", {"password": "fictional-password-123"}).status_code == 200
    for role in ("courier", "accountant", "auditor"):
        assert (
            post(
                "users",
                {"name": role, "password": "fictional-password-123", "role": role},
            ).status_code
            == 200
        )
    customer = dict(
        name="Ali",
        email="ali@example.com",
        phone="03000000000",
        address="Fictional Street",
        city="Demo",
        postal_code="44000",
        country="Pakistan",
    )
    response = post(
        "orders",
        dict(
            customer=customer,
            payment={"method": "cod"},
            items=[{"id": 1, "qty": 1}, {"id": 3, "qty": 1}],
        ),
    )
    assert response.status_code == 200 and response.json["total"] == 7700
    oid = response.json["id"]
    assert post("migrate", {}).json["verified"]
    assert post(f"orders/{oid}/delivery", {}).json["data"]["customer"]["name"] == "Ali"
    assert client.get("/api/v3/audit").json["verification"]["passed"]
    for role, compartment in [
        ("courier", "delivery"),
        ("accountant", "payment"),
        ("auditor", None),
    ]:
        assert (
            post(
                "login", {"name": role, "password": "fictional-password-123"}
            ).status_code
            == 200
        )
        for c in ("delivery", "payment"):
            assert post(f"orders/{oid}/{c}", {}).status_code == (
                200 if c == compartment else 403
            )
        assert post("migrate", {}).status_code == 403
    restarted = create_app(config)
    assert restarted.test_client().get("/api/v3/orders").status_code == 403
