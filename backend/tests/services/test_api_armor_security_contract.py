"""Contract tests for the API Armor security fixes."""

import json

import pytest
from app.models.api_armor import ApiAnomaly, ApiProfile, ApiSchema
from app.services.api_armor_keys import hash_api_key
from app.services.api_armor_profiler import ingest_profiling_entry
from app.services.api_armor_schemas import (
    _merge_schemas_python,
    extract_schemas_from_openapi,
    merge_learned_schema,
)


def test_second_observation_persists_dimensions(db):
    first = {
        "method": "POST",
        "path": "/api/v1/items",
        "content_type": "application/json",
        "auth_type": "jwt",
        "body_structure": {"top_keys": ["name"]},
        "response_status": 200,
    }
    second = {
        "method": "POST",
        "path": "/api/v1/items",
        "content_type": "application/vnd.api+json",
        "auth_type": "api_key",
        "body_structure": {"top_keys": ["email", "name"]},
        "response_status": 201,
    }
    ingest_profiling_entry(db, first)
    db.commit()
    ingest_profiling_entry(db, second)
    db.commit()
    db.expire_all()

    profile = db.query(ApiProfile).one()
    assert profile.sample_count == 2
    assert profile.enforcement == "log_only"
    values = profile.dimensions["content_type"]["values"]
    assert "application/json" in values
    assert "application/vnd.api+json" in values
    assert profile.dimensions["auth_type"]["values"] == ["jwt", "api_key"]
    assert json.dumps(["email", "name"]) in profile.dimensions["body_structure"]["values"]
    assert profile.status_codes["201"] == 1


def test_learned_schema_stays_disabled_widens_arrays_and_normalizes_paths(db):
    merge_learned_schema(db, "POST", "/Users/1/", {"tags": ["a"]})
    merge_learned_schema(db, "POST", "/users/2", {"tags": ["a", "b"], "name": "ada"})
    rows = db.query(ApiSchema).filter(ApiSchema.source == "learned").all()
    assert len(rows) == 1
    schema = rows[0]
    assert schema.path == "/users/:id"
    assert schema.enabled is False
    assert schema.sample_count == 2
    assert schema.schema["properties"]["tags"]["maxItems"] == 2
    assert "name" in schema.schema["properties"]


def test_merge_flattens_nested_type_unions():
    merged = _merge_schemas_python({"type": ["string", "integer"]}, {"type": "boolean"})
    assert merged["type"] == ["string", "integer", "boolean"]


def test_openapi_ref_cycle_is_a_value_error():
    spec = {
        "openapi": "3.0.3",
        "paths": {
            "/a": {
                "post": {
                    "requestBody": {"content": {"application/vnd.api+json": {"schema": {"$ref": "#/components/schemas/A"}}}}
                }
            }
        },
        "components": {
            "schemas": {
                "A": {"$ref": "#/components/schemas/B"},
                "B": {"$ref": "#/components/schemas/A"},
            }
        },
    }
    with pytest.raises(ValueError, match="cyclic"):
        extract_schemas_from_openapi(spec)


def test_reusable_request_body_ref_resolves():
    spec = {
        "openapi": "3.0.3",
        "paths": {"/users": {"post": {"requestBody": {"$ref": "#/components/requestBodies/CreateUser"}}}},
        "components": {
            "requestBodies": {
                "CreateUser": {
                    "required": False,
                    "content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}},
                }
            }
        },
    }
    schemas = extract_schemas_from_openapi(spec)
    assert schemas[0]["body_required"] is False
    assert schemas[0]["schema"]["properties"]["name"]["type"] == "string"


def test_key_list_update_keeps_masked_entries(client, db):
    from app.models.api_armor import ApiKeyListEntry

    created = client.post(
        "/api/v1/api-armor/api-key-lists",
        json={"name": "retain-keys", "entries": ["super-secret-key"]},
    )
    assert created.status_code == 200
    lid = created.json()["id"]
    shown = created.json()["entries"][0]["value"]
    updated = client.put(
        f"/api/v1/api-armor/api-key-lists/{lid}",
        json={"description": "renamed", "entries": [shown]},
    )
    assert updated.status_code == 200
    stored = db.query(ApiKeyListEntry).filter(ApiKeyListEntry.list_id == lid).one()
    assert stored.value == hash_api_key("super-secret-key")


def test_swagger_required_body_is_preserved():
    spec = {
        "swagger": "2.0",
        "paths": {
            "/pets": {
                "post": {
                    "parameters": [
                        {
                            "in": "body",
                            "name": "body",
                            "required": True,
                            "schema": {"$ref": "#/definitions/Pet"},
                        }
                    ]
                }
            }
        },
        "definitions": {"Pet": {"type": "object", "properties": {"name": {"type": "string"}}}},
    }
    schemas = extract_schemas_from_openapi(spec)
    assert schemas[0]["body_required"] is True


def test_shared_mask_removal_uses_entry_id(client, db):
    from app.models.api_armor import ApiKeyListEntry

    created = client.post(
        "/api/v1/api-armor/api-key-lists",
        json={"name": "twin-masks", "entries": ["aaaa-key-one", "bbbb-key-two"]},
    )
    assert created.status_code == 200
    lid = created.json()["id"]
    keep = created.json()["entries"][0]
    updated = client.put(
        f"/api/v1/api-armor/api-key-lists/{lid}",
        json={"entries": [{"id": keep["id"], "value": keep["value"]}]},
    )
    assert updated.status_code == 200
    rows = db.query(ApiKeyListEntry).filter(ApiKeyListEntry.list_id == lid).all()
    assert len(rows) == 1
    assert rows[0].id == keep["id"]
    assert rows[0].value == hash_api_key("aaaa-key-one")


def test_swagger_definitions_and_json_suffix_resolve():
    spec = {
        "swagger": "2.0",
        "paths": {
            "/pets": {
                "post": {
                    "parameters": [
                        {"in": "body", "name": "body", "schema": {"$ref": "#/definitions/Pet"}}
                    ]
                }
            }
        },
        "definitions": {"Pet": {"type": "object", "properties": {"name": {"type": "string"}}}},
    }
    schemas = extract_schemas_from_openapi(spec)
    assert schemas[0]["schema"]["properties"]["name"]["type"] == "string"
    assert "$ref" not in json.dumps(schemas[0]["schema"])


def test_anomalies_round_trip_expected_values(db):
    from app.api.v1.api_armor import _coerce_expected_values

    row = ApiAnomaly(
        method="POST",
        path="/users/:id",
        dimension="content_type",
        observed_value="text/plain",
        expected_values=json.dumps(["application/json"]),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    coerced = _coerce_expected_values(row.expected_values)
    assert coerced == {"values": ["application/json"]}


def test_jwt_secret_env_prefix_and_viewer_key_denial(client, db):
    from app.api.deps import get_current_user
    from app.main import app
    from app.models.models import User

    bad = client.post(
        "/api/v1/api-armor/auth-policies",
        json={"name": "leaky", "auth_type": "jwt", "jwt_secret_env": "SECRET_KEY"},
    )
    assert bad.status_code == 422

    ok = client.post(
        "/api/v1/api-armor/auth-policies",
        json={"name": "pinned", "auth_type": "both", "jwt_secret_env": "API_ARMOR_JWT_MAIN", "jwt_algorithm": "HS256"},
    )
    assert ok.status_code == 200
    assert ok.json()["auth_type"] == "both"
    assert ok.json()["jwt_algorithm"] == "hs256"

    created = client.post("/api/v1/api-armor/api-key-lists", json={"name": "keys", "entries": ["super-secret-key"]})
    assert created.status_code == 200
    shown = created.json()["entries"][0]["value"]
    assert "super-secret-key" not in shown
    assert shown != hash_api_key("super-secret-key")

    app.dependency_overrides[get_current_user] = lambda: User(
        username="viewer", role="viewer", is_admin=False, hashed_password="x"
    )
    denied = client.get("/api/v1/api-armor/api-key-lists")
    assert denied.status_code == 403


def test_profile_get_matches_client_path(client, db):
    profile = ApiProfile(method="GET", path="/users/:id", dimensions={"content_type": {"values": ["application/json"], "count": 1}}, sample_count=1)
    db.add(profile)
    db.commit()
    db.refresh(profile)
    resp = client.get(f"/api/v1/api-armor/profiles/{profile.id}")
    assert resp.status_code == 200
    assert resp.json()["enforcement"] == "log_only"
    missing = client.get("/api/v1/api-armor/profiles/999999")
    assert missing.status_code == 404
