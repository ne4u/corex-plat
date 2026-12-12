"""Contract tests for the policy-agent API Armor bundle export.

The legacy HAProxy ``api_armor_writer`` file dump is gone; the Angie /
policy-agent path is the only runtime consumer.
"""

import json

from app.models.api_armor import ApiKeyList, ApiKeyListEntry, ApiProfile, ApiSchema, AuthPolicy
from app.services.api_armor_keys import hash_api_key
from app.services.policy_agent import _api_armor


SAMPLE_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "email": {"type": "string"},
    },
    "required": ["name", "email"],
}


def _import_spec(db):
    from app.services.api_armor_schemas import import_openapi_spec

    spec_text = json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Test API", "version": "1.0.0"},
            "paths": {
                "/api/v1/users": {
                    "post": {
                        "operationId": "createUser",
                        "requestBody": {
                            "content": {"application/json": {"schema": SAMPLE_SCHEMA}}
                        },
                    }
                },
                "/api/v1/users/{id}": {
                    "put": {
                        "operationId": "updateUser",
                        "requestBody": {
                            "content": {"application/json": {"schema": SAMPLE_SCHEMA}}
                        },
                    }
                },
            },
        }
    )
    return import_openapi_spec(db, name="test-spec", spec_text=spec_text)


def test_bundle_excludes_disabled_schemas(db):
    _import_spec(db)
    schema = db.query(ApiSchema).filter(ApiSchema.method == "POST").first()
    schema.enabled = False
    db.commit()

    bundle = _api_armor(db)
    methods = {s["method"] for s in bundle["schemas"]}
    assert methods == {"PUT"}


def test_bundle_exports_hashed_keys_and_profile_enforcement(db):
    key_list = ApiKeyList(name="bundle-keys", description="Test")
    db.add(key_list)
    db.flush()
    db.add(ApiKeyListEntry(list_id=key_list.id, value="plain-secret-key"))
    db.add(
        AuthPolicy(
            name="jwt-policy",
            auth_type="jwt",
            jwt_algorithm="HS256",
            jwt_secret_env="API_ARMOR_JWT_SECRET",
            on_failure="block",
            enabled=True,
        )
    )
    db.add(
        ApiProfile(
            method="POST",
            path="/api/v1/users",
            dimensions={"content_type": {"values": ["application/json"], "count": 10}},
            sample_count=150,
            learned=True,
            enforcement="enforce",
        )
    )
    db.add(ApiProfile(method="GET", path="/api/v1/users", dimensions={}, sample_count=1, learned=False))
    db.commit()

    bundle = _api_armor(db)
    hashes = bundle["api_key_lists"][str(key_list.id)]
    assert hashes == [hash_api_key("plain-secret-key")]
    assert "plain-secret-key" not in json.dumps(bundle["api_key_lists"])

    assert len(bundle["auth_policies"]) == 1
    assert bundle["auth_policies"][0]["name"] == "jwt-policy"
    assert bundle["auth_policies"][0]["jwt_secret_env"] == "API_ARMOR_JWT_SECRET"

    assert len(bundle["profiles"]) == 1
    assert bundle["profiles"][0]["method"] == "POST"
    assert bundle["profiles"][0]["enforcement"] == "enforce"
