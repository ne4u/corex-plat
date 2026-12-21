"""Integrity tests for the Terraform export.

Covers the regressions fixed alongside the export review:
  - API key lists never export a placeholder key value
  - secret / per-instance settings never reach dev.tfvars
  - settings and singletons holding row IDs are exported by name
  - colliding resource names get distinct keys
  - generated HCL is wired consistently (every variable passed or
    referenced is declared) under every secret-flag combination
  - drift guard: every config table/column is exported, excluded, or
    explicitly acknowledged as awaiting provider support
"""

import io
import json
import re
import shutil
import subprocess
import zipfile

import pytest
from app.core.database import Base
from app.models.api_armor import ApiKeyList, ApiKeyListEntry, AuthPolicy, OpenApiSpec
from app.models.auth import Setting, User
from app.models.cache import CacheConfig
from app.models.logging import VectorSink
from app.models.mcp import (
    McpDlpRule,
    McpGuardrail,
    McpIdentity,
    McpPolicy,
    McpServer,
    McpServerReplica,
    McpSkill,
    McpSkillVersion,
    Team,
    UserTeam,
)
from app.models.page_protect import PageProtectPolicy, PageProtectScript
from app.models.proxy import Backend, BackendRule, Certificate, CipherSuite, FcgiApp, Listener, Server
from app.models.routing import RateLimit, Redirect, RequestHeader, ResponseHeader, ResponseTransform, Rewrite
from app.models.security import DynamicFeed, RiskRule, RiskRuleset, SecurityRule
from app.models.waf import WafException, WafRule
from app.services.api_armor_keys import hash_api_key, mask_api_key
from app.services.crowdsec_secrets import store_secret
from app.services.provider_schema import get_computed_fields, get_provider_field_names
from app.services.terraform_export import (
    AWAITING_PROVIDER_SUPPORT_COLUMNS,
    AWAITING_PROVIDER_SUPPORT_TABLES,
    EXCLUDED_TABLES,
    INTENTIONALLY_UNEXPORTED_COLUMNS,
    PROVIDER_FIELD_OVERRIDES,
    SKIP_FIELDS,
    _append_to_block,
    generate_terraform_export,
)
from sqlalchemy import inspect as sa_inspect
from tests.factories import make_backend, make_listener
from tests.services.test_terraform_export import _populate_full_config


def _export(db, **kwargs) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BytesIO(generate_terraform_export(db, **kwargs)))


def _read(zf, path) -> str:
    return zf.read(path).decode("utf-8")


def _all_text(zf) -> str:
    return "\n".join(_read(zf, n) for n in zf.namelist())


# ─── API key lists ──────────────────────────────────────────────────────────


class TestApiKeyEntries:
    def _seed(self, db):
        raw = "sk_live_abcdefghijklmnop"
        kl = ApiKeyList(name="partners")
        db.add(kl)
        db.flush()
        db.add(ApiKeyListEntry(list_id=kl.id, value=hash_api_key(raw), key_prefix=mask_api_key(raw), note="acme"))
        db.commit()
        return raw

    @pytest.mark.parametrize("flags", [{}, {"include_secrets": True}])
    def test_no_key_material_or_placeholder_key_exported(self, db, flags):
        raw = self._seed(db)
        zf = _export(db, **flags)
        text = _all_text(zf)
        assert raw not in text
        assert hash_api_key(raw) not in text
        # A "****" value would be hashed by the API and accepted as a real key.
        assert '"****"' not in text
        assert "redacted" not in _read(zf, "environments/dev.tfvars")

    def test_entries_come_from_secret_var_and_are_ignored_after_create(self, db):
        self._seed(db)
        zf = _export(db)
        mod = _read(zf, "modules/api-armor/main.tf")
        assert "entries = try(var.api_key_list_entries[each.key], [])" in mod
        assert "ignore_changes = [entries]" in mod
        root_vars = _read(zf, "variables.tf")
        decl = root_vars[root_vars.index('variable "api_key_list_entries"') :].split("\n}\n", 1)[0]
        assert "sensitive   = true" in decl
        secrets = _read(zf, "environments/dev.secrets.tfvars")
        # Placeholder is commented out so an unedited file creates no keys.
        assert '  # "partners" = [{ value = "<api-key>", note = "acme" }]' in secrets


# ─── Secret settings ────────────────────────────────────────────────────────


class TestSecretSettings:
    INSTANCE_SECRETS = {
        "policy_agent_debug_token": "PLAINTEXT-DEBUG-TOKEN",
        "beacon_trust_signing_key": "PLAINTEXT-SIGNING-KEY",
        "captcha_cookie_secret": "PLAINTEXT-COOKIE-SECRET",
    }

    @pytest.mark.parametrize("flags", [{}, {"include_system_secrets": True}, {"include_secrets": True}])
    def test_instance_secrets_never_exported(self, db, flags):
        for k, v in self.INSTANCE_SECRETS.items():
            db.add(Setting(key=k, value=v))
        db.commit()
        text = _all_text(_export(db, **flags))
        for k, v in self.INSTANCE_SECRETS.items():
            assert v not in text, f"{k} leaked"

    def test_encrypted_setting_is_placeholder_when_secrets_off(self, db):
        db.add(Setting(key="crowdsec_api_key", value=store_secret("LAPI-KEY-123")))
        db.add(Setting(key="some_future_secret", value=store_secret("FUTURE")))
        db.commit()
        zf = _export(db)
        tv = _read(zf, "environments/dev.tfvars")
        assert "enc:" not in tv
        assert "crowdsec_api_key" not in tv
        secrets = _read(zf, "environments/dev.secrets.tfvars")
        assert '  # "crowdsec_api_key" = "change-me"' in secrets
        assert '  # "some_future_secret" = "change-me"' in secrets
        assert 'resource "corex_setting" "secret"' in _read(zf, "modules/management/main.tf")

    def test_encrypted_setting_is_decrypted_with_system_secrets(self, db):
        db.add(Setting(key="crowdsec_api_key", value=store_secret("LAPI-KEY-123")))
        db.commit()
        tv = _read(_export(db, include_system_secrets=True), "environments/dev.tfvars")
        assert '"crowdsec_api_key" = "LAPI-KEY-123"' in tv
        assert "enc:" not in tv

    def test_singleton_secret_placeholders_are_commented(self, db):
        """An unedited secrets file must not overwrite live captcha or keepalived secrets."""
        db.add(Setting(key="captcha_provider", value="turnstile"))
        db.add(Setting(key="turnstile_secret", value="REAL-TURNSTILE"))
        db.add(Setting(key="ha_enabled", value="true"))
        db.add(Setting(key="keepalived_auth_password", value="REAL-VRRP"))
        db.commit()
        zf = _export(db)
        secrets = _read(zf, "environments/dev.secrets.tfvars")
        for key in ("turnstile_secret", "keepalived_auth_password"):
            assert f'  # "{key}" = "change-me"' in secrets
            assert f'\n  "{key}" = ' not in secrets, f"{key} has a live placeholder"
        text = _all_text(zf)
        assert "REAL-TURNSTILE" not in text and "REAL-VRRP" not in text
        root_vars = _read(zf, "variables.tf")
        for var in ("captcha_secrets", "ha_config_secrets"):
            decl = root_vars[root_vars.index(f'variable "{var}"') :].split("\n}\n", 1)[0]
            assert "default     = {}" in decl and "sensitive   = true" in decl, var

    def test_client_hash_settings_exported(self, db):
        db.add(Setting(key="page_protect_client_hash_enabled", value="true"))
        db.add(Setting(key="page_protect_client_hash_sample_percent", value="25"))
        db.commit()
        tv = _read(_export(db), "environments/dev.tfvars")
        assert '"page_protect_client_hash_enabled" = "true"' in tv
        assert '"page_protect_client_hash_sample_percent" = "25"' in tv


# ─── ID-bearing settings ────────────────────────────────────────────────────


class TestIdSettingsExportedByName:
    def test_leak_watch_listener_ids_become_names(self, db):
        be = make_backend(db, name="web")
        ln = make_listener(db, backend=be, name="public")
        db.add(Setting(key="leak_watch_listener_ids", value=json.dumps([ln.id])))
        db.commit()
        zf = _export(db)
        tv = _read(zf, "environments/dev.tfvars")
        assert '"leak_watch_listener_ids" = {"kind" = "listeners", "names" = ["public"]}' in tv
        assert re.search(r"^settings = \{[^}]*leak_watch_listener_ids", tv, re.MULTILINE | re.DOTALL) is None
        mgmt = _read(zf, "modules/management/main.tf")
        assert 'resource "corex_setting" "ref"' in mgmt
        assert "listener_ids = module.routing.listener_ids" in _read(zf, "main.tf")
        assert 'to = module.management.corex_setting.ref["leak_watch_listener_ids"]' in _read(zf, "imports.tf")

    def test_unresolvable_scope_is_not_widened(self, db):
        """IDs that match no listener must not be exported as [] (= every listener)."""
        db.add(Setting(key="leak_watch_listener_ids", value="[999]"))
        db.commit()
        assert "leak_watch_listener_ids" not in _read(_export(db), "environments/dev.tfvars")

    def test_api_armor_and_page_protect_backend_ids_become_names(self, db):
        be = make_backend(db, name="shop")
        db.add(Setting(key="api_armor_enabled", value="true"))
        db.add(Setting(key="api_armor_backend_ids", value=json.dumps([be.id])))
        db.add(Setting(key="page_protect_beacon_backend_ids", value=json.dumps([be.id])))
        db.commit()
        zf = _export(db)
        tv = _read(zf, "environments/dev.tfvars")
        assert '"api_armor_backend_ids" = ["shop"]' in tv
        assert '"backend_ids" = ["shop"]' in tv
        aa = _read(zf, "modules/api-armor/main.tf")
        assert "var.backend_ids[n]] for n" not in aa
        assert '[for n in var.api_armor_settings["api_armor_backend_ids"] : var.backend_ids[n]]' in aa
        pp = _read(zf, "modules/page-protect/main.tf")
        assert '[for n in var.page_protect_settings["backend_ids"] : var.backend_ids[n]]' in pp

    def test_backend_name_lookups_fail_instead_of_widening(self, db):
        """An unknown backend name must fail the plan, not become null (= every backend)."""
        be = make_backend(db, name="shop")
        db.add(Setting(key="api_armor_enabled", value="true"))
        db.add(Setting(key="api_armor_backend_ids", value=json.dumps([be.id])))
        db.commit()
        zf = _export(db)
        for mod in ("page-protect", "api-armor"):
            text = _read(zf, f"modules/{mod}/main.tf")
            assert "try([for n in" not in text, mod

    def test_unresolvable_beacon_scope_fails_closed(self, db):
        """A beacon scope naming only deleted backends exports the beacon disabled."""
        make_backend(db, name="shop")
        db.add(Setting(key="page_protect_beacon_backend_ids", value="[999]"))
        db.add(Setting(key="page_protect_beacon_injection_enabled", value="true"))
        db.add(Setting(key="page_protect_beacon_trust_enabled", value="true"))
        db.commit()
        tv = _read(_export(db), "environments/dev.tfvars")
        assert '"beacon_injection_enabled" = false' in tv
        assert '"beacon_trust_enabled" = false' in tv

    def test_partially_resolvable_beacon_scope_keeps_known_backends(self, db):
        be = make_backend(db, name="shop")
        db.add(Setting(key="page_protect_beacon_backend_ids", value=json.dumps([be.id, 999])))
        db.add(Setting(key="page_protect_beacon_injection_enabled", value="true"))
        db.commit()
        tv = _read(_export(db), "environments/dev.tfvars")
        assert '"backend_ids" = ["shop"]' in tv
        assert '"beacon_injection_enabled" = true' in tv


# ─── Keys and names ─────────────────────────────────────────────────────────


def test_keepalived_secret_merge_is_not_swallowed(db):
    """A failed merge must surface as an error, not silently drop keepalived."""
    db.add(Setting(key="ha_enabled", value="true"))
    db.add(Setting(key="keepalived_vip", value="10.0.0.5"))
    db.add(Setting(key="keepalived_auth_password", value="pw"))
    db.commit()
    mgmt = _read(_export(db), "modules/management/main.tf")
    assert '  keepalived = merge(try(var.ha_config["keepalived"], {}), ' in mgmt
    assert "keepalived = try(merge(" not in mgmt


class TestNameCollisions:
    def test_colliding_names_get_distinct_keys(self, db):
        a = make_backend(db, name="API-Web")
        b = make_backend(db, name="api_web")
        make_listener(db, backend=b, name="edge")
        db.commit()
        zf = _export(db)
        tv = _read(zf, "environments/dev.tfvars")
        assert '"api_web" = {' in tv and f'"api_web_{b.id}" = {{' in tv
        assert '"name" = "API-Web"' in tv and '"name" = "api_web"' in tv
        # The listener's FK points at the second backend's disambiguated key.
        assert f'"default_backend_id" = "api_web_{b.id}"' in tv
        imports = _read(zf, "imports.tf")
        assert f'corex_backend.this["api_web_{b.id}"]' in imports
        assert a.id != b.id

    def test_vector_sink_keeps_original_name(self, db):
        db.add(VectorSink(name="Ops Splunk", type="http", source="corex", enabled=True, options={}))
        db.commit()
        mod = _read(_export(db), "modules/observability/main.tf")
        assert "name     = try(each.value.name, each.key)" in mod

    def test_import_ids_are_escaped(self, db):
        make_backend(db, name='we"ird\\name')
        db.commit()
        imports = _read(_export(db), "imports.tf")
        assert 'id = "we\\"ird\\\\name"' in imports


def test_append_to_block_keeps_inner_braces():
    block = 'resource "x" "y" {\n  a = { for k, v in var.m : k => v }\n}'
    out = _append_to_block(block, ["  b = 1"])
    assert out == 'resource "x" "y" {\n  a = { for k, v in var.m : k => v }\n  b = 1\n}'


# ─── Wiring consistency ─────────────────────────────────────────────────────

FLAG_SETS = [
    {},
    {"include_secrets": True},
    {"include_system_secrets": True},
    {"include_certs": True},
    {"include_users_identities": True},
]


def _declared_vars(text: str) -> set[str]:
    return set(re.findall(r'^variable "(\w+)"', text, re.MULTILINE))


def _var_refs(text: str) -> set[str]:
    return set(re.findall(r"\bvar\.(\w+)", text))


def _module_blocks(main_tf: str) -> dict[str, tuple[str, set[str]]]:
    """{module label: (source dir, argument names)} from the root main.tf."""
    out = {}
    for m in re.finditer(r'^module "(\w+)" \{\n(.*?)^\}', main_tf, re.MULTILINE | re.DOTALL):
        body = m.group(2)
        source = re.search(r'source = "\./modules/([\w-]+)"', body).group(1)
        args = set(re.findall(r"^  (\w+) = ", body, re.MULTILINE)) - {"source"}
        out[m.group(1)] = (source, args)
    return out


@pytest.mark.parametrize("flags", FLAG_SETS, ids=lambda f: ",".join(f) or "default")
def test_generated_variables_are_wired(db, flags):
    """Every module argument and var.* reference is declared (a terraform-validate stand-in)."""
    _populate_full_config(db)
    zf = _export(db, **flags)
    names = set(zf.namelist())

    root_decl = _declared_vars(_read(zf, "variables.tf"))
    root_text = "\n".join(_read(zf, f) for f in ("main.tf", "providers.tf", "locals.tf") if f in names)
    missing_root = _var_refs(root_text) - root_decl
    assert not missing_root, f"root references undeclared variables: {sorted(missing_root)}"

    for label, (source, args) in _module_blocks(_read(zf, "main.tf")).items():
        decl = _declared_vars(_read(zf, f"modules/{source}/variables.tf"))
        undeclared_args = args - decl
        assert not undeclared_args, f"module {label} passed undeclared arguments: {sorted(undeclared_args)}"
        mod_text = "\n".join(
            _read(zf, f"modules/{source}/{f}") for f in ("main.tf", "locals.tf") if f"modules/{source}/{f}" in names
        )
        missing = _var_refs(mod_text) - decl
        assert not missing, f"module {label} references undeclared variables: {sorted(missing)}"


@pytest.mark.parametrize("flags", [{}, {"include_secrets": True}], ids=["default", "include_secrets"])
def test_emitted_resource_types_exist_in_provider(db, flags):
    """Every corex_* resource type the export emits must exist in the provider schema."""
    from app.services.provider_schema import _resource_schemas

    _populate_full_config(db)
    zf = _export(db, **flags)
    emitted = set()
    for name in zf.namelist():
        if name.endswith(".tf"):
            emitted |= set(re.findall(r'resource "corex_(\w+)"', _read(zf, name)))
    unknown = emitted - set(_resource_schemas())
    assert not unknown, f"export emits resource types the provider doesn't have: {sorted(unknown)}"


@pytest.mark.skipif(shutil.which("terraform") is None, reason="terraform CLI not installed")
@pytest.mark.parametrize("flags", [{}, {"include_secrets": True}], ids=["default", "include_secrets"])
def test_generated_hcl_parses(db, tmp_path, flags):
    """terraform fmt parses every .tf/.tfvars file and fails on syntax errors."""
    _populate_full_config(db)
    _export(db, **flags).extractall(tmp_path)
    result = subprocess.run(
        ["terraform", "fmt", "-recursive", "-write=false", "-list=false", str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


# ─── Drift guard ────────────────────────────────────────────────────────────

# Every provider resource built from a model, and the model it reads.
EXPORTED_MODELS = {
    "certificate": Certificate,
    "cipher_suite": CipherSuite,
    "fcgi_app": FcgiApp,
    "backend": Backend,
    "server": Server,
    "listener": Listener,
    "backend_rule": BackendRule,
    "rate_limit": RateLimit,
    "response_header": ResponseHeader,
    "request_header": RequestHeader,
    "redirect": Redirect,
    "rewrite": Rewrite,
    "response_transform": ResponseTransform,
    "dynamic_feed": DynamicFeed,
    "security_rule": SecurityRule,
    "waf_rule": WafRule,
    "waf_exception": WafException,
    "cache_config": CacheConfig,
    "page_protect_policy": PageProtectPolicy,
    "page_protect_script": PageProtectScript,
    "api_armor_auth_policy": AuthPolicy,
    "api_armor_openapi_spec": OpenApiSpec,
    "risk_ruleset": RiskRuleset,
    "risk_rule": RiskRule,
    "user": User,
    "mcp_team": Team,
    "mcp_team_member": UserTeam,
    "mcp_server": McpServer,
    "mcp_server_replica": McpServerReplica,
    "mcp_identity": McpIdentity,
    "mcp_policy": McpPolicy,
    "mcp_dlp_rule": McpDlpRule,
    "mcp_guardrail": McpGuardrail,
    "mcp_skill": McpSkill,
    "mcp_skill_version": McpSkillVersion,
}

# Tables exported through something other than EXPORTED_MODELS (nested
# entries, singleton settings, custom builders).
OTHER_EXPORTED_TABLES = {
    "custom_error_pages",
    "network_lists",
    "asn_lists",
    "geo_lists",
    "ja4_lists",
    "pattern_lists",
    "network_list_entries",
    "asn_list_entries",
    "geo_list_entries",
    "ja4_list_entries",
    "pattern_list_entries",
    "cache_rules",
    "api_key_lists",
    "api_key_list_entries",
    "vector_sinks",
    "settings",
}


def test_every_table_is_exported_or_acknowledged():
    exported = {m.__tablename__ for m in EXPORTED_MODELS.values()} | OTHER_EXPORTED_TABLES
    acknowledged = exported | EXCLUDED_TABLES | set(AWAITING_PROVIDER_SUPPORT_TABLES)
    unknown = set(Base.metadata.tables) - acknowledged
    assert not unknown, (
        f"New tables {sorted(unknown)} are neither exported nor listed in EXCLUDED_TABLES "
        "(runtime state) or AWAITING_PROVIDER_SUPPORT_TABLES (config the provider can't express yet)."
    )


@pytest.mark.parametrize("resource_type", sorted(EXPORTED_MODELS))
def test_every_column_is_exported_or_acknowledged(resource_type):
    """A model column the provider schema doesn't know is silently dropped by the
    exporter — make that an explicit, reviewed decision instead."""
    model = EXPORTED_MODELS[resource_type]
    overrides = PROVIDER_FIELD_OVERRIDES.get(resource_type, {})
    rename = overrides.get("rename", {})
    schema = get_provider_field_names(resource_type)
    assert schema, f"provider schema has no corex_{resource_type}"
    acknowledged = (
        SKIP_FIELDS
        | set(overrides.get("skip", set()))
        | set(overrides.get("raw_int_skip", set()))
        | get_computed_fields(resource_type)
        | AWAITING_PROVIDER_SUPPORT_COLUMNS.get(resource_type, set())
        | INTENTIONALLY_UNEXPORTED_COLUMNS.get(resource_type, set())
    )
    dropped = {
        col.key
        for col in sa_inspect(model).columns
        if rename.get(col.key, col.key) not in schema and col.key not in acknowledged
    }
    assert not dropped, (
        f"corex_{resource_type}: columns {sorted(dropped)} are not in the provider schema and would be "
        "dropped silently. Add provider support (and regenerate corex_provider_schema.json), or list them "
        "in AWAITING_PROVIDER_SUPPORT_COLUMNS / INTENTIONALLY_UNEXPORTED_COLUMNS."
    )


def test_acknowledged_columns_are_not_stale():
    """Entries must be removed once the provider supports them (or the column is gone)."""
    for registry in (AWAITING_PROVIDER_SUPPORT_COLUMNS, INTENTIONALLY_UNEXPORTED_COLUMNS):
        for resource_type, cols in registry.items():
            model_cols = {c.key for c in sa_inspect(EXPORTED_MODELS[resource_type]).columns}
            schema = get_provider_field_names(resource_type)
            for col in cols:
                assert col in model_cols, f"{resource_type}.{col} no longer exists on the model"
                if registry is AWAITING_PROVIDER_SUPPORT_COLUMNS:
                    assert col not in schema, f"{resource_type}.{col} is now in the provider schema; remove it"
