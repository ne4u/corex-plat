"""Setting keys that hold secret material.

Shared by the backup exporter and the Terraform exporter so a new secret
setting only has to be registered once.
"""

# Operator-supplied secrets. Exports and non-secret backups must never carry
# these in plaintext; they become placeholders unless secrets are requested.
SECRET_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "maxmind_license_key",
        "crowdsec_api_key",
        "crowdsec_cti_api_key",
        "cap_secret",
        "recaptcha_secret",
        "turnstile_secret",
        "keepalived_auth_password",
    }
)

# Secrets each instance generates for itself on first use. They are not
# configuration: copying them to another instance would only share a key
# that should be unique, so they are never exported.
INSTANCE_SECRET_SETTING_KEYS: frozenset[str] = frozenset(
    {
        "captcha_cookie_secret",
        "pp_hasher_bypass_token",
        "policy_agent_debug_token",
        "beacon_trust_signing_key",
        # The URL is often all it takes to post (Slack), so it is stored encrypted
        # with the key of this instance
        "page_protect_alert_webhook_secret",
        "page_protect_alert_webhook_url",
        "mcp_alert_webhook_url",
    }
)

# Prefix of values encrypted with an instance-local Fernet key. Any setting
# value carrying it is secret, whether or not its key is listed above.
ENCRYPTED_VALUE_PREFIX = "enc:"


def is_secret_setting(key: str, value: object) -> bool:
    """True when a setting's key or stored value marks it as secret."""
    if key in SECRET_SETTING_KEYS or key in INSTANCE_SECRET_SETTING_KEYS:
        return True
    return isinstance(value, str) and value.startswith(ENCRYPTED_VALUE_PREFIX)
