from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..services.cipher_validation import validate_openssl_cipher_list
from ._base import _optional_update


class CipherSuiteFields(BaseModel):
    name: str
    baseline: str = Field(..., pattern="^(fips|fedramp|pci|modern|custom)$")
    ciphers: str | None = None
    tls_options: str | None = "no-sslv3 no-tlsv10 no-tlsv11"
    min_tls_version: str | None = "TLSv1.2"
    quantum_safe: bool = False
    hsts_enabled: bool = True
    hsts_max_age: int | None = 31536000
    hsts_include_subdomains: bool | None = True
    hsts_preload: bool | None = False


class CipherSuiteBase(CipherSuiteFields):
    @field_validator("ciphers")
    @classmethod
    def _validate_ciphers(cls, v: str | None) -> str | None:
        return validate_openssl_cipher_list(v)


class CipherSuiteCreate(CipherSuiteBase):
    pass


CipherSuiteUpdate = _optional_update(CipherSuiteBase)


class CipherSuiteResponse(CipherSuiteFields):
    id: int

    model_config = ConfigDict(from_attributes=True)


__all__ = ["CipherSuiteBase", "CipherSuiteCreate", "CipherSuiteFields", "CipherSuiteResponse", "CipherSuiteUpdate"]
