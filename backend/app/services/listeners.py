from sqlalchemy.orm import Session

from ..models.proxy import BackendRule, CipherSuite, Listener
from ..schemas.listeners import ListenerCreate, ListenerUpdate
from .listener_validation import validate_prospective_listener
from .references import raise_if_listener_used
from .upstream_tls import normalize_alpn


def list_listeners(db: Session):
    return db.query(Listener).all()


def get_listener(db: Session, lid: int):
    return db.query(Listener).filter(Listener.id == lid).first()


def _normalize_cipher_suite_reference(db: Session, data: dict, existing: Listener | None = None) -> None:
    """Resolve transitional options.cipher_suite names into immutable FK ids."""
    options_in_payload = isinstance(data.get("options"), dict)
    if not options_in_payload and "cipher_suite_id" not in data:
        return

    if options_in_payload:
        options = dict(data.get("options") or {})
    elif existing is not None:
        options = dict(existing.options or {})
    else:
        options = {}

    legacy_present = "cipher_suite" in options
    legacy_name = str(options.get("cipher_suite") or "").strip() if legacy_present else ""
    id_in_payload = "cipher_suite_id" in data
    suite_id = data.get("cipher_suite_id") if id_in_payload else None

    if legacy_present:
        if not legacy_name:
            data["cipher_suite_id"] = None
            options["cipher_suite"] = ""
        else:
            suite = db.query(CipherSuite).filter(CipherSuite.name == legacy_name).first()
            if not suite and existing is not None and id_in_payload:
                # Full-form UI updates echo the stored transitional name along
                # with the immutable id. If the suite was renamed after the
                # listener was saved, treat that exact stored pair as an echo
                # rather than a user-supplied conflicting name and refresh the
                # compatibility mirror from the canonical id.
                existing_options = existing.options or {}
                if (
                    suite_id == existing.cipher_suite_id
                    and legacy_name == str(existing_options.get("cipher_suite") or "").strip()
                ):
                    suite = db.get(CipherSuite, suite_id) if suite_id else None
            if not suite:
                raise ValueError(f"cipher suite '{legacy_name}' not found")
            if id_in_payload and suite_id not in (None, suite.id):
                raise ValueError("cipher_suite_id conflicts with options.cipher_suite")
            data["cipher_suite_id"] = suite.id
            options["cipher_suite"] = suite.name
    elif id_in_payload:
        if suite_id is None:
            options["cipher_suite"] = ""
        else:
            suite = db.get(CipherSuite, suite_id)
            if not suite:
                raise ValueError(f"cipher suite id {suite_id} not found")
            options["cipher_suite"] = suite.name

    if options_in_payload or id_in_payload:
        data["options"] = options


def _match_mode_to_protocol(data: dict, existing: Listener | None = None) -> None:
    """Keep `mode` in step with `protocol`, as the UI does.

    API clients often send only the protocol. With protocol `tcp` and the
    default mode `http`, the listener would be both an HTTP and a TCP one.
    """
    protocol = data.get("protocol", existing.protocol if existing else None)
    if protocol == "tcp":
        data["mode"] = "tcp"
    elif existing is not None and existing.protocol == "tcp" and "mode" not in data:
        data["mode"] = "http"


def _normalize_listener_alpn(data: dict) -> None:
    if "alpn" in data:
        data["alpn"] = normalize_alpn(data.get("alpn"))


def _validate_listener_options(data: dict) -> None:
    options = data.get("options")
    if not isinstance(options, dict):
        return
    alt_svc = options.get("alt_svc")
    if alt_svc is not None and any(ord(ch) < 32 or ord(ch) == 127 for ch in str(alt_svc)):
        raise ValueError("options.alt_svc must not contain control characters")


def create_listener(db: Session, l_in: ListenerCreate):
    data = l_in.model_dump()
    _match_mode_to_protocol(data)
    _normalize_cipher_suite_reference(db, data)
    _normalize_listener_alpn(data)
    _validate_listener_options(data)
    validate_prospective_listener(db, data)
    obj = Listener(**data)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_listener(db: Session, lid: int, l_in: ListenerUpdate):
    obj = get_listener(db, lid)
    if not obj:
        return None
    data = l_in.model_dump(exclude_unset=True)
    _match_mode_to_protocol(data, existing=obj)
    _normalize_cipher_suite_reference(db, data, existing=obj)
    _normalize_listener_alpn(data)
    _validate_listener_options(data)
    validate_prospective_listener(db, data, listener_id=lid)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


def delete_listener(db: Session, lid: int):
    obj = get_listener(db, lid)
    if not obj:
        return False
    raise_if_listener_used(db, obj)
    # Remove any routing rules that reference this listener so the delete
    # doesn't fail due to a foreign-key constraint.
    for rule in db.query(BackendRule).filter(BackendRule.listener_id == lid).all():
        db.delete(rule)
    db.delete(obj)
    db.commit()
    return True
