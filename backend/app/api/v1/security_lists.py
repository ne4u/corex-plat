"""Security list and dynamic feed endpoints."""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session, selectinload

from ...core.config import get_settings
from ...models.models import *
from ...schemas.security_lists import *
from ...services.security_list_feeds import refresh_feed as refresh_dynamic_feed
from ...services.security_lists import (
    bots_using_feed,
    build_in_use_message,
    find_list_references,
    get_country_options,
    rename_list_references,
    safe_filename,
    validate_asn_value,
    validate_country_code,
    validate_ja4_value,
    validate_list_name,
    validate_network_value,
    validate_pattern_value,
)
from ..deps import get_current_user, get_db, rate_limit, require_write

settings = get_settings()
router = APIRouter()


def _network_list_response(lst) -> NetworkListResponse:
    return NetworkListResponse(
        id=lst.id,
        name=lst.name,
        description=lst.description,
        entry_count=len(lst.entries),
        entries=[NetworkListEntryResponse.model_validate(e) for e in lst.entries],
        created_at=lst.created_at,
        updated_at=lst.updated_at,
    )


def _asn_list_response(lst) -> AsnListResponse:
    return AsnListResponse(
        id=lst.id,
        name=lst.name,
        description=lst.description,
        entry_count=len(lst.entries),
        entries=[AsnListEntryResponse.model_validate(e) for e in lst.entries],
        created_at=lst.created_at,
        updated_at=lst.updated_at,
    )


def _geo_list_response(lst) -> GeoListResponse:
    return GeoListResponse(
        id=lst.id,
        name=lst.name,
        description=lst.description,
        entry_count=len(lst.entries),
        entries=[GeoListEntryResponse.model_validate(e) for e in lst.entries],
        created_at=lst.created_at,
        updated_at=lst.updated_at,
    )


def _ja4_list_response(lst) -> Ja4ListResponse:
    return Ja4ListResponse(
        id=lst.id,
        name=lst.name,
        description=lst.description,
        entry_count=len(lst.entries),
        entries=[Ja4ListEntryResponse.model_validate(e) for e in lst.entries],
        created_at=lst.created_at,
        updated_at=lst.updated_at,
    )


def _pattern_list_response(lst) -> PatternListResponse:
    return PatternListResponse(
        id=lst.id,
        name=lst.name,
        description=lst.description,
        entry_count=len(lst.entries),
        entries=[PatternListEntryResponse.model_validate(e) for e in lst.entries],
        created_at=lst.created_at,
        updated_at=lst.updated_at,
    )


def _replace_entries(db: Session, lst, entry_cls, entries, validator=None):
    """Replace all entries on a list with the provided inline entries.

    Args:
        db: SQLAlchemy session
        lst: the list model instance
        entry_cls: the entry model class
        entries: list of EntryInline schemas (value, note)
        validator: optional function to validate each value
    """
    # Delete existing entries
    for existing in list(lst.entries):
        db.delete(existing)
    db.flush()
    # Create new entries
    for e in entries:
        value = validator(e.value) if validator else e.value
        db.add(entry_cls(list_id=lst.id, value=value, note=e.note))


def _touch_list(db: Session, model_cls, lid: int):
    """Bump a list's updated_at timestamp to now (used when entries change)."""
    lst = db.get(model_cls, lid)
    if lst:
        lst.updated_at = datetime.now(UTC)


_LIST_KINDS = {
    "network": (NetworkList, NetworkListEntry, validate_network_value),
    "asn": (AsnList, AsnListEntry, validate_asn_value),
    "geo": (GeoList, GeoListEntry, validate_country_code),
    "ja4": (Ja4List, Ja4ListEntry, validate_ja4_value),
    "pattern": (PatternList, PatternListEntry, validate_pattern_value),
}


def _free_name(db: Session, kind: str, name: str, lid: int | None = None) -> str:
    """The name for a list, checked. ``lid`` is the list that gets it, if there is one already."""
    try:
        name = validate_list_name(name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    model = _LIST_KINDS[kind][0]
    for other_id, other in db.query(model.id, model.name).all():
        if other_id == lid:
            continue
        if other == name:
            raise HTTPException(status_code=409, detail=f"There is already a list of this type named '{name}'.")
        # Angie reads lists from files.
        if safe_filename(other) == safe_filename(name):
            raise HTTPException(
                status_code=409, detail=f"The name '{name}' is too similar to that of the list '{other}'."
            )
    return name


def _rename_list(db: Session, kind: str, lst, data: dict) -> None:
    """Check the new name in an update, if there is one, and give it to
    everything that uses the list. A name from before they were checked can stay."""
    if data.get("name", lst.name) == lst.name:
        return
    data["name"] = _free_name(db, kind, data["name"], lst.id)
    rename_list_references(db, kind, lst.name, data["name"])


def _check_feed_name(db: Session, name: str, fid: int | None = None) -> None:
    other = db.query(DynamicFeed).filter(DynamicFeed.name == name).first()
    if other and other.id != fid:
        raise HTTPException(status_code=409, detail=f"There is already a feed named '{name}'.")


@router.post("/security-lists/{kind}/{lid}/entries/batch", response_model=ListEntriesAdded)
def add_list_entries(
    kind: Literal["network", "asn", "geo", "ja4", "pattern"],
    lid: int,
    body: ListEntriesAdd,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Add one or many entries to a network (IP), ASN, geo, JA4 or pattern list in one call. Keeps existing entries."""
    list_cls, entry_cls, validate = _LIST_KINDS[kind]
    lst = db.get(list_cls, lid)
    if not lst:
        raise HTTPException(status_code=404, detail="List not found")
    present = {e.value for e in lst.entries}
    before = len(lst.entries)
    new, errors = [], []
    for e in body.entries:
        try:
            value = validate(e.value)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if value not in present:
            present.add(value)
            new.append(entry_cls(list_id=lid, value=value, note=e.note))
    if errors:
        more = f" (and {len(errors) - 10} more)" if len(errors) > 10 else ""
        raise HTTPException(status_code=400, detail=f"Nothing was added. {'; '.join(errors[:10])}{more}")
    if new:
        db.add_all(new)
        _touch_list(db, list_cls, lid)
        db.commit()
    return ListEntriesAdded(added=len(new), skipped=len(body.entries) - len(new), entry_count=before + len(new))


# --- Network lists ---
@router.get("/security-lists/network", response_model=list[NetworkListResponse])
def list_network_lists(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return [
        _network_list_response(l)
        for l in db.query(NetworkList).options(selectinload(NetworkList.entries)).all()
    ]


@router.post("/security-lists/network", response_model=NetworkListResponse)
def create_network_list(
    a: NetworkListCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = NetworkList(name=_free_name(db, "network", a.name), description=a.description)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    if a.entries is not None:
        try:
            _replace_entries(db, obj, NetworkListEntry, a.entries, validate_network_value)
        except ValueError as exc:
            db.delete(obj)
            db.commit()
            raise HTTPException(status_code=400, detail=str(exc))
        db.commit()
        db.refresh(obj)
    return _network_list_response(obj)


@router.put("/security-lists/network/{lid}", response_model=NetworkListResponse)
def update_network_list(
    lid: int, a_in: NetworkListUpdate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    """Update a list. ``entries``, if given, replaces every entry on it; to add some, use ``add_list_entries``."""
    obj = db.get(NetworkList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="Network list not found")
    data = a_in.model_dump(exclude_unset=True)
    entries = data.pop("entries", None)
    _rename_list(db, "network", obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    if entries is not None:
        try:
            _replace_entries(db, obj, NetworkListEntry, a_in.entries, validate_network_value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(obj)
    return _network_list_response(obj)


@router.delete("/security-lists/network/{lid}")
def delete_network_list(
    lid: int, force: bool = False, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(NetworkList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="Network list not found")
    refs = find_list_references(db, "network", lid)
    # Hard block: rule/setting references cannot be force-overridden.
    in_use_msg = build_in_use_message(obj.name, refs)
    if in_use_msg:
        raise HTTPException(status_code=409, detail=in_use_msg)
    feed = refs["feed"]
    if feed and not force:
        raise HTTPException(
            status_code=409,
            detail=f"List is targeted by dynamic feed '{feed.name}'. Delete the feed first or pass force=true.",
        )
    if feed:
        db.delete(feed)
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.get("/security-lists/network/{lid}/entries", response_model=list[NetworkListEntryResponse])
def list_network_entries(
    lid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    if not db.get(NetworkList, lid):
        raise HTTPException(status_code=404, detail="Network list not found")
    return db.query(NetworkListEntry).filter(NetworkListEntry.list_id == lid).all()


@router.post("/security-lists/network/{lid}/entries", response_model=NetworkListEntryResponse)
def create_network_entry(
    lid: int,
    e: NetworkListEntryCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not db.get(NetworkList, lid):
        raise HTTPException(status_code=404, detail="Network list not found")
    try:
        value = validate_network_value(e.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    obj = NetworkListEntry(list_id=lid, value=value, note=e.note)
    db.add(obj)
    _touch_list(db, NetworkList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/security-lists/network/{lid}/entries/{eid}", response_model=NetworkListEntryResponse)
def update_network_entry(
    lid: int,
    eid: int,
    e_in: NetworkListEntryUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.query(NetworkListEntry).filter(NetworkListEntry.list_id == lid, NetworkListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    data = e_in.model_dump(exclude_unset=True)
    if "value" in data and data["value"] is not None:
        try:
            data["value"] = validate_network_value(data["value"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    for k, v in data.items():
        setattr(obj, k, v)
    _touch_list(db, NetworkList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/security-lists/network/{lid}/entries/{eid}")
def delete_network_entry(
    lid: int, eid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.query(NetworkListEntry).filter(NetworkListEntry.list_id == lid, NetworkListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    db.delete(obj)
    _touch_list(db, NetworkList, lid)
    db.commit()
    return {"status": "ok"}


# --- ASN lists ---
@router.get("/security-lists/asn", response_model=list[AsnListResponse])
def list_asn_lists(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return [_asn_list_response(l) for l in db.query(AsnList).options(selectinload(AsnList.entries)).all()]


@router.post("/security-lists/asn", response_model=AsnListResponse)
def create_asn_list(
    a: AsnListCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = AsnList(name=_free_name(db, "asn", a.name), description=a.description)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    if a.entries is not None:
        try:
            _replace_entries(db, obj, AsnListEntry, a.entries, validate_asn_value)
        except ValueError as exc:
            db.delete(obj)
            db.commit()
            raise HTTPException(status_code=400, detail=str(exc))
        db.commit()
        db.refresh(obj)
    return _asn_list_response(obj)


@router.put("/security-lists/asn/{lid}", response_model=AsnListResponse)
def update_asn_list(
    lid: int, a_in: AsnListUpdate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    """Update a list. ``entries``, if given, replaces every entry on it; to add some, use ``add_list_entries``."""
    obj = db.get(AsnList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="ASN list not found")
    data = a_in.model_dump(exclude_unset=True)
    entries = data.pop("entries", None)
    _rename_list(db, "asn", obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    if entries is not None:
        try:
            _replace_entries(db, obj, AsnListEntry, a_in.entries, validate_asn_value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(obj)
    return _asn_list_response(obj)


@router.delete("/security-lists/asn/{lid}")
def delete_asn_list(
    lid: int, force: bool = False, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(AsnList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="ASN list not found")
    refs = find_list_references(db, "asn", lid)
    in_use_msg = build_in_use_message(obj.name, refs)
    if in_use_msg:
        raise HTTPException(status_code=409, detail=in_use_msg)
    feed = refs["feed"]
    if feed and not force:
        raise HTTPException(
            status_code=409,
            detail=f"List is targeted by dynamic feed '{feed.name}'. Delete the feed first or pass force=true.",
        )
    if feed:
        db.delete(feed)
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.get("/security-lists/asn/{lid}/entries", response_model=list[AsnListEntryResponse])
def list_asn_entries(lid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    if not db.get(AsnList, lid):
        raise HTTPException(status_code=404, detail="ASN list not found")
    return db.query(AsnListEntry).filter(AsnListEntry.list_id == lid).all()


@router.post("/security-lists/asn/{lid}/entries", response_model=AsnListEntryResponse)
def create_asn_entry(
    lid: int, e: AsnListEntryCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    if not db.get(AsnList, lid):
        raise HTTPException(status_code=404, detail="ASN list not found")
    try:
        value = validate_asn_value(e.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    obj = AsnListEntry(list_id=lid, value=value, note=e.note)
    db.add(obj)
    _touch_list(db, AsnList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/security-lists/asn/{lid}/entries/{eid}", response_model=AsnListEntryResponse)
def update_asn_entry(
    lid: int,
    eid: int,
    e_in: AsnListEntryUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.query(AsnListEntry).filter(AsnListEntry.list_id == lid, AsnListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    data = e_in.model_dump(exclude_unset=True)
    if "value" in data and data["value"] is not None:
        try:
            data["value"] = validate_asn_value(data["value"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    for k, v in data.items():
        setattr(obj, k, v)
    _touch_list(db, AsnList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/security-lists/asn/{lid}/entries/{eid}")
def delete_asn_entry(
    lid: int, eid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.query(AsnListEntry).filter(AsnListEntry.list_id == lid, AsnListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    db.delete(obj)
    _touch_list(db, AsnList, lid)
    db.commit()
    return {"status": "ok"}


# --- GeoIP lists ---
@router.get("/security-lists/geo", response_model=list[GeoListResponse])
def list_geo_lists(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return [_geo_list_response(l) for l in db.query(GeoList).options(selectinload(GeoList.entries)).all()]


@router.get("/security-lists/geo/countries", response_model=list[GeoCountryOption])
def list_geo_countries(user=Depends(get_current_user), _=Depends(rate_limit)):
    """Return a sorted list of country codes and their full English names.

    Names are read from the MaxMind Country DB if it is present; otherwise a
    static ISO 3166-1 alpha-2 fallback mapping is used.
    """
    return get_country_options()


@router.post("/security-lists/geo", response_model=GeoListResponse)
def create_geo_list(
    a: GeoListCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = GeoList(name=_free_name(db, "geo", a.name), description=a.description)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    if a.entries is not None:
        try:
            _replace_entries(db, obj, GeoListEntry, a.entries, validate_country_code)
        except ValueError as exc:
            db.delete(obj)
            db.commit()
            raise HTTPException(status_code=400, detail=str(exc))
        db.commit()
        db.refresh(obj)
    return _geo_list_response(obj)


@router.put("/security-lists/geo/{lid}", response_model=GeoListResponse)
def update_geo_list(
    lid: int, a_in: GeoListUpdate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    """Update a list. ``entries``, if given, replaces every entry on it; to add some, use ``add_list_entries``."""
    obj = db.get(GeoList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="GeoIP list not found")
    data = a_in.model_dump(exclude_unset=True)
    entries = data.pop("entries", None)
    _rename_list(db, "geo", obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    if entries is not None:
        try:
            _replace_entries(db, obj, GeoListEntry, a_in.entries, validate_country_code)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(obj)
    return _geo_list_response(obj)


@router.delete("/security-lists/geo/{lid}")
def delete_geo_list(
    lid: int, force: bool = False, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(GeoList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="GeoIP list not found")
    refs = find_list_references(db, "geo", lid)
    in_use_msg = build_in_use_message(obj.name, refs)
    if in_use_msg:
        raise HTTPException(status_code=409, detail=in_use_msg)
    feed = refs["feed"]
    if feed and not force:
        raise HTTPException(
            status_code=409,
            detail=f"List is targeted by dynamic feed '{feed.name}'. Delete the feed first or pass force=true.",
        )
    if feed:
        db.delete(feed)
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.get("/security-lists/geo/{lid}/entries", response_model=list[GeoListEntryResponse])
def list_geo_entries(lid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    if not db.get(GeoList, lid):
        raise HTTPException(status_code=404, detail="GeoIP list not found")
    return db.query(GeoListEntry).filter(GeoListEntry.list_id == lid).all()


@router.post("/security-lists/geo/{lid}/entries", response_model=GeoListEntryResponse)
def create_geo_entry(
    lid: int, e: GeoListEntryCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    if not db.get(GeoList, lid):
        raise HTTPException(status_code=404, detail="GeoIP list not found")
    try:
        value = validate_country_code(e.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    obj = GeoListEntry(list_id=lid, value=value, note=e.note)
    db.add(obj)
    _touch_list(db, GeoList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/security-lists/geo/{lid}/entries/{eid}", response_model=GeoListEntryResponse)
def update_geo_entry(
    lid: int,
    eid: int,
    e_in: GeoListEntryUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.query(GeoListEntry).filter(GeoListEntry.list_id == lid, GeoListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    data = e_in.model_dump(exclude_unset=True)
    if "value" in data and data["value"] is not None:
        try:
            data["value"] = validate_country_code(data["value"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    for k, v in data.items():
        setattr(obj, k, v)
    _touch_list(db, GeoList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/security-lists/geo/{lid}/entries/{eid}")
def delete_geo_entry(
    lid: int, eid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.query(GeoListEntry).filter(GeoListEntry.list_id == lid, GeoListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    db.delete(obj)
    _touch_list(db, GeoList, lid)
    db.commit()
    return {"status": "ok"}


# --- JA4 lists ---
@router.get("/security-lists/ja4", response_model=list[Ja4ListResponse])
def list_ja4_lists(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return [_ja4_list_response(l) for l in db.query(Ja4List).options(selectinload(Ja4List.entries)).all()]


@router.post("/security-lists/ja4", response_model=Ja4ListResponse)
def create_ja4_list(
    a: Ja4ListCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = Ja4List(name=_free_name(db, "ja4", a.name), description=a.description)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    if a.entries is not None:
        try:
            _replace_entries(db, obj, Ja4ListEntry, a.entries, validate_ja4_value)
        except ValueError as exc:
            db.delete(obj)
            db.commit()
            raise HTTPException(status_code=400, detail=str(exc))
        db.commit()
        db.refresh(obj)
    return _ja4_list_response(obj)


@router.put("/security-lists/ja4/{lid}", response_model=Ja4ListResponse)
def update_ja4_list(
    lid: int, a_in: Ja4ListUpdate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    """Update a list. ``entries``, if given, replaces every entry on it; to add some, use ``add_list_entries``."""
    obj = db.get(Ja4List, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="JA4 list not found")
    data = a_in.model_dump(exclude_unset=True)
    entries = data.pop("entries", None)
    _rename_list(db, "ja4", obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    if entries is not None:
        try:
            _replace_entries(db, obj, Ja4ListEntry, a_in.entries, validate_ja4_value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(obj)
    return _ja4_list_response(obj)


@router.delete("/security-lists/ja4/{lid}")
def delete_ja4_list(
    lid: int, force: bool = False, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(Ja4List, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="JA4 list not found")
    refs = find_list_references(db, "ja4", lid)
    in_use_msg = build_in_use_message(obj.name, refs)
    if in_use_msg:
        raise HTTPException(status_code=409, detail=in_use_msg)
    feed = refs["feed"]
    if feed and not force:
        raise HTTPException(
            status_code=409,
            detail=f"List is targeted by dynamic feed '{feed.name}'. Delete the feed first or pass force=true.",
        )
    if feed:
        db.delete(feed)
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.get("/security-lists/ja4/{lid}/entries", response_model=list[Ja4ListEntryResponse])
def list_ja4_entries(lid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    if not db.get(Ja4List, lid):
        raise HTTPException(status_code=404, detail="JA4 list not found")
    return db.query(Ja4ListEntry).filter(Ja4ListEntry.list_id == lid).all()


@router.post("/security-lists/ja4/{lid}/entries", response_model=Ja4ListEntryResponse)
def create_ja4_entry(
    lid: int, e: Ja4ListEntryCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    if not db.get(Ja4List, lid):
        raise HTTPException(status_code=404, detail="JA4 list not found")
    try:
        value = validate_ja4_value(e.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    obj = Ja4ListEntry(list_id=lid, value=value, note=e.note)
    db.add(obj)
    _touch_list(db, Ja4List, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/security-lists/ja4/{lid}/entries/{eid}", response_model=Ja4ListEntryResponse)
def update_ja4_entry(
    lid: int,
    eid: int,
    e_in: Ja4ListEntryUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.query(Ja4ListEntry).filter(Ja4ListEntry.list_id == lid, Ja4ListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    data = e_in.model_dump(exclude_unset=True)
    if "value" in data and data["value"] is not None:
        try:
            data["value"] = validate_ja4_value(data["value"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    for k, v in data.items():
        setattr(obj, k, v)
    _touch_list(db, Ja4List, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/security-lists/ja4/{lid}/entries/{eid}")
def delete_ja4_entry(
    lid: int, eid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.query(Ja4ListEntry).filter(Ja4ListEntry.list_id == lid, Ja4ListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    db.delete(obj)
    _touch_list(db, Ja4List, lid)
    db.commit()
    return {"status": "ok"}


# --- Pattern lists ---
@router.get("/security-lists/pattern", response_model=list[PatternListResponse])
def list_pattern_lists(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return [
        _pattern_list_response(l)
        for l in db.query(PatternList).options(selectinload(PatternList.entries)).all()
    ]


@router.post("/security-lists/pattern", response_model=PatternListResponse)
def create_pattern_list(
    a: PatternListCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = PatternList(name=_free_name(db, "pattern", a.name), description=a.description)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    if a.entries is not None:
        try:
            _replace_entries(db, obj, PatternListEntry, a.entries, validate_pattern_value)
        except ValueError as exc:
            db.delete(obj)
            db.commit()
            raise HTTPException(status_code=400, detail=str(exc))
        db.commit()
        db.refresh(obj)
    return _pattern_list_response(obj)


@router.put("/security-lists/pattern/{lid}", response_model=PatternListResponse)
def update_pattern_list(
    lid: int, a_in: PatternListUpdate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    """Update a list. ``entries``, if given, replaces every entry on it; to add some, use ``add_list_entries``."""
    obj = db.get(PatternList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="Pattern list not found")
    data = a_in.model_dump(exclude_unset=True)
    entries = data.pop("entries", None)
    _rename_list(db, "pattern", obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    if entries is not None:
        try:
            _replace_entries(db, obj, PatternListEntry, a_in.entries, validate_pattern_value)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    db.commit()
    db.refresh(obj)
    return _pattern_list_response(obj)


@router.delete("/security-lists/pattern/{lid}")
def delete_pattern_list(
    lid: int, force: bool = False, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(PatternList, lid)
    if not obj:
        raise HTTPException(status_code=404, detail="Pattern list not found")
    refs = find_list_references(db, "pattern", lid)
    in_use_msg = build_in_use_message(obj.name, refs)
    if in_use_msg:
        raise HTTPException(status_code=409, detail=in_use_msg)
    feed = refs["feed"]
    if feed and not force:
        raise HTTPException(
            status_code=409,
            detail=f"List is targeted by dynamic feed '{feed.name}'. Delete the feed first or pass force=true.",
        )
    if feed:
        db.delete(feed)
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.get("/security-lists/pattern/{lid}/entries", response_model=list[PatternListEntryResponse])
def list_pattern_entries(
    lid: int, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    if not db.get(PatternList, lid):
        raise HTTPException(status_code=404, detail="Pattern list not found")
    return db.query(PatternListEntry).filter(PatternListEntry.list_id == lid).all()


@router.post("/security-lists/pattern/{lid}/entries", response_model=PatternListEntryResponse)
def create_pattern_entry(
    lid: int,
    e: PatternListEntryCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not db.get(PatternList, lid):
        raise HTTPException(status_code=404, detail="Pattern list not found")
    try:
        value = validate_pattern_value(e.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    obj = PatternListEntry(list_id=lid, value=value, note=e.note)
    db.add(obj)
    _touch_list(db, PatternList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/security-lists/pattern/{lid}/entries/{eid}", response_model=PatternListEntryResponse)
def update_pattern_entry(
    lid: int,
    eid: int,
    e_in: PatternListEntryUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.query(PatternListEntry).filter(PatternListEntry.list_id == lid, PatternListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    data = e_in.model_dump(exclude_unset=True)
    if "value" in data and data["value"] is not None:
        try:
            data["value"] = validate_pattern_value(data["value"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    for k, v in data.items():
        setattr(obj, k, v)
    _touch_list(db, PatternList, lid)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/security-lists/pattern/{lid}/entries/{eid}")
def delete_pattern_entry(
    lid: int, eid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.query(PatternListEntry).filter(PatternListEntry.list_id == lid, PatternListEntry.id == eid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Entry not found")
    db.delete(obj)
    _touch_list(db, PatternList, lid)
    db.commit()
    return {"status": "ok"}


# --- Threat feed catalog ---
@router.get("/security-lists/catalog")
def get_feed_catalog(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    from ...services import threat_feed_catalog as catalog

    return {
        "version": catalog.CATALOG_VERSION,
        "categories": catalog.CATEGORIES,
        "entries": catalog.catalog_with_status(db),
        "orphaned": catalog.orphaned_subscriptions(db),
        "risk_scoring_inactive_reason": catalog.risk_scoring_inactive_reason(db),
    }


@router.post("/security-lists/catalog/{entry_id}/subscribe")
def subscribe_feed_catalog_entry(
    entry_id: str,
    body: CatalogSubscribeRequest,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    from ...services import threat_feed_catalog as catalog

    try:
        result = catalog.subscribe(
            db,
            entry_id,
            interval_hours=body.interval_hours,
            auto_apply=body.auto_apply,
            starter_rule=body.starter_rule,
        )
    except catalog.CatalogError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    return {
        "feed": DynamicFeedResponse.model_validate(result["feed"]),
        "refresh": result["refresh"],
        "starter_rule": result["starter_rule"],
    }


# --- Dynamic feeds ---
@router.get("/security-lists/feeds", response_model=list[DynamicFeedResponse])
def list_dynamic_feeds(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return db.query(DynamicFeed).all()


@router.post("/security-lists/feeds", response_model=DynamicFeedResponse)
def create_dynamic_feed(
    f: DynamicFeedCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    if any(u.startswith("builtin:") for u in [f.url, *(f.extra_urls or [])]):
        raise HTTPException(status_code=400, detail="builtin: sources are only available via the feed catalog")
    _check_feed_name(db, f.name)
    target_list_id = f.target_list_id
    if target_list_id is None:
        # Create a new empty list named after the feed.
        lst = _LIST_KINDS[f.list_type][0](name=_free_name(db, f.list_type, f.name))
        db.add(lst)
        db.flush()
        target_list_id = lst.id
    else:
        # Validate the target list exists and matches the feed's list_type.
        if f.list_type == "network":
            if not db.get(NetworkList, target_list_id):
                raise HTTPException(status_code=404, detail="Target network list not found")
        elif f.list_type == "asn":
            if not db.get(AsnList, target_list_id):
                raise HTTPException(status_code=404, detail="Target ASN list not found")
        elif f.list_type == "ja4":
            if not db.get(Ja4List, target_list_id):
                raise HTTPException(status_code=404, detail="Target JA4 list not found")
        else:
            raise HTTPException(status_code=400, detail="list_type must be 'network', 'asn', or 'ja4'")
    obj = DynamicFeed(
        name=f.name,
        list_type=f.list_type,
        url=f.url,
        update_interval_hours=f.update_interval_hours,
        description=f.description,
        enabled=f.enabled,
        auto_apply=f.auto_apply,
        target_list_id=target_list_id,
        parser=f.parser.model_dump(exclude_none=True) if f.parser else None,
        extra_urls=f.extra_urls or None,
        max_shrink_pct=f.max_shrink_pct,
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    # Trigger an immediate refresh.
    try:
        refresh_dynamic_feed(db, obj)
        db.refresh(obj)
    except Exception:
        pass
    return obj


@router.put("/security-lists/feeds/{fid}", response_model=DynamicFeedResponse)
def update_dynamic_feed(
    fid: int, f_in: DynamicFeedUpdate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(DynamicFeed, fid)
    if not obj:
        raise HTTPException(status_code=404, detail="Dynamic feed not found")
    data = f_in.model_dump(exclude_unset=True)
    if "name" in data:
        _check_feed_name(db, data["name"], fid)
    if "parser" in data and data["parser"] is not None:
        data["parser"] = {k: v for k, v in data["parser"].items() if v is not None}
    source_fields = ("url", "extra_urls", "parser", "list_type", "target_list_id")
    if obj.catalog_id:
        changed = [k for k in source_fields if k in data and data[k] != getattr(obj, k)]
        if changed:
            raise HTTPException(
                status_code=400,
                detail=f"Catalog-managed feed: {', '.join(changed)} cannot be edited (unsubscribe to customize)",
            )
    elif any(u and u.startswith("builtin:") for u in [data.get("url"), *(data.get("extra_urls") or [])]):
        raise HTTPException(status_code=400, detail="builtin: sources are only available via the feed catalog")
    if any(k in data and data[k] != getattr(obj, k) for k in source_fields):
        obj.etag = None
        obj.last_modified = None
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/security-lists/feeds/{fid}")
def delete_dynamic_feed(
    fid: int,
    delete_list: bool = False,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(DynamicFeed, fid)
    if not obj:
        raise HTTPException(status_code=404, detail="Dynamic feed not found")
    bots = bots_using_feed(db, obj)
    if bots:
        raise HTTPException(
            status_code=409,
            detail=f"Feed '{obj.name}' is in use by: {', '.join(bots)}. Remove those references before deleting.",
        )
    lst = db.get(_LIST_KINDS[obj.list_type][0], obj.target_list_id) if delete_list else None
    if lst:
        in_use_msg = build_in_use_message(lst.name, find_list_references(db, obj.list_type, lst.id))
        if in_use_msg:
            raise HTTPException(status_code=409, detail=in_use_msg)
        db.delete(lst)
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.post("/security-lists/feeds/{fid}/refresh")
def refresh_feed_now(fid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    obj = db.get(DynamicFeed, fid)
    if not obj:
        raise HTTPException(status_code=404, detail="Dynamic feed not found")
    # A manual refresh re-reads the full body so hand edits to the target
    # list are overwritten even when the upstream is unchanged.
    obj.etag = None
    obj.last_modified = None
    result = refresh_dynamic_feed(db, obj)
    db.refresh(obj)
    return result
