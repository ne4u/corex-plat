from sqlalchemy.orm import Session

from ..models.proxy import BackendRule, Listener
from ..schemas.listeners import ListenerCreate, ListenerUpdate
from .listener_validation import validate_prospective_listener


def list_listeners(db: Session):
    return db.query(Listener).all()


def get_listener(db: Session, lid: int):
    return db.query(Listener).filter(Listener.id == lid).first()


def create_listener(db: Session, l_in: ListenerCreate):
    data = l_in.model_dump()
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
    # Remove any routing rules that reference this listener so the delete
    # doesn't fail due to a foreign-key constraint.
    for rule in db.query(BackendRule).filter(BackendRule.listener_id == lid).all():
        db.delete(rule)
    db.delete(obj)
    db.commit()
    return True
