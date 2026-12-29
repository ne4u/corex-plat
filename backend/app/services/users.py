from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..api.deps import MCP_SERVICE_USERNAME
from ..core.security import get_password_hash
from ..models.auth import User
from ..schemas.users import UserCreate, UserUpdate
from .password_policy import validate_password_complexity


def _is_service_principal(user: User | None) -> bool:
    return bool(user and user.username == MCP_SERVICE_USERNAME)


def list_users(db: Session):
    # Hide the reserved MCP service principal from the Users UI.
    return db.query(User).filter(User.username != MCP_SERVICE_USERNAME).all()


def get_user(db: Session, uid: int):
    return db.query(User).filter(User.id == uid).first()


def _check_password(db: Session, password: str) -> None:
    try:
        validate_password_complexity(db, password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


def create_user(db: Session, u_in: UserCreate):
    if u_in.username == MCP_SERVICE_USERNAME:
        raise HTTPException(status_code=400, detail="Username is reserved")
    if db.query(User).filter(User.username == u_in.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    _check_password(db, u_in.password)
    obj = User(
        username=u_in.username,
        hashed_password=get_password_hash(u_in.password),
        role=u_in.role,
        is_admin=u_in.role == "admin",
        email=u_in.email,
        first_name=u_in.first_name,
        last_name=u_in.last_name,
        organization=u_in.organization,
        password_changed_at=datetime.now(UTC),
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_user(db: Session, uid: int, u_in: UserUpdate, current_user: User):
    user = get_user(db, uid)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if _is_service_principal(user):
        raise HTTPException(status_code=403, detail="Cannot modify the MCP service account")
    if current_user.role != "admin" and current_user.id != uid:
        raise HTTPException(status_code=403, detail="Cannot edit other users")
    data = u_in.model_dump(exclude_unset=True)
    if data.get("username") == MCP_SERVICE_USERNAME:
        raise HTTPException(status_code=400, detail="Username is reserved")
    if "password" in data:
        plain = data.pop("password")
        if plain:
            _check_password(db, plain)
            data["hashed_password"] = get_password_hash(plain)
            data["password_changed_at"] = datetime.now(UTC)
    if "role" in data and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can change roles")
    if "role" in data:
        data["is_admin"] = data["role"] == "admin"
    for k, v in data.items():
        setattr(user, k, v)
    db.commit()
    db.refresh(user)
    return user


def delete_user(db: Session, uid: int, current_user: User):
    user = get_user(db, uid)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if _is_service_principal(user):
        raise HTTPException(status_code=403, detail="Cannot delete the MCP service account")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    db.delete(user)
    db.commit()
    return True
