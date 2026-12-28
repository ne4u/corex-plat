from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ...schemas.security_posture import SecurityRisksResponse
from ...services.security_posture import get_security_risks
from ..deps import get_current_user, get_db, rate_limit

router = APIRouter()


@router.get("/security/risks", response_model=SecurityRisksResponse)
def security_risks(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """What is exposed or unprotected, for the dashboard."""
    return SecurityRisksResponse(**get_security_risks(db, user.role == "admin"))
