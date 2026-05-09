from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app import models
from app.auth import get_current_user
from app.database import get_db
from app.time_utils import utc_to_local_str

router = APIRouter()

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@router.get("/")
def index(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "user": user,
        },
    )


@router.get("/history")
def history(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    if not user:
        return RedirectResponse(url="/login", status_code=302)

    histories = (
        db.query(models.QueryHistory)
        .filter(models.QueryHistory.user_id == user.id)
        .order_by(models.QueryHistory.queried_at.desc())
        .limit(50)
        .all()
    )

    for item in histories:
        item.queried_at_display = utc_to_local_str(item.queried_at)

    return templates.TemplateResponse(
        "history.html",
        {
            "request": request,
            "user": user,
            "histories": histories,
        },
    )