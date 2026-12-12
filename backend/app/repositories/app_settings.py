from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AppSetting


def all_rows(db: Session) -> list[AppSetting]:
    return list(db.scalars(select(AppSetting)))


def get(db: Session, key: str) -> AppSetting | None:
    return db.get(AppSetting, key)


def add(db: Session, row: AppSetting) -> None:
    db.add(row)
    db.flush()
