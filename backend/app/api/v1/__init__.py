from fastapi import APIRouter

from app.api.v1 import account, admin, assistant, auth, health, settings

router = APIRouter(prefix="/api/v1")
for module in (health, auth, account, admin, settings, assistant):
    router.include_router(module.router)
