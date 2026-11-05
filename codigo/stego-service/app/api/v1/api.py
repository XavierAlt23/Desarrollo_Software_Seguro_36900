from fastapi import APIRouter

from app.api.v1 import steganography

api_router = APIRouter()
api_router.include_router(steganography.router)
