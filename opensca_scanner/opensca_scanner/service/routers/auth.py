"""Authentication routes for the OpenSCA FastAPI service."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from opensca_scanner.service.auth import (
    authenticate,
    create_token_for_user,
    get_user_info,
    require_auth,
)


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    token: str
    username: str
    role: str
    message: str


def create_auth_router() -> APIRouter:
    router = APIRouter(prefix="/auth", tags=["auth"])

    @router.post("/login", response_model=LoginResponse)
    def login(req: LoginRequest) -> LoginResponse:
        """用户登录，返回 JWT token。"""
        token = authenticate(req.username, req.password)
        if not token:
            raise HTTPException(
                status_code=401,
                detail="用户名或密码错误",
            )

        user = get_user_info(req.username)
        return LoginResponse(
            token=token,
            username=req.username,
            role=user.get("role", "user"),
            message="登录成功",
        )

    @router.get("/me")
    def get_current_user_info(
        user: dict[str, Any] = Depends(require_auth),
    ) -> dict[str, Any]:
        """获取当前用户信息（需认证）。"""
        return {
            "username": user["username"],
            "role": user["role"],
            "name": user["name"],
        }

    @router.post("/logout")
    def logout(user: dict[str, Any] = Depends(require_auth)) -> dict[str, str]:
        """登出（清除客户端 token）。"""
        return {"status": "ok", "message": "已登出"}

    @router.post("/refresh")
    def refresh_token(
        user: dict[str, Any] = Depends(require_auth),
    ) -> dict[str, str]:
        """刷新 JWT Token。"""
        new_token = create_token_for_user(user.get("username", ""))
        if not new_token:
            raise HTTPException(status_code=401, detail="当前用户不存在，无法刷新 Token")
        return {
            "token": new_token,
            "username": user.get("username", ""),
            "message": "Token 已刷新",
        }

    return router
