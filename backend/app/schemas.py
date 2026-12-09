from pydantic import BaseModel, EmailStr, Field, ConfigDict
from typing import Any

class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    privacy_consent: bool

class LoginIn(BaseModel):
    username: str
    password: str

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict[str, Any]

class IncidentIn(BaseModel):
    url: str = Field(min_length=8, max_length=2048)

class StatusIn(BaseModel):
    status: str

class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=2000)
    is_public: bool = True

class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    username: str
    email: str
    role: str
