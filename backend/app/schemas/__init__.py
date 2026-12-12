"""Request schemas. extra="forbid": an unexpected field is an error, not silently ignored."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Username = Annotated[str, StringConstraints(min_length=1, max_length=64, strip_whitespace=True)]
Password = Annotated[str, StringConstraints(min_length=1, max_length=128)]
OtpCode = Annotated[str, StringConstraints(min_length=6, max_length=8, pattern=r"^[0-9 ]+$")]
Name = Annotated[str, StringConstraints(min_length=1, max_length=64, strip_whitespace=True, pattern=r"^[\w .@-]+$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(Strict):
    username: Username
    password: Password


class CodeIn(Strict):
    code: OtpCode


class PasswordChangeIn(Strict):
    current_password: Password
    new_password: Password


class ApiKeyIn(Strict):
    name: Name
    scopes: list[Annotated[str, StringConstraints(max_length=32)]] = Field(min_length=1, max_length=8)
    days: int = Field(default=90, ge=1, le=365)


class UserCreateIn(Strict):
    username: Username
    password: Password
    role: Literal["user", "admin"] = "user"
    display_name: Annotated[str, StringConstraints(max_length=128, strip_whitespace=True)] = ""
    email: Annotated[str, StringConstraints(max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")] | None = None


class UserUpdateIn(Strict):
    role: Literal["user", "admin"] | None = None
    disabled: bool | None = None


class ChatMessage(Strict):
    role: Literal["user", "assistant"]
    content: Annotated[str, StringConstraints(min_length=1, max_length=4000)]


class ChatIn(Strict):
    messages: list[ChatMessage] = Field(min_length=1, max_length=20)
