from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

app = FastAPI()


SECRET_KEY = "training-secret-key"
ALGORITHM = "HS256"

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


USERS = {
    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,
    },
    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },
}



@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):

    # Kiểm tra user tồn tại
    if username not in USERS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    # Tạo thời gian hết hạn
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30
    )

    # Tạo JWT
    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }

def get_current_user(
    token: str = Depends(oauth2_scheme)
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid token",
        headers={
            "WWW-Authenticate": "Bearer"
        },
    )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )
        username = payload.get("sub")

        if username is None:
            raise credentials_exception

    except JWTError:
        raise credentials_exception

    user = USERS.get(username)

    if user is None:
        raise credentials_exception

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )
    return user
@app.get("/users/me")
def read_current_user(
    current_user: dict = Depends(get_current_user)
):
    return current_user

"""1. Đoạn code gây ra lỗ hổng

Lỗi nằm ở:

payload = jwt.get_unverified_claims(token)

get_unverified_claims() chỉ đọc payload của JWT mà không xác minh chữ ký và không xác minh tính hợp lệ của token.

Vì vậy, attacker có thể sửa:

{
  "sub": "alice"
}

thành:

{
  "sub": "bob"
}

mà backend vẫn lấy sub mới để tìm user.

Ngoài ra, token đã hết hạn vẫn được chấp nhận vì backend không thực hiện bước verify exp.

2. Vì sao không an toàn?

JWT cần được xác thực trước khi tin tưởng các claim như sub, exp, role...

Quy trình đúng phải là:

Bearer Token → Verify chữ ký + Verify exp → Lấy sub → Tìm user → Kiểm tra is_active → Cho phép truy cập

Trong code hiện tại:

Bearer Token → Đọc payload không xác thực → Lấy sub → Tìm user → Cho phép truy cập

Do đó có 2 lỗ hổng chính:

Expired token vẫn được sử dụng.
Token bị sửa payload vẫn có thể được chấp nhận.
3. Các test case
Test case	Dữ liệu	Kết quả đúng	Kết quả hiện tại
Token hợp lệ	Token của alice, chưa hết hạn	200 OK	200 OK
Token hết hạn	alice?expired=true	401 Unauthorized	200 OK
Tài khoản bị khóa	Token của bob	403 Forbidden	200 OK
Token bị sửa	Sửa sub nhưng không ký lại	401 Unauthorized	Có thể 200 OK nếu sub trỏ tới user tồn tại"""