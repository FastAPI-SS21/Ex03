from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr, field_validator
import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
import re
from typing import Optional

SECRET_KEY = "my_super_secret_key_rikkei"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

fake_users_db = []
user_id_counter = 1

class UserRegister(BaseModel):
    email: EmailStr
    password: str
    full_name: str

    @field_validator("password")
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError("Mật khẩu có tối thiểu 8 ký tự")
        if not re.search(r"[A-Z]", v):
            raise ValueError("Mật khẩu phải có ít nhất một chữ hoa")
        if not re.search(r"[a-z]", v):
            raise ValueError("Mật khẩu phải có ít nhất một chữ thường")
        if not re.search(r"\d", v):
            raise ValueError("Mật khẩu phải có ít nhất một chữ số")
        return v

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    role: str
    is_active: bool

class Token(BaseModel):
    access_token: str
    token_type: str
    expires_in: int

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta if expires_delta else timedelta(minutes=15))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_user_by_email(email: str):
    for user in fake_users_db:
        if user["email"] == email:
            return user
    return None

def get_user_by_id(user_id: int):
    for user in fake_users_db:
        if user["id"] == user_id:
            return user
    return None

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: int = payload.get("user_id")
        if user_id is None:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception
    
    user = get_user_by_id(user_id)
    if user is None:
        raise credentials_exception
    return user

@app.post("/auth/register")
def register(user: UserRegister):
    global user_id_counter
    if get_user_by_email(user.email):
        raise HTTPException(status_code=400, detail="Email không được trùng với tài khoản đã tồn tại")
    
    hashed_password = hash_password(user.password)
    new_user = {
        "id": user_id_counter,
        "email": user.email,
        "password_hash": hashed_password,
        "full_name": user.full_name,
        "role": "student",
        "is_active": True
    }
    fake_users_db.append(new_user)
    user_id_counter += 1
    
    return {
        "message": "Đăng ký tài khoản thành công",
        "data": UserResponse(**new_user)
    }

@app.post("/auth/login", response_model=Token)
def login(user: UserLogin):
    db_user = get_user_by_email(user.email)
    if not db_user or not verify_password(user.password, db_user["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Email hoặc mật khẩu không chính xác")
    
    if not db_user["is_active"]:
        raise HTTPException(status_code=400, detail="Tài khoản không hoạt động")
        
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"user_id": db_user["id"]}, expires_delta=access_token_expires
    )
    return {
        "access_token": access_token, 
        "token_type": "bearer", 
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }

@app.get("/auth/me", response_model=UserResponse)
def read_users_me(current_user: dict = Depends(get_current_user)):
    return current_user


# ==========================================
# CÁC TRƯỜNG HỢP CẦN KIỂM THỬ (TEST CASES)
# ==========================================
# 1. Đăng ký tài khoản mới thành công: Gửi POST /auth/register với dữ liệu hợp lệ. Nhận status 200 và info user.
# 2. Đăng ký với email bị trùng: Gửi POST /auth/register lần 2 với email giống hệt. Nhận HTTP 400.
# 3. Đăng ký với mật khẩu yếu: Gửi mật khẩu thiếu chữ hoa, chữ thường, hoặc số. Nhận HTTP 422 (Unprocessable Entity).
# 4. Đăng nhập đúng email và mật khẩu: Gửi POST /auth/login đúng info. Nhận được access_token.
# 5. Đăng nhập sai mật khẩu: Gửi POST /auth/login sai mật khẩu. Nhận HTTP 401 "Email hoặc mật khẩu không chính xác".
# 6. Đăng nhập bằng tài khoản đã bị khóa: Đổi is_active của user thành False trong DB ảo rồi login. Nhận HTTP 400.
# 7. Gọi /auth/me không có token: Gửi GET /auth/me mà không có header Authorization. Nhận HTTP 401 "Not authenticated".
# 8. Gọi /auth/me với token sai chữ ký: Gửi token tự fake hoặc tự sửa đổi. Nhận HTTP 401.
# 9. Gọi /auth/me với token hết hạn: Sửa thời gian ACCESS_TOKEN_EXPIRE_MINUTES thành số âm hoặc chờ 30p, gọi lại API sẽ nhận HTTP 401.
# 10. Gọi /auth/me với token hợp lệ: Gửi request với Header "Authorization: Bearer <token chuẩn>". Nhận lại info JSON của user.