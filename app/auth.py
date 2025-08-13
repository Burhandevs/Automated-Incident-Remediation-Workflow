from datetime import datetime, timedelta
from typing import Optional
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session
import os
from dotenv import load_dotenv

from .database import get_db
from .models import ClientCredential

load_dotenv()

# Security configuration
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-here-change-in-production")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

def verify_client_credentials(client_id: str, client_secret: str, db: Session) -> bool:
    """Verify client credentials against database"""
    client = db.query(ClientCredential).filter(
        ClientCredential.client_id == client_id,
        ClientCredential.is_active == True
    ).first()
    
    if not client:
        return False
    
    # In production, use proper password verification
    # For demo purposes, we'll do a simple comparison
    return client.client_secret_hash == client_secret

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    """Create JWT access token"""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verify_token(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    """Verify JWT token and return client_id"""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        client_id: str = payload.get("sub")
        if client_id is None:
            raise credentials_exception
        token_data = {"client_id": client_id}
    except JWTError:
        raise credentials_exception
    
    # Verify client still exists and is active
    client = db.query(ClientCredential).filter(
        ClientCredential.client_id == client_id,
        ClientCredential.is_active == True
    ).first()
    
    if not client:
        raise credentials_exception
    
    return token_data

def get_current_client(token_data: dict = Depends(verify_token)):
    """Get current authenticated client"""
    return token_data["client_id"]

def require_authentication():
    """Dependency to require authentication on endpoints"""
    return Depends(verify_token)
