import json
import os
from typing import Optional, Dict, Any, List
from datetime import datetime, timedelta
import httpx
import jwt
from jwt.exceptions import InvalidTokenError
from dotenv import load_dotenv


import boto3
from botocore.exceptions import ClientError

from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel

load_dotenv()
# Configuration
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
AWS_SECRET_NAME = os.getenv("AWS_SECRET_NAME", "rbac-roles")
AWS_REGION = os.getenv("AWS_REGION", "us-east-2")
APP_SECRET_KEY = os.getenv("APP_SECRET_KEY", "your-secret-key-here")
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:8000/auth/callback")
print(GOOGLE_CLIENT_ID)
print(GOOGLE_CLIENT_SECRET)

class ClassifyRequest(BaseModel):
    text: str

class ClassifyResponse(BaseModel):
    original_text: str
    result: str
    timestamp: datetime
    user_email: str

class UserInfo(BaseModel):
    email: str
    name: str
    roles: List[str]
    permissions: List[str]

# FastAPI app setup
app = FastAPI(title="OIDC Authenticated Classification Service", version="1.0.0")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer()

class AuthService:
    def __init__(self):
        self.google_discovery_url = "https://accounts.google.com/.well-known/openid-configuration"
        self.google_config = None
        self.aws_client = boto3.client('secretsmanager', region_name=AWS_REGION)
        self.rbac_config = None
    
    async def get_google_config(self):
        """Fetch Google OIDC configuration"""
        if not self.google_config:
            async with httpx.AsyncClient() as client:
                response = await client.get(self.google_discovery_url)
                self.google_config = response.json()
        return self.google_config
    
    def get_rbac_config(self) -> Dict[str, Any]:
        """Fetch RBAC configuration from AWS Secrets Manager"""
        if not self.rbac_config:
            try:
                print(f"[DEBUG] Attempting to fetch RBAC config from AWS Secret: {AWS_SECRET_NAME}")
                print(f"[DEBUG] Using AWS region: {AWS_REGION}")
                
                # Use AWS sample code approach
                session = boto3.session.Session()
                client = session.client(
                    service_name='secretsmanager',
                    region_name=AWS_REGION
                )
                
                get_secret_value_response = client.get_secret_value(SecretId=AWS_SECRET_NAME)
                secret_string = get_secret_value_response['SecretString']
                self.rbac_config = json.loads(secret_string)
                
                print(f"[DEBUG] Successfully retrieved RBAC config from AWS")
                print(f"[DEBUG] Allowed users: {self.rbac_config.get('allowed_users', [])}")
                print(f"[DEBUG] User roles: {list(self.rbac_config.get('user_roles', {}).keys())}")
            except ClientError as e:
                print(f"[DEBUG] Error fetching RBAC config from AWS: {e}")
                print(f"[DEBUG] Using fallback configuration")
                # Fallback configuration for development
                self.rbac_config = {
                    "allowed_users": [
                        "gwinthepro@gmail.com",  # Your actual email
                        "admin@example.com",
                        "user@example.com",
                        "test@example.com"
                    ],
                    "roles": {
                        "admin": {
                            "permissions": ["classify", "admin"]
                        },
                        "user": {
                            "permissions": ["classify"]
                        }
                    },
                    "user_roles": {
                        "gwinthepro@gmail.com": ["admin"],  # Your actual email
                        "admin@example.com": ["admin"],
                        "user@example.com": ["user"],
                        "test@example.com": ["user"]
                    }
                }
        return self.rbac_config
    
    async def verify_google_token(self, token: str) -> Dict[str, Any]:
        """Verify Google ID token"""
        config = await self.get_google_config()
        jwks_uri = config["jwks_uri"]
        
        # Get Google's public keys
        async with httpx.AsyncClient() as client:
            jwks_response = await client.get(jwks_uri)
            jwks = jwks_response.json()
        
        # Decode token header to get kid
        unverified_header = jwt.get_unverified_header(token)
        kid = unverified_header.get("kid")
        
        # Find the correct key
        key = None
        for jwk_key in jwks["keys"]:
            if jwk_key["kid"] == kid:
                key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk_key))
                break
        
        if not key:
            raise HTTPException(status_code=401, detail="Invalid token key")
        
        try:
            # Verify and decode token
            payload = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=GOOGLE_CLIENT_ID,
                issuer=config["issuer"]
            )
            return payload
        except InvalidTokenError as e:
            raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")
    
    def is_user_allowed(self, email: str) -> bool:
        """Check if user is in the allowlist"""
        rbac_config = self.get_rbac_config()
        
        # Check if user is explicitly allowed
        allowed_users = rbac_config.get("allowed_users", [])
        user_roles = rbac_config.get("user_roles", {}).get(email, [])
        
        print(f"[DEBUG] Checking access for user: {email}")
        print(f"[DEBUG] Allowed users list: {allowed_users}")
        print(f"[DEBUG] User roles for {email}: {user_roles}")
        
        if email in allowed_users:
            print(f"[DEBUG] User {email} found in allowed_users list")
            return True
            
        # Also allow users who have roles assigned (backward compatibility)
        if len(user_roles) > 0:
            print(f"[DEBUG] User {email} has assigned roles: {user_roles}")
            return True
            
        print(f"[DEBUG] User {email} NOT AUTHORIZED - not in allowlist and no roles assigned")
        return False
    
    def get_user_permissions(self, email: str) -> UserInfo:
        """Get user roles and permissions"""
        rbac_config = self.get_rbac_config()
        
        # First check if user is allowed to access the system
        if not self.is_user_allowed(email):
            raise HTTPException(
                status_code=403, 
                detail=f"Access denied. Email {email} is not authorized to use this system."
            )
        
        user_roles = rbac_config.get("user_roles", {}).get(email, [])
        
        # Collect all permissions from user's roles
        permissions = set()
        for role in user_roles:
            role_permissions = rbac_config.get("roles", {}).get(role, {}).get("permissions", [])
            permissions.update(role_permissions)
        
        return UserInfo(
            email=email,
            name=email.split("@")[0],  # Simple name extraction
            roles=user_roles,
            permissions=list(permissions)
        )

# Initialize auth service
auth_service = AuthService()

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> UserInfo:
    """Dependency to get current authenticated user"""
    try:
        # Verify the token with Google
        payload = await auth_service.verify_google_token(credentials.credentials)
        email = payload.get("email")
        
        if not email:
            raise HTTPException(status_code=401, detail="Email not found in token")
        
        # Get user permissions (this will check allowlist)
        user_info = auth_service.get_user_permissions(email)
        
        return user_info
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Authentication failed: {str(e)}")

def require_permission(required_permission: str):
    """Dependency factory for permission checking"""
    def permission_checker(user: UserInfo = Depends(get_current_user)) -> UserInfo:
        if required_permission not in user.permissions:
            raise HTTPException(
                status_code=403, 
                detail=f"Permission '{required_permission}' required"
            )
        return user
    return permission_checker

# Routes
@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "message": "OIDC Authenticated Classification Service", 
        "version": "1.0.0",
        "auth_url": f"/auth/login"
    }

@app.get("/auth/login")
async def login():
    """Initiate Google OAuth login"""
    google_auth_url = (
        f"https://accounts.google.com/o/oauth2/v2/auth"
        f"?client_id={GOOGLE_CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"
        f"&scope=openid email profile"
        f"&response_type=code"
        f"&access_type=offline"
    )
    return RedirectResponse(url=google_auth_url)

@app.get("/auth/callback")
async def auth_callback(code: str):
    """Handle OAuth callback"""
    # Exchange code for tokens
    token_url = "https://oauth2.googleapis.com/token"
    token_data = {
        "client_id": GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": REDIRECT_URI,
    }
    
    async with httpx.AsyncClient() as client:
        token_response = await client.post(token_url, data=token_data)
        tokens = token_response.json()
    
    if "id_token" not in tokens:
        raise HTTPException(status_code=400, detail="No ID token received")
    
    # Verify the ID token
    try:
        payload = await auth_service.verify_google_token(tokens["id_token"])
        email = payload.get("email")
        
        # Check if user has roles
        user_info = auth_service.get_user_permissions(email)
        
        return JSONResponse({
            "message": "Authentication successful",
            "user": {
                "email": user_info.email,
                "name": user_info.name,
                "roles": user_info.roles,
                "permissions": user_info.permissions
            },
            "id_token": tokens["id_token"],
            "instructions": "Include the id_token in Authorization header as 'Bearer <token>' for API calls"
        })
        
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Token verification failed: {str(e)}")

@app.get("/me")
async def get_me(user: UserInfo = Depends(get_current_user)):
    """Get current user information"""
    return user

@app.post("/classify", response_model=ClassifyResponse)
async def classify_text(
    request: ClassifyRequest,
    user: UserInfo = Depends(require_permission("classify"))
):
    """
    Classify text endpoint (currently just echoes back the input)
    Requires 'classify' permission
    """
    # Placeholder classification logic - just echo back the text
    result = await run_classification_script(request.text)
    
    return ClassifyResponse(
        original_text=request.text,
        result=result,
        timestamp=datetime.now(),
        user_email=user.email
    )

async def run_classification_script(text: str) -> str:
    """
    Placeholder classification script
    In the future, this will call your actual classification model
    """
    # Simulate some processing time
    import asyncio
    await asyncio.sleep(0.1)
    
    # For now, just echo back the text with some classification metadata
    return f"[ECHO] Classification result for: '{text}' - This is a placeholder response"

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": datetime.now()}

# Admin endpoints
@app.get("/admin/users")
async def list_users(user: UserInfo = Depends(require_permission("admin"))):
    """List all users and their roles (admin only)"""
    rbac_config = auth_service.get_rbac_config()
    return {
        "allowed_users": rbac_config.get("allowed_users", []),
        "user_roles": rbac_config.get("user_roles", {})
    }

@app.get("/admin/roles")
async def list_roles(user: UserInfo = Depends(require_permission("admin"))):
    """List all roles and permissions (admin only)"""
    rbac_config = auth_service.get_rbac_config()
    return rbac_config.get("roles", {})

@app.get("/admin/allowlist")
async def get_allowlist(user: UserInfo = Depends(require_permission("admin"))):
    """Get the current user allowlist (admin only)"""
    rbac_config = auth_service.get_rbac_config()
    return {
        "allowed_users": rbac_config.get("allowed_users", []),
        "total_count": len(rbac_config.get("allowed_users", []))
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)