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
AWS_REGION = os.getenv("AWS_REGION", "us-east-2")
AWS_COGNITO_USER_POOL_ID = os.getenv("AWS_COGNITO_USER_POOL_ID")
APP_SECRET_KEY = os.getenv("APP_SECRET_KEY", "your-secret-key-here")
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://localhost:8000/auth/callback")

# Pydantic Models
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
app = FastAPI(title="OIDC Authenticated Classification Service", version="2.0.0")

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

class CognitoAuthService:
    def __init__(self):
        self.google_discovery_url = "https://accounts.google.com/.well-known/openid-configuration"
        self.google_config = None
        self.cognito_client = boto3.client('cognito-idp', region_name=AWS_REGION)
        
        # Role to permission mapping (you can customize these)
        self.role_permissions = {
            "admin": ["classify", "admin", "user_management"],
            "power_user": ["classify", "batch_classify"],
            "user": ["classify"],
            "readonly": ["view"]
        }
    
    async def get_google_config(self):
        """Fetch Google OIDC configuration"""
        if not self.google_config:
            async with httpx.AsyncClient() as client:
                response = await client.get(self.google_discovery_url)
                self.google_config = response.json()
        return self.google_config
    
    def get_user_cognito_groups(self, email: str) -> List[str]:
        """Get user's Cognito groups (roles)"""
        try:
            print(f"[DEBUG] Checking Cognito groups for user: {email}")
            print(f"[DEBUG] Using Cognito User Pool ID: {AWS_COGNITO_USER_POOL_ID}")
            
            # First, find the user by email
            response = self.cognito_client.list_users(
                UserPoolId=AWS_COGNITO_USER_POOL_ID,
                Filter=f'email = "{email}"'
            )
            
            if not response['Users']:
                print(f"[DEBUG] User {email} not found in Cognito User Pool")
                return []
            
            username = response['Users'][0]['Username']
            print(f"[DEBUG] Found Cognito username: {username}")
            
            # Get user's groups
            groups_response = self.cognito_client.admin_list_groups_for_user(
                UserPoolId=AWS_COGNITO_USER_POOL_ID,
                Username=username
            )
            
            groups = [group['GroupName'] for group in groups_response['Groups']]
            print(f"[DEBUG] User {email} is in groups: {groups}")
            
            return groups
            
        except ClientError as e:
            print(f"[DEBUG] Error fetching user groups from Cognito: {e}")
            return []
    
    def create_cognito_user(self, email: str, temporary_password: str = None) -> bool:
        """Create a new user in Cognito (admin function)"""
        try:
            if not temporary_password:
                import secrets
                import string
                # Generate a temporary password
                temporary_password = ''.join(secrets.choice(
                    string.ascii_letters + string.digits + "!@#$%^&*"
                ) for _ in range(12))
            
            self.cognito_client.admin_create_user(
                UserPoolId=AWS_COGNITO_USER_POOL_ID,
                Username=email,
                UserAttributes=[
                    {'Name': 'email', 'Value': email},
                    {'Name': 'email_verified', 'Value': 'true'}
                ],
                TemporaryPassword=temporary_password,
                MessageAction='SUPPRESS'  # Don't send welcome email
            )
            print(f"[DEBUG] Created Cognito user: {email}")
            return True
            
        except ClientError as e:
            print(f"[DEBUG] Error creating Cognito user: {e}")
            return False
    
    def add_user_to_group(self, email: str, group_name: str) -> bool:
        """Add user to a Cognito group"""
        try:
            # Find the user first
            response = self.cognito_client.list_users(
                UserPoolId=AWS_COGNITO_USER_POOL_ID,
                Filter=f'email = "{email}"'
            )
            
            if not response['Users']:
                print(f"[DEBUG] User {email} not found, cannot add to group")
                return False
            
            username = response['Users'][0]['Username']
            
            self.cognito_client.admin_add_user_to_group(
                UserPoolId=AWS_COGNITO_USER_POOL_ID,
                Username=username,
                GroupName=group_name
            )
            print(f"[DEBUG] Added user {email} to group {group_name}")
            return True
            
        except ClientError as e:
            print(f"[DEBUG] Error adding user to group: {e}")
            return False
    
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
    
    def get_user_permissions(self, email: str) -> UserInfo:
        """Get user roles and permissions from Cognito groups"""
        groups = self.get_user_cognito_groups(email)
        
        if not groups:
            raise HTTPException(
                status_code=403, 
                detail=f"Access denied. User {email} has no assigned roles in Cognito User Pool."
            )
        
        # Collect all permissions from user's groups
        permissions = set()
        for group in groups:
            group_permissions = self.role_permissions.get(group, [])
            permissions.update(group_permissions)
            print(f"[DEBUG] Group {group} grants permissions: {group_permissions}")
        
        print(f"[DEBUG] Total permissions for {email}: {list(permissions)}")
        
        return UserInfo(
            email=email,
            name=email.split("@")[0],  # Simple name extraction
            roles=groups,
            permissions=list(permissions)
        )

# Initialize auth service
auth_service = CognitoAuthService()

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> UserInfo:
    """Dependency to get current authenticated user"""
    try:
        # Verify the token with Google
        payload = await auth_service.verify_google_token(credentials.credentials)
        email = payload.get("email")
        
        if not email:
            raise HTTPException(status_code=401, detail="Email not found in token")
        
        # Get user permissions from Cognito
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
        "message": "OIDC Authenticated Classification Service (Cognito-based)", 
        "version": "2.0.0",
        "auth_url": f"/auth/login",
        "user_management": "AWS Cognito User Pool"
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
        
        # Check if user has roles in Cognito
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

# Admin endpoints for Cognito management
@app.post("/admin/users")
async def create_user(
    email: str,
    user: UserInfo = Depends(require_permission("admin"))
):
    """Create a new user in Cognito (admin only)"""
    success = auth_service.create_cognito_user(email)
    if success:
        return {"message": f"User {email} created successfully in Cognito"}
    else:
        raise HTTPException(status_code=400, detail=f"Failed to create user {email}")

@app.post("/admin/users/{email}/roles/{role}")
async def add_user_role(
    email: str, 
    role: str,
    user: UserInfo = Depends(require_permission("admin"))
):
    """Add a role (group) to a user (admin only)"""
    success = auth_service.add_user_to_group(email, role)
    if success:
        return {"message": f"Added role {role} to user {email}"}
    else:
        raise HTTPException(status_code=400, detail=f"Failed to add role {role} to user {email}")

@app.get("/admin/users/{email}")
async def get_user_roles(
    email: str,
    user: UserInfo = Depends(require_permission("admin"))
):
    """Get a user's roles and permissions (admin only)"""
    try:
        groups = auth_service.get_user_cognito_groups(email)
        permissions = set()
        for group in groups:
            permissions.update(auth_service.role_permissions.get(group, []))
        
        return {
            "email": email,
            "roles": groups,
            "permissions": list(permissions)
        }
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"User {email} not found")

@app.get("/admin/roles")
async def list_available_roles(user: UserInfo = Depends(require_permission("admin"))):
    """List all available roles and their permissions (admin only)"""
    return auth_service.role_permissions

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)