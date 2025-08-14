#!/usr/bin/env python3
"""
AWS Cognito User Pool Management Script
Provides easy Python interface for managing users and roles in Cognito
"""

import boto3
import json
import sys
import argparse
from botocore.exceptions import ClientError
from typing import List, Dict, Optional
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class CognitoManager:
    # def __init__(self, user_pool_id: str = None, region: str = None, profile_name: str = None):
    #     self.user_pool_id = user_pool_id or os.getenv("AWS_COGNITO_USER_POOL_ID")
    #     self.region = region or os.getenv("AWS_REGION", "us-east-2")
        
    #     if not self.user_pool_id:
    #         raise ValueError("USER_POOL_ID must be provided or set in AWS_COGNITO_USER_POOL_ID environment variable")
        
    #     # Create session with optional profile
    #     if profile_name:
    #         session = boto3.Session(profile_name=profile_name)
    #         self.client = session.client('cognito-idp', region_name=self.region)
    #     else:
    #         # This will automatically use your default AWS CLI credentials
    #         self.client = boto3.client('cognito-idp', region_name=self.region)


    def __init__(self, user_pool_id: str = None, region: str = None, profile_name: str = None):
        self.user_pool_id = user_pool_id or os.getenv("AWS_COGNITO_USER_POOL_ID")
        self.region = region or os.getenv("AWS_REGION", "us-east-2")
        
        if not self.user_pool_id:
            raise ValueError("USER_POOL_ID must be provided or set in AWS_COGNITO_USER_POOL_ID environment variable")
        
        # Create session with optional profile
        if profile_name:
            session = boto3.Session(profile_name=profile_name)
            self.client = session.client('cognito-idp', region_name=self.region)
        else:
            # This will automatically use your default AWS CLI credentials
            self.client = boto3.client('cognito-idp', region_name=self.region)
        
        # self.client = boto3.client('cognito-idp', region_name=self.region)
        
        # Available roles and their permissions
        self.available_roles = {
            "admin": {
                "permissions": ["classify", "admin", "user_management"],
                "description": "Administrators with full access"
            },
            "power_user": {
                "permissions": ["classify", "batch_classify"],
                "description": "Power users with additional features"
            },
            "user": {
                "permissions": ["classify"],
                "description": "Regular users with classification access"
            },
            "readonly": {
                "permissions": ["view"],
                "description": "Read-only access users"
            }
        }

    def create_user_pool(self, pool_name: str = "fastapi-classification-users") -> str:
        """Create a new Cognito User Pool"""
        try:
            response = self.client.create_user_pool(
                PoolName=pool_name,
                Policies={
                    'PasswordPolicy': {
                        'MinimumLength': 8,
                        'RequireUppercase': True,
                        'RequireLowercase': True,
                        'RequireNumbers': True,
                        'RequireSymbols': False
                    }
                },
                UsernameAttributes=['email'],
                AutoVerifiedAttributes=['email']
            )
            
            user_pool_id = response['UserPool']['Id']
            print(f"✅ Created User Pool: {pool_name}")
            print(f"📝 User Pool ID: {user_pool_id}")
            print(f"🔧 Add this to your .env: AWS_COGNITO_USER_POOL_ID={user_pool_id}")
            return user_pool_id
            
        except ClientError as e:
            print(f"❌ Error creating user pool: {e}")
            return None

    def create_all_roles(self) -> bool:
        """Create all predefined roles (groups)"""
        print("🏗️  Creating user roles (groups)...")
        success = True
        
        for role_name, role_info in self.available_roles.items():
            try:
                self.client.create_group(
                    GroupName=role_name,
                    UserPoolId=self.user_pool_id,
                    Description=role_info['description']
                )
                print(f"✅ Created role: {role_name}")
            except ClientError as e:
                if e.response['Error']['Code'] == 'GroupExistsException':
                    print(f"ℹ️  Role already exists: {role_name}")
                else:
                    print(f"❌ Error creating role {role_name}: {e}")
                    success = False
        
        return success

    def create_user(self, email: str, temporary_password: str = None, send_email: bool = False) -> bool:
        """Create a new user"""
        try:
            user_attributes = [
                {'Name': 'email', 'Value': email},
                {'Name': 'email_verified', 'Value': 'true'}
            ]
            
            params = {
                'UserPoolId': self.user_pool_id,
                'Username': email,
                'UserAttributes': user_attributes,
                'MessageAction': 'SUPPRESS' if not send_email else 'RESEND'
            }
            
            if temporary_password:
                params['TemporaryPassword'] = temporary_password
            
            self.client.admin_create_user(**params)
            print(f"✅ Created user: {email}")
            
            if temporary_password and not send_email:
                print(f"🔑 Temporary password: {temporary_password}")
                print("   (User will be prompted to change on first login)")
            
            return True
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'UsernameExistsException':
                print(f"ℹ️  User already exists: {email}")
                return True
            else:
                print(f"❌ Error creating user {email}: {e}")
                return False

    def delete_user(self, email: str) -> bool:
        """Delete a user"""
        try:
            self.client.admin_delete_user(
                UserPoolId=self.user_pool_id,
                Username=email
            )
            print(f"✅ Deleted user: {email}")
            return True
            
        except ClientError as e:
            print(f"❌ Error deleting user {email}: {e}")
            return False

    def add_user_to_role(self, email: str, role: str) -> bool:
        """Add user to a role (group)"""
        if role not in self.available_roles:
            print(f"❌ Invalid role: {role}")
            print(f"   Available roles: {list(self.available_roles.keys())}")
            return False
            
        try:
            self.client.admin_add_user_to_group(
                UserPoolId=self.user_pool_id,
                Username=email,
                GroupName=role
            )
            permissions = self.available_roles[role]['permissions']
            print(f"✅ Added {email} to role '{role}'")
            print(f"   Permissions granted: {permissions}")
            return True
            
        except ClientError as e:
            print(f"❌ Error adding {email} to role {role}: {e}")
            return False

    def remove_user_from_role(self, email: str, role: str) -> bool:
        """Remove user from a role (group)"""
        try:
            self.client.admin_remove_user_from_group(
                UserPoolId=self.user_pool_id,
                Username=email,
                GroupName=role
            )
            print(f"✅ Removed {email} from role '{role}'")
            return True
            
        except ClientError as e:
            print(f"❌ Error removing {email} from role {role}: {e}")
            return False

    def get_user_roles(self, email: str) -> List[str]:
        """Get all roles for a specific user"""
        try:
            response = self.client.admin_list_groups_for_user(
                UserPoolId=self.user_pool_id,
                Username=email
            )
            
            roles = [group['GroupName'] for group in response['Groups']]
            return roles
            
        except ClientError as e:
            print(f"❌ Error getting roles for {email}: {e}")
            return []

    def list_all_users(self, detailed: bool = False) -> List[Dict]:
        """List all users in the pool"""
        try:
            users = []
            paginator = self.client.get_paginator('list_users')
            
            for page in paginator.paginate(UserPoolId=self.user_pool_id):
                for user in page['Users']:
                    email = None
                    for attr in user.get('Attributes', []):
                        if attr['Name'] == 'email':
                            email = attr['Value']
                            break
                    
                    user_info = {
                        'username': user['Username'],
                        'email': email,
                        'status': user['UserStatus'],
                        'created': user['UserCreateDate'].strftime('%Y-%m-%d %H:%M:%S'),
                    }
                    
                    if detailed:
                        # Get user's roles
                        roles = self.get_user_roles(email or user['Username'])
                        permissions = set()
                        for role in roles:
                            permissions.update(self.available_roles.get(role, {}).get('permissions', []))
                        
                        user_info.update({
                            'roles': roles,
                            'permissions': list(permissions)
                        })
                    
                    users.append(user_info)
            
            return users
            
        except ClientError as e:
            print(f"❌ Error listing users: {e}")
            return []

    def list_users_in_role(self, role: str) -> List[Dict]:
        """List all users in a specific role"""
        try:
            response = self.client.list_users_in_group(
                UserPoolId=self.user_pool_id,
                GroupName=role
            )
            
            users = []
            for user in response['Users']:
                email = None
                for attr in user.get('Attributes', []):
                    if attr['Name'] == 'email':
                        email = attr['Value']
                        break
                
                users.append({
                    'username': user['Username'],
                    'email': email,
                    'status': user['UserStatus']
                })
            
            return users
            
        except ClientError as e:
            print(f"❌ Error listing users in role {role}: {e}")
            return []

    def show_user_details(self, email: str):
        """Show detailed information about a user"""
        try:
            roles = self.get_user_roles(email)
            permissions = set()
            
            print(f"\n👤 User: {email}")
            print(f"🏷️  Roles: {roles if roles else 'None'}")
            
            for role in roles:
                role_perms = self.available_roles.get(role, {}).get('permissions', [])
                permissions.update(role_perms)
                print(f"   • {role}: {role_perms}")
            
            print(f"🔑 Total Permissions: {list(permissions) if permissions else 'None'}")
            
        except Exception as e:
            print(f"❌ Error getting user details: {e}")

    def list_available_roles(self):
        """Display all available roles and their permissions"""
        print("\n🏷️  Available Roles:")
        for role, info in self.available_roles.items():
            print(f"  • {role}: {info['permissions']}")
            print(f"    {info['description']}")

def main():
    parser = argparse.ArgumentParser(description="Cognito User Pool Management")
    parser.add_argument("--user-pool-id", help="Cognito User Pool ID")
    parser.add_argument("--region", help="AWS Region", default="us-east-2")
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # Setup commands
    setup_parser = subparsers.add_parser("setup", help="Initial setup")
    setup_parser.add_argument("--pool-name", default="fastapi-classification-users", help="User pool name")
    
    roles_parser = subparsers.add_parser("create-roles", help="Create all predefined roles")
    
    # User management
    create_parser = subparsers.add_parser("create-user", help="Create a new user")
    create_parser.add_argument("email", help="User email")
    create_parser.add_argument("--password", help="Temporary password")
    create_parser.add_argument("--send-email", action="store_true", help="Send welcome email")
    
    delete_parser = subparsers.add_parser("delete-user", help="Delete a user")
    delete_parser.add_argument("email", help="User email")
    
    # Role management
    add_role_parser = subparsers.add_parser("add-role", help="Add user to role")
    add_role_parser.add_argument("email", help="User email")
    add_role_parser.add_argument("role", help="Role name")
    
    remove_role_parser = subparsers.add_parser("remove-role", help="Remove user from role")
    remove_role_parser.add_argument("email", help="User email")
    remove_role_parser.add_argument("role", help="Role name")
    
    # Listing commands
    list_parser = subparsers.add_parser("list-users", help="List all users")
    list_parser.add_argument("--detailed", action="store_true", help="Show roles and permissions")
    
    role_users_parser = subparsers.add_parser("list-role-users", help="List users in a role")
    role_users_parser.add_argument("role", help="Role name")
    
    user_parser = subparsers.add_parser("user-info", help="Show user details")
    user_parser.add_argument("email", help="User email")
    
    subparsers.add_parser("list-roles", help="List available roles")
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    try:
        if args.command == "setup":
            manager = CognitoManager(region=args.region)
            pool_id = manager.create_user_pool(args.pool_name)
            if pool_id:
                manager.user_pool_id = pool_id
                manager.create_all_roles()
        else:
            manager = CognitoManager(args.user_pool_id, args.region)
            
            if args.command == "create-roles":
                manager.create_all_roles()
            
            elif args.command == "create-user":
                manager.create_user(args.email, args.password, args.send_email)
            
            elif args.command == "delete-user":
                manager.delete_user(args.email)
            
            elif args.command == "add-role":
                manager.add_user_to_role(args.email, args.role)
            
            elif args.command == "remove-role":
                manager.remove_user_from_role(args.email, args.role)
            
            elif args.command == "list-users":
                users = manager.list_all_users(args.detailed)
                print(f"\n👥 Total Users: {len(users)}")
                for user in users:
                    print(f"  📧 {user['email']} ({user['status']})")
                    if args.detailed and user.get('roles'):
                        print(f"     🏷️  Roles: {user['roles']}")
                        print(f"     🔑 Permissions: {user['permissions']}")
            
            elif args.command == "list-role-users":
                users = manager.list_users_in_role(args.role)
                print(f"\n👥 Users in role '{args.role}': {len(users)}")
                for user in users:
                    print(f"  📧 {user['email']} ({user['status']})")
            
            elif args.command == "user-info":
                manager.show_user_details(args.email)
            
            elif args.command == "list-roles":
                manager.list_available_roles()
        
    except Exception as e:
        print(f"❌ Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()