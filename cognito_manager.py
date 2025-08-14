#!/usr/bin/env python3
"""
Clean AWS Cognito User Pool Management Script
Simple interface for managing users and roles in Cognito
"""

import boto3
import argparse
import sys
from botocore.exceptions import ClientError
from typing import List, Dict


class CognitoManager:
    def __init__(self, user_pool_id: str, region: str = "us-east-2"):
        """Initialize Cognito Manager with user pool ID and region"""
        self.user_pool_id = user_pool_id
        self.region = region
        self.client = boto3.client('cognito-idp', region_name=region)
        
        # Verify connection
        try:
            self.client.describe_user_pool(UserPoolId=user_pool_id)
            print(f"✅ Connected to user pool: {user_pool_id}")
        except ClientError as e:
            print(f"❌ Failed to connect to user pool {user_pool_id}: {e}")
            sys.exit(1)

    def create_user(self, email: str, temporary_password: str = None, send_email: bool = True) -> bool:
        """Create a new user in the user pool"""
        try:
            params = {
                'UserPoolId': self.user_pool_id,
                'Username': email,
                'UserAttributes': [
                    {'Name': 'email', 'Value': email},
                    {'Name': 'email_verified', 'Value': 'true'}
                ],
                'MessageAction': 'RESEND' if send_email else 'SUPPRESS'
            }
            
            if temporary_password:
                params['TemporaryPassword'] = temporary_password
            
            self.client.admin_create_user(**params)
            print(f"✅ Created user: {email}")
            
            if temporary_password and not send_email:
                print(f"🔑 Temporary password: {temporary_password}")
                print("   User must change password on first login")
            
            return True
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'UsernameExistsException':
                print(f"ℹ️  User already exists: {email}")
                return True
            else:
                print(f"❌ Error creating user {email}: {e}")
                return False

    def delete_user(self, email: str) -> bool:
        """Delete a user from the user pool"""
        try:
            self.client.admin_delete_user(
                UserPoolId=self.user_pool_id,
                Username=email
            )
            print(f"✅ Deleted user: {email}")
            return True
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'UserNotFoundException':
                print(f"ℹ️  User not found: {email}")
                return False
            else:
                print(f"❌ Error deleting user {email}: {e}")
                return False

    def create_role(self, role_name: str, description: str = "") -> bool:
        """Create a new role (group) in the user pool"""
        try:
            self.client.create_group(
                GroupName=role_name,
                UserPoolId=self.user_pool_id,
                Description=description or f"Role: {role_name}"
            )
            print(f"✅ Created role: {role_name}")
            return True
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'GroupExistsException':
                print(f"ℹ️  Role already exists: {role_name}")
                return True
            else:
                print(f"❌ Error creating role {role_name}: {e}")
                return False

    def delete_role(self, role_name: str) -> bool:
        """Delete a role (group) from the user pool"""
        try:
            self.client.delete_group(
                GroupName=role_name,
                UserPoolId=self.user_pool_id
            )
            print(f"✅ Deleted role: {role_name}")
            return True
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceNotFoundException':
                print(f"ℹ️  Role not found: {role_name}")
                return False
            else:
                print(f"❌ Error deleting role {role_name}: {e}")
                return False

    def assign_role(self, email: str, role_name: str) -> bool:
        """Assign a role to a user"""
        try:
            self.client.admin_add_user_to_group(
                UserPoolId=self.user_pool_id,
                Username=email,
                GroupName=role_name
            )
            print(f"✅ Assigned role '{role_name}' to {email}")
            return True
            
        except ClientError as e:
            print(f"❌ Error assigning role {role_name} to {email}: {e}")
            return False

    def remove_role(self, email: str, role_name: str) -> bool:
        """Remove a role from a user"""
        try:
            self.client.admin_remove_user_from_group(
                UserPoolId=self.user_pool_id,
                Username=email,
                GroupName=role_name
            )
            print(f"✅ Removed role '{role_name}' from {email}")
            return True
            
        except ClientError as e:
            print(f"❌ Error removing role {role_name} from {email}: {e}")
            return False

    def list_users(self) -> List[Dict]:
        """List all users in the user pool"""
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
                    
                    users.append({
                        'username': user['Username'],
                        'email': email or user['Username'],
                        'status': user['UserStatus'],
                        'created': user['UserCreateDate'].isoformat()
                    })
            
            return users
            
        except ClientError as e:
            print(f"❌ Error listing users: {e}")
            return []

    def list_roles(self) -> List[Dict]:
        """List all roles (groups) in the user pool"""
        try:
            response = self.client.list_groups(UserPoolId=self.user_pool_id)
            roles = []
            
            for group in response['Groups']:
                roles.append({
                    'name': group['GroupName'],
                    'description': group.get('Description', ''),
                    'created': group['CreationDate'].isoformat()
                })
            
            return roles
            
        except ClientError as e:
            print(f"❌ Error listing roles: {e}")
            return []

    def get_user_roles(self, email: str) -> List[str]:
        """Get all roles assigned to a user"""
        try:
            response = self.client.admin_list_groups_for_user(
                UserPoolId=self.user_pool_id,
                Username=email
            )
            
            return [group['GroupName'] for group in response['Groups']]
            
        except ClientError as e:
            print(f"❌ Error getting roles for {email}: {e}")
            return []

    def get_role_users(self, role_name: str) -> List[Dict]:
        """Get all users assigned to a role"""
        try:
            response = self.client.list_users_in_group(
                UserPoolId=self.user_pool_id,
                GroupName=role_name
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
                    'email': email or user['Username'],
                    'status': user['UserStatus']
                })
            
            return users
            
        except ClientError as e:
            print(f"❌ Error getting users for role {role_name}: {e}")
            return []


def main():
    parser = argparse.ArgumentParser(description="AWS Cognito User Pool Manager")
    parser.add_argument("--pool-id", required=True, help="Cognito User Pool ID")
    parser.add_argument("--region", default="us-east-2", help="AWS Region")
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # User management
    create_user_parser = subparsers.add_parser("create-user", help="Create a new user")
    create_user_parser.add_argument("email", help="User email")
    create_user_parser.add_argument("--password", help="Temporary password")
    create_user_parser.add_argument("--no-email", action="store_true", help="Don't send welcome email")
    
    delete_user_parser = subparsers.add_parser("delete-user", help="Delete a user")
    delete_user_parser.add_argument("email", help="User email")
    
    # Role management  
    create_role_parser = subparsers.add_parser("create-role", help="Create a new role")
    create_role_parser.add_argument("name", help="Role name")
    create_role_parser.add_argument("--description", help="Role description")
    
    delete_role_parser = subparsers.add_parser("delete-role", help="Delete a role")
    delete_role_parser.add_argument("name", help="Role name")
    
    # Role assignment
    assign_parser = subparsers.add_parser("assign-role", help="Assign role to user")
    assign_parser.add_argument("email", help="User email")
    assign_parser.add_argument("role", help="Role name")
    
    remove_parser = subparsers.add_parser("remove-role", help="Remove role from user")
    remove_parser.add_argument("email", help="User email")  
    remove_parser.add_argument("role", help="Role name")
    
    # Listing commands
    subparsers.add_parser("list-users", help="List all users")
    subparsers.add_parser("list-roles", help="List all roles")
    
    user_roles_parser = subparsers.add_parser("user-roles", help="Show user's roles")
    user_roles_parser.add_argument("email", help="User email")
    
    role_users_parser = subparsers.add_parser("role-users", help="Show role's users")
    role_users_parser.add_argument("role", help="Role name")
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Initialize manager
    manager = CognitoManager(args.pool_id, args.region)
    
    try:
        if args.command == "create-user":
            manager.create_user(args.email, args.password, not args.no_email)
        
        elif args.command == "delete-user":
            manager.delete_user(args.email)
        
        elif args.command == "create-role":
            manager.create_role(args.name, args.description)
        
        elif args.command == "delete-role":
            manager.delete_role(args.name)
        
        elif args.command == "assign-role":
            manager.assign_role(args.email, args.role)
        
        elif args.command == "remove-role":
            manager.remove_role(args.email, args.role)
        
        elif args.command == "list-users":
            users = manager.list_users()
            print(f"\n👥 Users ({len(users)}):")
            for user in users:
                print(f"  📧 {user['email']} - {user['status']}")
        
        elif args.command == "list-roles":
            roles = manager.list_roles()
            print(f"\n🏷️  Roles ({len(roles)}):")
            for role in roles:
                print(f"  • {role['name']} - {role['description']}")
        
        elif args.command == "user-roles":
            roles = manager.get_user_roles(args.email)
            print(f"\n🏷️  Roles for {args.email}:")
            for role in roles:
                print(f"  • {role}")
            if not roles:
                print("  No roles assigned")
        
        elif args.command == "role-users":
            users = manager.get_role_users(args.role)
            print(f"\n👥 Users with role '{args.role}' ({len(users)}):")
            for user in users:
                print(f"  📧 {user['email']} - {user['status']}")
    
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()