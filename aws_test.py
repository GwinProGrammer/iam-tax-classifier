#!/usr/bin/env python3
import boto3
import os

print("🔍 Testing AWS credentials...")

# Check environment variables
print(f"AWS_ACCESS_KEY_ID: {'Set' if os.getenv('AWS_ACCESS_KEY_ID') else 'Not set'}")
print(f"AWS_SECRET_ACCESS_KEY: {'Set' if os.getenv('AWS_SECRET_ACCESS_KEY') else 'Not set'}")
print(f"AWS_DEFAULT_REGION: {os.getenv('AWS_DEFAULT_REGION', 'Not set')}")
print(f"AWS_PROFILE: {os.getenv('AWS_PROFILE', 'Not set')}")

# Test 1: STS call
print("\n📋 Testing STS access...")
try:
    sts = boto3.client('sts', region_name='us-east-2')
    identity = sts.get_caller_identity()
    print(f"✅ STS Success - User: {identity.get('Arn', 'Unknown')}")
except Exception as e:
    print(f"❌ STS Error: {e}")

# Test 2: Cognito call
print("\n🔐 Testing Cognito access...")
try:
    cognito = boto3.client('cognito-idp', region_name='us-east-2')
    pools = cognito.list_user_pools(MaxResults=10)
    print(f"✅ Cognito Success - Found {len(pools['UserPools'])} pools")
    
    # Test creating a group on your actual pool
    print(f"\n🧪 Testing group creation on pool: us-east-2_dITy93Tuz")
    try:
        cognito.create_group(
            GroupName='test-group',
            UserPoolId='us-east-2_dITy93Tuz',
            Description='Test group'
        )
        print("✅ Group creation SUCCESS!")
        
        # Clean up
        cognito.delete_group(
            GroupName='test-group',
            UserPoolId='us-east-2_dITy93Tuz'
        )
        print("✅ Test group cleaned up")
        
    except Exception as e:
        if "GroupExistsException" in str(e):
            print("✅ Group creation works (group already exists)")
        else:
            print(f"❌ Group creation error: {e}")
            
except Exception as e:
    print(f"❌ Cognito Error: {e}")

# Test 3: Check boto3 credential resolution
print("\n🔧 Checking boto3 credential resolution...")
try:
    session = boto3.Session()
    credentials = session.get_credentials()
    if credentials:
        print(f"✅ Boto3 found credentials: {credentials.access_key[:10]}...")
        print(f"   Method: {credentials.method if hasattr(credentials, 'method') else 'Unknown'}")
    else:
        print("❌ Boto3 could not find credentials")
except Exception as e:
    print(f"❌ Credential resolution error: {e}")