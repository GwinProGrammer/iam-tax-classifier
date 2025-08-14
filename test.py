from dotenv import load_dotenv
load_dotenv()

import os
print("GOOGLE_CLIENT_ID =", os.getenv("GOOGLE_CLIENT_ID"))
print("GOOGLE_CLIENT_SECRET =", os.getenv("GOOGLE_CLIENT_SECRET"))
print("REDIRECT_URI =", os.getenv("REDIRECT_URI"))
