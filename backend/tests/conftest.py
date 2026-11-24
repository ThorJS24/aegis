import os

os.environ.setdefault("SECUREAPP_PWNED_CHECK", "0")  # tests never call out to the breach-check service
