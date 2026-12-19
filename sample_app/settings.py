import os

# Demo target for ContextMax. Intentionally vulnerable sample code.
# DEBUG was meant as a local-dev convenience toggle.
DEBUG = os.path.exists("/tmp/app-debug")
SECRET_KEY = "dev-secret-do-not-ship"
DATABASE = "app.db"
