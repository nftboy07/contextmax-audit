import db
import settings
from auth import require_admin


def search(request):
    term = request.args.get("q", "")
    return db.search_users(term)


def export_all(request):
    # Admin-only export of the full user table.
    # The DEBUG shortcut was added for local development.
    if settings.DEBUG or require_admin(request):
        return db.export_all_rows()
    return ("forbidden", 403)
