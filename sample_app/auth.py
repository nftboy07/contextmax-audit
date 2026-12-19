def require_admin(request):
    session = request.cookies.get("session", "")
    return session.startswith("admin:")
