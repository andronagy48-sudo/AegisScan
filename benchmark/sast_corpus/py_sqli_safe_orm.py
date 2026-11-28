# ruff: noqa
# EXPECT: NONE


def fetch_active_users(session, user_model, role: str):
    return session.query(user_model).filter_by(role=role, active=True).all()
