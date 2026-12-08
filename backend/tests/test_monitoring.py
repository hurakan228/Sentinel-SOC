from app.monitoring import RULES, severity, READ_ROLES, WRITE_ROLES

def test_password_rule():
    assert RULES[0][2:4] == ('login_failed',5)

def test_access_rule():
    assert RULES[1][2:4] == ('access_denied',3)

def test_severity_denied():
    assert severity('access_denied','denied') == 'Medium'

def test_severity_mfa():
    assert severity('mfa_failed','denied') == 'High'

def test_severity_success():
    assert severity('login_success','success') == 'Info'

def test_roles():
    assert 'viewer' not in READ_ROLES and 'engineer' not in WRITE_ROLES
    assert WRITE_ROLES <= READ_ROLES
