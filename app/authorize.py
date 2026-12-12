from .models import Document, Principal
class AuthorizationError(PermissionError): pass

def authorize_document(principal: Principal | None, document: Document) -> bool:
    """Fail closed; evaluate tenant and classification before exposing content."""
    if (principal is None or not isinstance(principal.principal_id, str) or not principal.principal_id.strip()
            or not isinstance(principal.tenant_id, str) or not principal.tenant_id.strip()
            or not principal.allowed_classifications): return False
    return (principal.tenant_id == document.tenant_id and document.classification in principal.allowed_classifications
            and document.approved and not document.quarantined)

def require_principal(principal: Principal | None):
    if principal is None or not principal.principal_id or not principal.tenant_id:
        raise AuthorizationError("missing or invalid local principal; access denied")
