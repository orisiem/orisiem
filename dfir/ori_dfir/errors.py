# ori_dfir/errors.py
class OriDfirError(Exception):
    """Erro base do ORI DFIR."""

class NotFound(OriDfirError):
    pass

class ValidationError(OriDfirError):
    pass

class PermissionDenied(OriDfirError):
    pass

class IntegrityError(OriDfirError):
    pass