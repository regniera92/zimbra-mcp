"""Custom exceptions for the Zimbra MCP server."""


class ZimbraMCPError(Exception):
    """Base error for the Zimbra MCP server."""

    pass


class ZimbraConnectionError(ZimbraMCPError):
    """Zimbra server connection error."""

    pass


class ZimbraAuthError(ZimbraMCPError):
    """Zimbra authentication error."""

    pass


class ZimbraTwoFactorRequiredError(ZimbraAuthError):
    """The account has 2FA enabled and a current TOTP code is required.

    Raised when the password is accepted but the server returns a 2FA-pending
    token (``twoFactorAuthRequired``) instead of a usable session. The caller
    should obtain a current code from the user and re-authenticate with it.
    """

    pass


class ZimbraNotFoundError(ZimbraMCPError):
    """Resource not found in Zimbra."""

    pass


class ZimbraReauthRequiredError(ZimbraMCPError):
    """The user's Zimbra session is gone and only an interactive login can restore it.

    Raised in multi-user mode when no session is stored for the caller or the
    stored one expired and cannot be renewed silently. The message points at
    the server's re-login page; never ask for passwords or codes in chat.
    """

    pass


class ZimbraOperationError(ZimbraMCPError):
    """Error during a Zimbra operation."""

    pass
