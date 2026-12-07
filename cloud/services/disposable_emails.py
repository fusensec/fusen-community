"""Email domain checks: disposable and free-provider detection.

Two separate lists with two separate purposes:

  * Disposable domains (10minutemail, mailinator, ...) are blocked by
    the ``disposable_email_check`` setting. Used to reduce signup spam.

  * Free provider domains (gmail, yahoo, outlook, ...) are blocked by
    the ``business_email_only`` setting. Used to require business
    emails for trial signup.

The two checks are independent. A domain can be in either list.
"""
from __future__ import annotations


_DISPOSABLE: set[str] = {
    "10minutemail.com", "10minutemail.net",
    "20minutemail.com", "33mail.com",
    "guerrillamail.com", "guerrillamail.net", "guerrillamail.org",
    "sharklasers.com", "grr.la", "spam4.me",
    "mailinator.com", "mailinator.net", "mailinator.org",
    "tempmail.com", "temp-mail.org", "tempmail.net",
    "throwawaymail.com", "trashmail.com", "trashmail.net",
    "yopmail.com", "yopmail.fr", "yopmail.net",
    "getnada.com", "dispostable.com",
    "fakeinbox.com", "maildrop.cc", "mailsac.com",
    "mohmal.com", "moakt.com", "mytemp.email",
    "tempinbox.com", "tempinbox.co.uk",
    "throwaway.email", "throwawaymail.org",
    "wegwerfmail.de", "wegwerfemail.de",
    "spamgourmet.com", "spamgourmet.net",
    "mailcatch.com", "inboxalias.com",
    "meltmail.com", "mintemail.com", "emailondeck.com",
    "burnermail.io", "mailnesia.com",
    "anonbox.net", "anonymbox.com",
    "discard.email", "discardmail.com",
    "spambog.com", "spam.la",
    "incognitomail.com", "incognitomail.net",
    "filzmail.com", "spamavert.com",
    "emailias.com", "egosearching.com",
    "temporaryinbox.com", "temporarymailaddress.com",
}


_FREE: set[str] = {
    # Google
    "gmail.com", "googlemail.com",
    # Yahoo
    "yahoo.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de",
    "yahoo.ca", "yahoo.com.au", "yahoo.co.in", "yahoo.co.jp",
    "yahoo.es", "yahoo.it", "yahoo.com.br", "yahoo.com.mx",
    "ymail.com", "rocketmail.com",
    # Microsoft
    "hotmail.com", "hotmail.co.uk", "hotmail.fr", "hotmail.de",
    "hotmail.it", "hotmail.es", "hotmail.ca", "hotmail.com.au",
    "outlook.com", "outlook.co.uk", "outlook.fr", "outlook.de",
    "outlook.it", "outlook.es", "outlook.com.au",
    "live.com", "live.co.uk", "live.fr", "live.de", "live.ca",
    "live.com.au", "msn.com",
    # Apple
    "icloud.com", "me.com", "mac.com",
    # AOL
    "aol.com", "aol.co.uk", "aol.fr", "aol.de",
    # ProtonMail
    "protonmail.com", "protonmail.ch", "proton.me", "pm.me",
    # GMX
    "gmx.com", "gmx.net", "gmx.de", "gmx.co.uk", "gmx.fr", "gmx.es",
    # Mail.com
    "mail.com", "email.com",
    # Yandex
    "yandex.com", "yandex.ru", "ya.ru",
    # Mail.ru
    "mail.ru", "inbox.ru", "list.ru", "bk.ru",
    # Tutanota
    "tutanota.com", "tutanota.de", "tutamail.com", "tuta.io",
    # Fastmail
    "fastmail.com", "fastmail.fm",
    # Others
    "hushmail.com", "lycos.com", "rediffmail.com",
    "zoho.com",
    # China / Asia
    "163.com", "126.com", "qq.com", "sina.com", "sina.cn",
    "sohu.com", "naver.com", "daum.net", "hanmail.net",
}


def _domain_of(email: str) -> str:
    if not email or "@" not in email:
        return ""
    return email.rsplit("@", 1)[1].strip().lower()


def is_disposable(email: str) -> bool:
    return _domain_of(email) in _DISPOSABLE


def is_free_email(email: str) -> bool:
    """True if the email is on a known free / consumer provider."""
    return _domain_of(email) in _FREE