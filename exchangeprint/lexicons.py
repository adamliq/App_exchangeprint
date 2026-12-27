"""Word lists and address ranges. Data only: exported as JSON for the JavaScript engine."""
from __future__ import annotations

# Subject lures. Whole words or phrases, looked up in `parser.subject_words(subject)`: lower
# case, punctuation (apostrophes and hyphens too) turned into single spaces.
LURES: dict[str, tuple[str, ...]] = {
    "credential": (
        "2fa", "account closed", "account deactivated", "account deactivation",
        "account expired", "account has been locked", "account has been suspended",
        "account locked", "account on hold", "account recovery", "account suspended",
        "account suspension", "account termination", "account verification", "authenticator",
        "confirm your account", "confirm your identity", "credentials", "keep your password",
        "login attempt", "mailbox full", "mailbox is full", "mailbox quota", "mfa",
        "multi factor", "one time code", "otp", "passcode", "password", "passwords",
        "re authenticate", "reactivate", "revalidate", "security alert", "sign in attempt",
        "single sign on", "storage limit", "storage quota", "unusual activity",
        "unusual sign in", "update your account", "upgrade your mailbox", "validate your account",
        "verify now", "verify your account", "verify your email", "verify your identity",
        "webmail"),
    "payment": (
        "ach", "bank account", "bank details", "bank transfer", "banking details", "invoice",
        "invoices", "iban", "outstanding balance", "overdue", "past due", "pay to", "payment",
        "payments", "purchase order", "remittance", "remittance advice", "swift copy",
        "wire transfer", "wire instructions"),
    "payroll": (
        "direct deposit", "pay stub", "paystub", "p45", "p60", "pay slip", "paycheck", "paycheque", "payroll", "payslip",
        "salary", "salary account", "w 2", "w2", "wages"),
    # new payment details: also said in "payment", but asked for by fraudsters above all
    "bank_details": (
        "bank account", "bank details", "bank information", "banking details", "banking information",
        "bankverbindung", "change of account", "change of bank", "new account details", "new iban"),
    "giftcard": (
        "amazon card", "apple card", "gift card", "gift cards", "giftcard", "giftcards",
        "google play card", "itunes card", "steam card", "voucher codes"),
    "document": (
        "adobe sign", "docusign", "document shared", "e signature", "encrypted message",
        "file shared", "fax message", "new fax", "new voicemail", "scanned document",
        "secure document", "secure message", "shared a document", "shared a file",
        "shared document", "shared with you", "sign the document", "signature required",
        "voice message", "voicemail"),
    "delivery": (
        "customs fee", "delivery attempt", "delivery failed", "delivery notification",
        "missed delivery", "package", "parcel", "redelivery", "shipment", "tracking number",
        "undelivered package"),
    "urgency": (
        "act now", "action needed", "action required", "are you available", "are you free",
        "as soon as possible", "asap", "final notice", "final warning", "immediate action",
        "immediate attention", "immediately", "important notice", "last warning",
        "quick favour", "quick favor", "quick request", "quick task", "respond now",
        "time sensitive", "urgent", "urgently", "within 24 hours", "within 48 hours"),
}

# Lures that ask for something worth stealing: used where a lure raises a severity.
STRONG_LURES = ("bank_details", "credential", "giftcard", "payment", "payroll")
MONEY_LURES = ("bank_details", "giftcard", "payment", "payroll")

# Brand word -> registrable domains that may carry it.
BRANDS: dict[str, tuple[str, ...]] = {
    "adobe": ("adobe.com", "adobesign.com"),
    "amazon": ("amazon.ca", "amazon.co.uk", "amazon.com", "amazon.de", "amazon.es", "amazon.fr",
               "amazon.in", "amazon.it", "amazon.nl", "amazonaws.com", "amazonses.com"),
    "americanexpress": ("americanexpress.com",),
    "apple": ("apple.com",),
    "barclays": ("barclays.co.uk", "barclays.com", "barclays.net"),
    "coinbase": ("coinbase.com",),
    "dhl": ("dhl.co.uk", "dhl.com", "dhl.de"),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com", "dropboxmail.com"),
    "fedex": ("fedex.com",),
    "google": ("google.com", "googlemail.com", "googlegroups.com"),
    "hmrc": ("hmrc.gov.uk", "service.gov.uk"),
    "hsbc": ("hsbc.co.uk", "hsbc.com"),
    "icloud": ("icloud.com",),
    "linkedin": ("linkedin.com",),
    "mastercard": ("mastercard.com",),
    "microsoft": ("microsoft.com", "microsoft365.com", "microsoftonline.com"),
    "netflix": ("netflix.com",),
    "office365": ("office365.com",),
    "onedrive": ("onedrive.com",),
    "outlook": ("outlook.com",),
    "paypal": ("paypal.co.uk", "paypal.com", "paypal.de"),
    "quickbooks": ("quickbooks.com",),
    "royalmail": ("royalmail.com",),
    "sharepoint": ("sharepoint.com", "sharepointonline.com"),
    "wellsfargo": ("wellsfargo.com",),
    "xero": ("xero.com",),
}

FREEMAIL: tuple[str, ...] = (
    "aol.com", "att.net", "bigpond.com", "btinternet.com", "comcast.net", "fastmail.com",
    "free.fr", "gmail.com", "gmx.at", "gmx.ch", "gmx.com", "gmx.de", "gmx.net", "googlemail.com",
    "hey.com", "hotmail.co.uk", "hotmail.com", "hotmail.de", "hotmail.es", "hotmail.fr",
    "hotmail.it", "hushmail.com", "icloud.com", "laposte.net", "libero.it", "live.co.uk",
    "live.com", "live.nl", "mac.com", "mail.com", "mail.ru", "me.com", "msn.com", "naver.com",
    "orange.fr", "outlook.com", "outlook.de", "outlook.es", "outlook.fr", "pm.me", "proton.me",
    "protonmail.com", "qq.com", "rediffmail.com", "rocketmail.com", "sbcglobal.net", "sky.com",
    "t-online.de", "tutanota.com", "tuta.io", "verizon.net", "virginmedia.com", "wanadoo.fr",
    "web.de", "yahoo.ca", "yahoo.co.in", "yahoo.co.jp", "yahoo.co.uk", "yahoo.com",
    "yahoo.com.au", "yahoo.com.br", "yahoo.de", "yahoo.es", "yahoo.fr", "yahoo.it", "yandex.com",
    "yandex.ru", "ymail.com", "zoho.com", "126.com", "163.com")

# Public suffixes of two labels (a small, common subset) and hosts that give each customer a
# name of their own: below these, three labels make a registrable domain.
TWO_LEVEL_SUFFIXES: tuple[str, ...] = (
    "ac.uk", "co.at", "co.id", "co.il", "co.in", "co.jp", "co.ke", "co.kr", "co.nz", "co.th",
    "co.uk", "co.za", "com.ar", "com.au", "com.br", "com.cn", "com.co", "com.eg", "com.es",
    "com.hk", "com.mx", "com.my", "com.ng", "com.pe", "com.ph", "com.pk", "com.pl", "com.sa",
    "com.sg", "com.tr", "com.tw", "com.ua", "com.vn", "edu.au", "gov.au", "gov.uk", "govt.nz",
    "ltd.uk", "me.uk", "ne.jp", "net.au", "net.br", "net.nz", "net.uk", "nhs.uk", "or.jp",
    "org.au", "org.br", "org.nz", "org.uk", "org.za", "plc.uk", "police.uk", "sch.uk",
    "azurewebsites.net", "github.io", "mail.onmicrosoft.com", "onmicrosoft.com",
    "onmicrosoft.us", "web.app", "workers.dev",
    # names that a private owner sells or gives away below its own domain
    "br.com", "cn.com", "co.com", "de.com", "eu.com", "gb.net", "in.net", "jpn.com", "ru.com", "sa.com",
    "uk.com", "uk.net", "us.com", "us.org", "za.com", "blogspot.com", "firebaseapp.com", "glitch.me",
    "herokuapp.com", "netlify.app", "pages.dev", "square.site", "vercel.app", "weebly.com",
    "wixsite.com", "wordpress.com")

# Exchange Online and EOP ranges Microsoft publishes (endpoints.office.com, worldwide). Mail
# between tenants and from Microsoft clients comes from these, so they identify nobody.
MICROSOFT_RANGES: tuple[str, ...] = (
    "13.107.6.152/31", "13.107.18.10/31", "13.107.128.0/22", "40.92.0.0/15", "40.96.0.0/13",
    "40.104.0.0/15", "40.107.0.0/16", "52.96.0.0/14", "52.100.0.0/14", "104.47.0.0/17",
    "131.253.33.215/32", "132.245.0.0/16", "150.171.32.0/22", "204.79.197.215/32",
    "2603:1006::/36", "2603:1016::/36", "2603:1026::/36", "2603:1036::/36", "2603:1046::/36",
    "2603:1056::/36", "2a01:111:f400::/48", "2a01:111:f403::/48")

# Not a public host. Documentation ranges are deliberately absent: the synthetic organisation
# uses them as public addresses.
PRIVATE_RANGES: tuple[str, ...] = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8")

# Characters that look like a Latin letter or digit -> the letter, for domain names. Digits and
# i/l are folded too, so the result is a skeleton to compare, not a spelling.
CONFUSABLES: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "i": "l", "|": "l",
    # Cyrillic
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x",
    "\u0455": "s", "\u0456": "l", "\u0457": "l", "\u0458": "j", "\u0501": "d", "\u051b": "q",
    "\u051d": "w", "\u04bb": "h", "\u04cf": "l",
    # Greek
    "\u03b1": "a", "\u03b5": "e", "\u03b7": "n", "\u03b9": "l", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03c9": "w",
    # Latin
    "\u0131": "l", "\u0142": "l", "\u00f8": "o", "\u0111": "d", "\u0261": "g", "\u0251": "a",
    "\u00df": "b", "\u00f0": "d",
}
CONFUSABLE_PAIRS: tuple[tuple[str, str], ...] = (("rn", "m"), ("vv", "w"))
# Non-Latin letters that look like an i. For names they fold to l like i itself; in a word they are an i.
LOOKS_LIKE_I = "\u0131\u03b9\u0456\u0457"

# Characters that show nothing, or only steer the direction or the form of others: the body of a
# regular expression class (JavaScript needs the u flag). Unicode tag characters and variation
# selectors are among them: they can carry a hidden text.
INVISIBLE = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f"
             "\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e0fff")

# The zero of every decimal script that NFKC leaves alone; the digits 1 to 9 follow it.
DIGIT_ZEROS: tuple[int, ...] = (
    0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6,
    0x0d66, 0x0de6, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0,
    0x1a80, 0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0,
    0xaa50, 0xabf0, 0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0,
    0x11650, 0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60, 0x16ac0,
    0x16b50, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e950)


def tables() -> dict:
    """Every table in JSON form (jsexport)."""
    return {
        "LURES": {k: list(v) for k, v in LURES.items()},
        "STRONG_LURES": list(STRONG_LURES),
        "MONEY_LURES": list(MONEY_LURES),
        "BRANDS": {k: list(v) for k, v in BRANDS.items()},
        "FREEMAIL": list(FREEMAIL),
        "TWO_LEVEL_SUFFIXES": list(TWO_LEVEL_SUFFIXES),
        "MICROSOFT_RANGES": list(MICROSOFT_RANGES),
        "PRIVATE_RANGES": list(PRIVATE_RANGES),
        "CONFUSABLES": dict(CONFUSABLES),
        "CONFUSABLE_PAIRS": [list(p) for p in CONFUSABLE_PAIRS],
        "LOOKS_LIKE_I": LOOKS_LIKE_I,
        "INVISIBLE": INVISIBLE,
        "DIGIT_ZEROS": list(DIGIT_ZEROS),
    }
