from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

RESERVED_EXTENSION_OIDS = frozenset(
    {
        "2.16.840.1.113730.1.1",
        "2.16.840.1.113730.1.13",
        *[
            value.dotted_string
            for value in ExtensionOID.__dict__.values()
            if isinstance(value, x509.ObjectIdentifier)
        ],
    }
)

SUPPORTED_BUILTIN_NAMES = frozenset({"extendedKeyUsage", "nsCertType", "nsComment"})

ASN1_TYPES = ("UTF8", "IA5", "PRINTABLE", "OCTET")
VALUE_KINDS = ("string", "hex")
MAX_CUSTOM_EXTENSION_PAYLOAD_LEN = 64 * 1024

EXTENDED_KEY_USAGE_VALUES = (
    "clientAuth",
    "serverAuth",
    "codeSigning",
    "emailProtection",
)
EXTENDED_KEY_USAGE_OIDS = {
    "clientauth": ExtendedKeyUsageOID.CLIENT_AUTH,
    "serverauth": ExtendedKeyUsageOID.SERVER_AUTH,
    "codesigning": ExtendedKeyUsageOID.CODE_SIGNING,
    "emailprotection": ExtendedKeyUsageOID.EMAIL_PROTECTION,
}

NS_CERT_TYPE_BITS = {
    "client": 0x80,
    "server": 0x40,
    "email": 0x20,
    "objsign": 0x10,
    "sslca": 0x04,
    "emailca": 0x02,
    "objca": 0x01,
}

NS_CERT_TYPE_CA_VALUES = ("sslca", "emailca", "objca")
NS_CERT_TYPE_CERT_VALUES = ("client", "server", "email", "objsign")
NS_CERT_TYPE_VALUES = tuple(NS_CERT_TYPE_BITS)

_EXTENDED_KEY_USAGE_ALIASES = {
    value.lower(): value for value in EXTENDED_KEY_USAGE_VALUES
}
_NS_CERT_TYPE_ALIASES = {value.lower(): value for value in NS_CERT_TYPE_VALUES}


def get_extension_values(value):
    """Return the comma-separated or list-based extension values as strings."""
    if isinstance(value, str):
        values = value.split(",")
    elif isinstance(value, (list, tuple)):
        values = value
    else:
        return []
    return [str(item).strip() for item in values if str(item).strip()]


def canonicalize_extension_values(name, value):
    """Normalize legacy case-insensitive values to their canonical form."""
    if name == "extendedKeyUsage":
        aliases = _EXTENDED_KEY_USAGE_ALIASES
    elif name == "nsCertType":
        aliases = _NS_CERT_TYPE_ALIASES
    else:
        return value
    return [aliases.get(item.lower(), item) for item in get_extension_values(value)]
