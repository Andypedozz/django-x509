DJANGO_X509_CA_EXTENSION_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "CA x509 extensions",
    "type": "array",
    "items": {
        "oneOf": [
            {
                "title": "nsComment",
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "value"],
                "properties": {
                    "name": {"const": "nsComment"},
                    "value": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 255,
                        "description": (
                            "Limite reale: 255 byte UTF-8 (validato lato modello). "
                            "OID 2.16.840.1.113730.1.13."
                        ),
                    },
                    "critical": {"type": "boolean", "default": False},
                },
            },
            {
                "title": "nsCertType (CA)",
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "value"],
                "properties": {
                    "name": {"const": "nsCertType"},
                    "value": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {"enum": ["sslca", "emailca", "objca"]},
                        "description": (
                            "Legacy: stringa comma-separated con valori "
                            "case-insensitive. OID 2.16.840.1.113730.1.1."
                        ),
                    },
                    "critical": {"type": "boolean", "default": False},
                },
            },
            {
                "title": "Custom OID",
                "type": "object",
                "additionalProperties": False,
                "required": ["oid", "value"],
                "properties": {
                    "oid": {
                        "type": "string",
                        "pattern": "^([0-2])(\\.[0-9]+)+$",
                        "description": (
                            "OID dotted; reserved OIDs e duplicati "
                            "validati lato modello"
                        ),
                    },
                    "value": {
                        "type": "string",
                        "pattern": "^ASN1:(UTF8|IA5|PRINTABLE|OCTET):(string|hex):.+$",
                        "description": (
                            "Formato ASN1:<TYPE>:<KIND>:<VALUE>; "
                            "validazione dettagliata lato modello"
                        ),
                    },
                    "critical": {"type": "boolean", "default": False},
                },
            },
        ]
    },
}

DJANGO_X509_CERT_EXTENSION_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Certificate x509 extensions",
    "type": "array",
    "items": {
        "oneOf": [
            {
                "title": "extendedKeyUsage",
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "value"],
                "properties": {
                    "name": {"const": "extendedKeyUsage"},
                    "value": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {
                            "enum": [
                                "clientAuth",
                                "serverAuth",
                                "codeSigning",
                                "emailProtection",
                            ]
                        },
                        "description": (
                            "Legacy: stringa comma-separated con valori "
                            "case-insensitive canonicalizzati prima della "
                            "validazione. OID 2.5.29.37."
                        ),
                    },
                    "critical": {"type": "boolean", "default": False},
                },
            },
            {
                "title": "nsComment",
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "value"],
                "properties": {
                    "name": {"const": "nsComment"},
                    "value": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 255,
                        "description": (
                            "Limite reale: 255 byte UTF-8 (validato lato modello). "
                            "OID 2.16.840.1.113730.1.13."
                        ),
                    },
                    "critical": {"type": "boolean", "default": False},
                },
            },
            {
                "title": "nsCertType (end-entity)",
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "value"],
                "properties": {
                    "name": {"const": "nsCertType"},
                    "value": {
                        "type": "array",
                        "minItems": 1,
                        "uniqueItems": True,
                        "items": {"enum": ["client", "server", "email", "objsign"]},
                        "description": (
                            "Legacy: stringa comma-separated con valori "
                            "case-insensitive. OID 2.16.840.1.113730.1.1."
                        ),
                    },
                    "critical": {"type": "boolean", "default": False},
                },
            },
            {
                "title": "Custom OID",
                "type": "object",
                "additionalProperties": False,
                "required": ["oid", "value"],
                "properties": {
                    "oid": {
                        "type": "string",
                        "pattern": "^([0-2])(\\.[0-9]+)+$",
                    },
                    "value": {
                        "type": "string",
                        "pattern": "^ASN1:(UTF8|IA5|PRINTABLE|OCTET):(string|hex):.+$",
                    },
                    "critical": {"type": "boolean", "default": False},
                },
            },
        ]
    },
}