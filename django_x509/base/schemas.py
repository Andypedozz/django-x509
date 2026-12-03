
CA_EXTENSIONS_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "CA X.509 Extensions",
    "description": "Extensions accepted for Certificate Authorities.",
    "type": "array",
    "default": [],
    "items": {
        "oneOf": [
            {
                "title": "Extended Key Usage",
                "type": "object",
                "properties": {
                    "name": {
                        "const": "extendedKeyUsage"
                    },
                    "value": {
                        "type": "string",
                        "pattern": "^(clientAuth|serverAuth|codeSigning|emailProtection)(\\s*,\\s*(clientAuth|serverAuth|codeSigning|emailProtection))*$"
                    },
                    "critical": {
                        "type": "boolean",
                        "default": False
                    }
                },
                "required": ["name", "value"],
                "additionalProperties": False
            },
            {
                "title": "Netscape Comment",
                "type": "object",
                "properties": {
                    "name": {
                        "const": "nsComment"
                    },
                    "value": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 255
                    },
                    "critical": {
                        "type": "boolean",
                        "default": False
                    }
                },
                "required": ["name","value"],
                "additionalProperties": False
            },
            {
                "title": "Netscape Certificate Type",
                "type": "object",
                "properties": {
                    "name": {
                        "const": "nsCertType"
                    },
                    "value": {
                        "type": "string",
                        "pattern": "^(client|server|email|objsign|sslca|emailca|objca)(\\s*,\\s*(client|server|email|objsign|sslca|emailca|objca))*$"
                    },
                    "critical": {
                        "type": "boolean",
                        "default": False
                    }
                },
                "required": ["name","value"],
                "additionalProperties": False
            },
            {
                "$ref": "#/$defs/customExtension"
            }
        ]
    },
    "$defs": {
        "customExtension": {
            "title": "Custom X.509 Extension",
            "type": "object",
            "properties": {
                "oid": {
                    "type": "string",
                    "pattern": "^[0-2](\\.(0|[1-9][0-9]*))+$"
                },
                "value": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 65560,
                    "pattern": "^ASN1:(UTF8|string:.+|IA5|string:[\\x00-\\x7F]*|PRINTABLE|string:[A-Za-z0-9 '()+,./:=?\\-]*|OCTET:(string:.*|hex:[0-9a-fA-F :\\-]+))$"
                },
                "critical": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": ["oid","value"],
            "additionalProperties": False
        }
    }
}

CERT_EXTENSIONS_SCHEMA = {
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Certificate X.509 Extensions",
  "description": "Extensions accepted for end-entity certificates.",
  "type": "array",
  "default": [],
  "items": {
    "oneOf": [
      {
        "title": "Extended Key Usage",
        "type": "object",
        "properties": {
          "name": {
            "const": "extendedKeyUsage"
          },
          "value": {
            "type": "string",
            "pattern": "^(clientAuth|serverAuth|codeSigning|emailProtection)(\\s*,\\s*(clientAuth|serverAuth|codeSigning|emailProtection))*$"
          },
          "critical": {
            "type": "boolean",
            "default": False
          }
        },
        "required": ["name", "value"],
        "additionalProperties": False
      },
      {
        "title": "Netscape Comment",
        "type": "object",
        "properties": {
          "name": {
            "const": "nsComment"
          },
          "value": {
            "type": "string",
            "minLength": 1,
            "maxLength": 255
          },
          "critical": {
            "type": "boolean",
            "default": False
          }
        },
        "required": ["name", "value"],
        "additionalProperties": False
      },
      {
        "title": "Netscape Certificate Type",
        "type": "object",
        "properties": {
          "name": {
            "const": "nsCertType"
          },
          "value": {
            "type": "string",
            "pattern": "^(client|server|email|objsign|sslca|emailca|objca)(\\s*,\\s*(client|server|email|objsign|sslca|emailca|objca))*$"
          },
          "critical": {
            "type": "boolean",
            "default": False
          }
        },
        "required": ["name", "value"],
        "additionalProperties": False
      },
      {
        "$ref": "#/$defs/customExtension"
      }
    ]
  },
  "$defs": {
    "customExtension": {
      "title": "Custom X.509 Extension",
      "type": "object",
      "properties": {
        "oid": {
          "type": "string",
          "pattern": "^[0-2](\\.(0|[1-9][0-9]*))+$"
        },
        "value": {
          "type": "string",
          "minLength": 1,
          "maxLength": 65560,
          "pattern": "^ASN1:(UTF8:string:.*|IA5:string:[\\x00-\\x7F]*|PRINTABLE:string:[A-Za-z0-9 '()+,./:=?\\-]*|OCTET:(string:.*|hex:[0-9a-fA-F :\\-]+))$"
        },
        "critical": {
          "type": "boolean",
          "default": False
        }
      },
      "required": ["oid", "value"],
      "additionalProperties": False
    }
  }
}
