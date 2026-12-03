import json

from django import forms
from django.utils.translation import gettext

from .models import _RESERVED_EXTENSION_OIDS, MAX_CUSTOM_EXTENSION_PAYLOAD_LEN
from .schemas import CERT_EXTENSIONS_SCHEMA, CA_EXTENSIONS_SCHEMA

BUILTIN_EXTENSION_NAMES = ("extendedKeyUsage", "nsComment", "nsCertType")
EXTENDED_KEY_USAGE_VALUES = (
    "clientAuth",
    "serverAuth",
    "codeSigning",
    "emailProtection",
)
NS_CERT_TYPE_VALUES = (
    "client",
    "server",
    "email",
    "objsign",
    "sslca",
    "emailca",
    "objca",
)
ASN1_TYPES = ("UTF8", "IA5", "PRINTABLE", "OCTET")
VALUE_KINDS = ("string", "hex")


class X509ExtensionsWidget(forms.Textarea):
    template_name = "django_x509/widgets/extensions.html"

    class Media:
        css = {"all": ("django-x509/css/extensions-widget.css",)}
        js = ("django-x509/js/extensions-widget.js",)

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        context["widget"]["config"] = json.dumps(self._get_config())
        return context

    def _get_config(self):
        return {
            "reservedOids": sorted(_RESERVED_EXTENSION_OIDS),
            "maxPayloadLength": MAX_CUSTOM_EXTENSION_PAYLOAD_LEN,
            "nsCommentMaxLength": 255,
            "builtinNames": list(BUILTIN_EXTENSION_NAMES),
            "extendedKeyUsageValues": list(EXTENDED_KEY_USAGE_VALUES),
            "nsCertTypeValues": list(NS_CERT_TYPE_VALUES),
            "asn1Types": list(ASN1_TYPES),
            "valueKinds": list(VALUE_KINDS),
            "labels": {
                "builtinBadge": gettext("Built-in"),
                "customBadge": gettext("Custom OID"),
                "name": gettext("Extension"),
                "critical": gettext("Critical"),
                "criticalHelp": gettext("Mark this extension as critical."),
                "remove": gettext("Remove"),
                "moveUp": gettext("Move up"),
                "moveDown": gettext("Move down"),
                "oid": gettext("Object identifier (OID)"),
                "oidPlaceholder": gettext("e.g. 1.3.6.1.4.1.12345.1"),
                "value": gettext("Value"),
                "nsCommentPlaceholder": gettext("A short comment"),
                "asn1Type": gettext("ASN.1 type"),
                "valueKind": gettext("Format"),
                "payload": gettext("Payload"),
                "encodedValue": gettext("Encoded value"),
                "invalidValue": gettext(
                    "The current value is not a valid ASN1 string. "
                    "Edit it below to fix it."
                ),
                "unsupportedName": gettext("Unsupported extension"),
                "multipleValuesHelp": gettext("Select one or more values."),
            },
            "messages": {
                "invalidJson": gettext("The extensions value is not valid JSON."),
                "jsonNotList": gettext("The extensions value must be a JSON list."),
                "invalidExtension": gettext("Each extension must be a JSON object."),
                "identifierRequired": gettext(
                    "An extension must define either 'name' or 'oid'."
                ),
                "identifierBoth": gettext(
                    "An extension cannot define both 'name' and 'oid'."
                ),
                "valueRequired": gettext("An extension must define a 'value'."),
                "valueString": gettext("The extension value must be a string."),
                "criticalBoolean": gettext("'critical' must be a boolean."),
                "invalidOid": gettext("Invalid OID format: %s"),
                "reservedOid": gettext("Reserved extension OID is not allowed: %s"),
                "duplicateOid": gettext("Duplicate extension OID is not allowed: %s"),
                "customValueString": gettext(
                    "Custom OID values must be a non-empty string"
                ),
                "customValuePrefix": gettext(
                    "Custom OID values must start with 'ASN1:'"
                ),
                "invalidAsn1Format": gettext(
                    "Invalid ASN1 format. Expected 'ASN1:<TYPE>:<KIND>:<VALUE>'"
                ),
                "unsupportedAsn1Type": gettext("Unsupported ASN1 type: %s"),
                "hexOnlyOctet": gettext(
                    "Hex values are only supported for OCTET strings"
                ),
                "invalidHex": gettext("Invalid hex string provided for ASN1 value"),
                "ia5Ascii": gettext(
                    "IA5String value must contain only ASCII characters"
                ),
                "printableInvalid": gettext(
                    "PrintableString contains unsupported characters"
                ),
                "unsupportedKind": gettext(
                    "Unsupported value kind: %s. Use 'hex' or 'string'"
                ),
                "payloadTooLarge": gettext("ASN1 payload too large (max %s bytes)"),
                "unsupportedExtension": gettext("Unsupported extension: %s"),
                "unsupportedEkuValue": gettext(
                    "Unsupported extendedKeyUsage value: %s"
                ),
                "unsupportedNsCertTypeValue": gettext(
                    "Unsupported nsCertType value: %s"
                ),
                "nsCommentRequired": gettext("nsComment extension requires a value."),
                "nsCommentTooLong": gettext(
                    "nsComment value exceeds maximum length of 255 bytes"
                ),
                "fixErrors": gettext(
                    "Please fix the highlighted extension errors before saving."
                ),
            },
        }
