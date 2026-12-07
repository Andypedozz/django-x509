import json

from django import forms
from django.template.loader import render_to_string
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from .extensions import (
    ASN1_TYPES,
    MAX_CUSTOM_EXTENSION_PAYLOAD_LEN,
    RESERVED_EXTENSION_OIDS,
    VALUE_KINDS,
)
from .schemas import get_cert_extensions_schema


class X509ExtensionsWidget(forms.Widget):
    """
    Widget per la gestione delle x509 extensions.

    Accetta uno ``schema`` (dict) che viene passato al frontend tramite
    l'attributo ``data-schema`` del contenitore principale. Il JavaScript
    del widget usa lo schema per configurare la UI e per validare i dati
    lato client.

    Label e messaggi vengono passati al frontend tramite ``data-config``
    (JSON). Sono definiti come attributi di classe per poter essere
    sovrascritti da sottoclassi.
    """

    template_name = "django_x509/widgets/extensions.html"

    # The certificate schema is the most complete default for generic forms.
    # The admin passes the CA schema explicitly where needed.
    default_schema = None

    # Label usate dal widget. Le stringhe sono lazy: vengono tradotte
    # al momento del rendering del template.
    labels = {
        "name": _("Name"),
        "value": _("Value"),
        "oid": _("OID"),
        "critical": _("Critical"),
        "criticalHelp": _("Mark this extension as critical"),
        "remove": _("Remove"),
        "moveUp": _("Move up"),
        "moveDown": _("Move down"),
        "builtinBadge": _("builtin"),
        "customBadge": _("custom"),
        "asn1Type": _("ASN.1 type"),
        "valueKind": _("Value kind"),
        "payload": _("Payload"),
        "encodedValue": _("Encoded value"),
        "invalidValue": _("Invalid value"),
        "unsupportedName": _("unsupported"),
        "multipleValuesHelp": _("Select one or more values"),
        "nsCommentPlaceholder": _("Comment"),
        "oidPlaceholder": _("e.g. 1.3.6.1.4.1.99999.1"),
    }

    # Messaggi di errore usati dal validatore client-side.
    messages = {
        "jsonNotList": _("The JSON value must be a list."),
        "invalidJson": _("Invalid JSON."),
        "fixErrors": _("Fix the following errors:"),
        "invalidExtension": _("Invalid extension."),
        "identifierRequired": _("Either 'name' or 'oid' is required."),
        "identifierBoth": _("Only one of 'name' or 'oid' is allowed."),
        "valueRequired": _("The 'value' field is required."),
        "criticalBoolean": _("The 'critical' field must be a boolean."),
        "invalidOid": _("Invalid OID: %s"),
        "reservedOid": _("Reserved OID: %s"),
        "duplicateOid": _("Duplicate OID: %s"),
        "unsupportedExtension": _("Unsupported extension: %s"),
        "customValueString": _("Custom OID value must be a non-empty string."),
        "customValuePrefix": _("Custom OID value must start with 'ASN1:'."),
        "invalidAsn1Format": _(
            "Invalid ASN.1 format. Expected 'ASN1:<TYPE>:<KIND>:<VALUE>'."
        ),
        "unsupportedAsn1Type": _("Unsupported ASN.1 type: %s"),
        "hexOnlyOctet": _("Hex values are only allowed for OCTET."),
        "invalidHex": _("Invalid hex value."),
        "ia5Ascii": _("IA5String must contain only ASCII characters."),
        "printableInvalid": _("PrintableString contains invalid characters."),
        "unsupportedKind": _("Unsupported value kind: %s"),
        "payloadTooLarge": _("Payload too large (max %s bytes)."),
        "valueString": _("The value must be a string."),
        "unsupportedEkuValue": _("Unsupported extendedKeyUsage value: %s"),
        "unsupportedNsCertTypeValue": _("Unsupported nsCertType value: %s"),
        "nsCommentRequired": _("nsComment requires a value."),
        "nsCommentTooLong": _("nsComment exceeds 255 bytes."),
    }

    def __init__(self, schema=None, attrs=None):
        if schema is None:
            schema = self.default_schema or get_cert_extensions_schema()
        self.schema = schema
        super().__init__(attrs)

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        context["widget"]["schema_json"] = json.dumps(self.schema)
        context["widget"]["data_config"] = json.dumps(
            {
                "labels": {k: str(v) for k, v in self.labels.items()},
                "messages": {k: str(v) for k, v in self.messages.items()},
                "asn1Types": ASN1_TYPES,
                "valueKinds": VALUE_KINDS,
                "maxPayloadLength": MAX_CUSTOM_EXTENSION_PAYLOAD_LEN,
                "reservedOids": sorted(RESERVED_EXTENSION_OIDS),
            }
        )
        return context

    def render(self, name, value, attrs=None, renderer=None):
        context = self.get_context(name, value, attrs)
        return mark_safe(render_to_string(self.template_name, context))

    @property
    def media(self):
        return forms.Media(
            css={"all": ("django-x509/css/extensions-widget.css",)},
            js=(
                "django-x509/js/extensions-validator.js",
                "django-x509/js/extensions-widget.js",
            ),
        )
