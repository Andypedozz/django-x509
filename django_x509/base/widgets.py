import json

from django import forms
from django.template.loader import render_to_string
from django.utils.safestring import mark_safe
from django.utils.translation import gettext_lazy as _

from .schemas import DJANGO_X509_CERT_EXTENSION_SCHEMA

# OID riservati, passati al client per la validazione lato frontend.
# Deve rimanere in sync con `_RESERVED_EXTENSION_OIDS` in models.py.
# Nota: `keyUsage` (2.5.29.15), `basicConstraints` (2.5.29.19),
# `subjectKeyIdentifier` (2.5.29.14) e `authorityKeyIdentifier` (2.5.29.35)
# sono extension STANDARD aggiunte automaticamente dal backend, NON
# estensioni aggiuntive: vanno rifiutate se specificate in `extensions`
# e per questo compaiono qui.
_RESERVED_EXTENSION_OIDS = [
    "2.5.29.14",  # subjectKeyIdentifier
    "2.5.29.15",  # keyUsage
    "2.5.29.19",  # basicConstraints
    "2.5.29.35",  # authorityKeyIdentifier
    "2.5.29.37",  # extendedKeyUsage
    "2.16.840.1.113730.1.1",  # nsCertType
    "2.16.840.1.113730.1.13",  # nsComment
]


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

    # Schema di default: quello dei Certificati. Contiene sia
    # `extendedKeyUsage` sia `nsCertType`, quindi è il più completo
    # per il rendering generico. Le sottoclassi (o l'admin) passano
    # esplicitamente lo schema CA quando serve.
    default_schema = DJANGO_X509_CERT_EXTENSION_SCHEMA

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
        # Se non viene passato esplicitamente uno schema, usa quello di
        # default (Cert). Questo garantisce che il widget abbia sempre uno
        # schema significativo anche quando istanziato senza argomenti
        # (es. nei test o in form generici).
        if schema is None:
            schema = self.default_schema
        self.schema = schema
        super().__init__(attrs)

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        # NIENTE mark_safe: lasciamo che Django faccia l'escape
        # delle virgolette in &quot;. Il browser decodifica l'entità
        # quando leggiamo l'attributo con getAttribute.
        context["widget"]["schema_json"] = json.dumps(self.schema)
        context["widget"]["data_config"] = json.dumps(
            {
                "labels": {k: str(v) for k, v in self.labels.items()},
                "messages": {k: str(v) for k, v in self.messages.items()},
                # Valori usati dal validatore lato client per i controlli
                # che non possono essere delegati allo schema JSON.
                "maxPayloadLength": 64 * 1024,  # 65536
                "reservedOids": _RESERVED_EXTENSION_OIDS,
            }
        )
        return context

    def render(self, name, value, attrs=None, renderer=None):
        context = self.get_context(name, value, attrs)
        return mark_safe(
            render_to_string(self.template_name, context)
        )

    @property
    def media(self):
        return forms.Media(
            css={"all": ("django-x509/css/extensions-widget.css",)},
            js=(
                "django-x509/js/extensions-validator.js",
                "django-x509/js/extensions-widget.js",
            ),
        )