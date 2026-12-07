from copy import deepcopy

from cryptography import x509
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.test import TestCase

from ..base.schemas import (
    DJANGO_X509_CA_EXTENSIONS_SCHEMA,
    DJANGO_X509_CERT_EXTENSIONS_SCHEMA,
    get_ca_extensions_schema,
    get_cert_extensions_schema,
)
from . import Ca, TestX509Mixin


class ExtensionsSchemaTests(TestX509Mixin, TestCase):
    def test_legacy_string_values_are_canonicalized(self):
        cert = self._create_cert(
            extensions=[
                {"name": "extendedKeyUsage", "value": "clientauth, serverauth"},
                {"name": "nsCertType", "value": "CLIENT, server"},
            ]
        )
        eku = cert.x509.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        self.assertIn(x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH, eku.value)
        self.assertIn(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, eku.value)
        ns_cert_type = cert.x509.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("2.16.840.1.113730.1.1")
        )
        self.assertEqual(ns_cert_type.value.value, b"\x03\x02\x07\xc0")

    def test_ca_schema_rejects_end_entity_values(self):
        with self.assertRaises(ValidationError) as context:
            self._create_ca(extensions=[{"name": "nsCertType", "value": ["client"]}])
        self.assertIn("extensions", context.exception.message_dict)

    def test_cert_schema_rejects_ca_values(self):
        with self.assertRaises(ValidationError) as context:
            self._create_cert(extensions=[{"name": "nsCertType", "value": ["sslca"]}])
        self.assertIn("extensions", context.exception.message_dict)

    def test_non_string_extension_name_is_a_field_error(self):
        with self.assertRaises(ValidationError) as context:
            self._create_ca(extensions=[{"name": [], "value": "valid"}])
        self.assertIn("extensions", context.exception.message_dict)

    def test_nscomment_rejects_values_over_255_utf8_bytes(self):
        with self.assertRaises(ValidationError) as context:
            self._create_ca(extensions=[{"name": "nsComment", "value": "è" * 128}])
        self.assertIn("extensions", context.exception.message_dict)
        self.assertIn(
            "exceeds maximum length", str(context.exception.message_dict["extensions"])
        )

    def test_nscomment_uses_long_form_der_length(self):
        ca = self._create_ca(extensions=[{"name": "nsComment", "value": "a" * 128}])
        extension = ca.x509.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("2.16.840.1.113730.1.13")
        )
        self.assertEqual(extension.value.value[:3], b"\x16\x81\x80")

    def test_schema_override_is_used(self):
        schema = deepcopy(DJANGO_X509_CA_EXTENSIONS_SCHEMA)
        schema["title"] = "Custom CA schema"
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            self.assertEqual(get_ca_extensions_schema()["title"], "Custom CA schema")
            self.assertEqual(
                get_cert_extensions_schema(),
                DJANGO_X509_CERT_EXTENSIONS_SCHEMA,
            )

    def test_custom_schema_cannot_allow_non_object_items(self):
        schema = {"type": "array", "items": {"type": "string"}}
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            with self.assertRaises(ValidationError) as context:
                self._create_ca(extensions=["not-an-extension"])
        self.assertIn("extensions", context.exception.message_dict)

    def test_boolean_items_schema_is_supported(self):
        schema = {"type": "array", "items": True}
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            ca = self._create_ca(extensions=[{"name": "nsComment", "value": "valid"}])
        self.assertTrue(ca.pk)

    def test_invalid_schema_override_raises_improperly_configured(self):
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA={"type": "invalid"}):
            with self.assertRaises(ImproperlyConfigured):
                self._create_ca()

    def test_custom_schema_still_rejects_unsupported_names(self):
        schema = {"type": "array", "items": {"type": "object"}}
        with self.settings(DJANGO_X509_CA_EXTENSIONS_SCHEMA=schema):
            with self.assertRaises(ValidationError) as context:
                self._create_ca(extensions=[{"name": "unknown", "value": "x"}])
        self.assertIn("extensions", context.exception.message_dict)

    def test_schema_does_not_mutate_defaults(self):
        schema = get_ca_extensions_schema()
        schema["title"] = "mutated"
        self.assertNotEqual(
            get_ca_extensions_schema()["title"],
            "mutated",
        )
        self.assertEqual(Ca._meta.get_field("extensions").default(), [])
