
## Validazione strutturale (pre-encoding)
`_verify_extension_format(self)`, chiamata da `clean()` (riga 509).
E'la funzione principale di validazione manuale. Controlla:

* `extensions` è una `list`; ogni elemento è un `dict`
* ogni elemento ha `name` oppure `oid` (mutualmente esclusivi)
* se ha `oid`
  * deve avere `value`
  * l'OID deve essere parsabilie (`x509.ObjectIdentifier`)
  * non deve essere in `_RESERVED_EXTENSIONS_OIDS`
  * non deve essere duplicato (`seen_custom_oids`)
  * `critical`, se presente, deve essere bool
  * chiama `_parse_custom_extension_value()` sul valore
* se ha `name`
  * deve avere `value`
  * `critical`, se presente deve essere bool

Questa funzione non valida i valori per `name`-based (`extendedKeyUsage`, `nsComment`, `nsCertType`) - quello avviene solo in _add_extensions(). Quindi un `{"name": "extendedKeyUsage", "value": "boh"}` passa `_verify_extension_format()` e fallisce solo al momento della generazione (in `full_clean()` -> `_generate_if_needed()`).

## Validazione dei valori custom OID
`_parse_custom_extension_value(self, value)` - chiamata da `_verify_extension_format()` e da `_add_extensions()`. Valida il formato `ASN1:<TYPE>:<KIND>:<VALUE>`:

* prefisso `ASN1`
* split in 4 parti
* `TYPE` sia `UTF`, `IA5`, `PRINTABLE` o `OCTET`
* `KIND` sia `string` o `hex` (hex solo con OCTET)
* caratteri ammessi per IA5 (ASCII), PRINTABLE (set ristretto), hex (0-9a-f + separatori `: -`)
* lunghezza payload minore o uguale di MAX_CUSTOM_EXTENSION_PAYLOAD_LEN (64 KiB)
* ritorna i byte DER

## Validazione al momento della generazione (name-based + invarianti)
`_add_extensions(self, builder, public_key)` -- chiamata da _generate(). Qui c'è la validazione effettiva dei valori per le extension name-based:

* extendedKeyUsage: valori ∈ {clientauth, serverauth, codesigning, emailprotection} (case-insensitive, split su `,`)
* nsComment: non vuoto, len(val) > 255 -> errore (bug noto: controlla caratteri, non byte UTF-8)
* nsCertType: valori ∈ {client, server, email, objsign, sslca, emailca, objca} (case-insensitive)

Inoltre _add_extensions() ripete controlli già fatti in _verify_extension_format() (OID riservati, duplicati) -- è difensivo ma duplicato.

Quando passiamo a jsonschema, la mappatura naturale è:

## Due JSON Schema per CA e Cert
Schema CA (DJANGO_X509_CA_EXTENSIONS_SCHEMA):


## Cose che gli schemi da soli non coprono (e restano in Python)
Questi sono i punti in cui la validazione manual non può essere sostituita e va tenuta in _validate_extensions() o in clean():

1. nsComment in byte UTF-8: maxLength: 255 conta caratteri. Un carattere a 2 byte fa 256 byte. Il controllo len(value.encode("utf-8")) > 255 deve restare in Python (o usare maxLength: 85 come compromesso conservativo, con description)
2. OID riservati: _RESERVED_EXTENSION_OIDS è un frozenset costruito a runtime da ExtensionOID.__dict__. Va validato in Python (o esposto via not: {"enum": [...]} dinamico, scomodo).
3. OID duplicati nella stessa lista: uniqueItems: true funziona sull'intero oggetto, non su oid. Serve validazione Python (o schema custom con contains/minContains annidati, poco leggibile).