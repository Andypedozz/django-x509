(function (global) {
  "use strict";

  function hasOwn(object, key) {
    return Object.prototype.hasOwnProperty.call(object, key);
  }

  function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function formatMessage(template) {
    var values = Array.prototype.slice.call(arguments, 1);
    var index = 0;
    return String(template).replace(/%s/g, function () {
      var value = values[index];
      index += 1;
      return value === undefined ? "" : String(value);
    });
  }

  function normalizeOid(oid) {
    if (typeof oid !== "string" || !/^\d+(\.\d+)+$/.test(oid)) {
      return null;
    }
    var parts = oid.split(".").map(function (part) {
      return String(Number(part));
    });
    var first = Number(parts[0]);
    var second = Number(parts[1]);
    if (first > 2 || (first < 2 && second > 39)) {
      return null;
    }
    return parts.join(".");
  }

  function parseAsn1Value(value) {
    if (typeof value !== "string" || !value.startsWith("ASN1:")) {
      return { ok: false };
    }
    var match = value.match(/^ASN1:([^:]*):([^:]*):([\s\S]*)$/);
    if (!match) {
      return { ok: false };
    }
    return {
      ok: true,
      type: match[1].trim().toUpperCase(),
      kind: match[2].trim().toLowerCase(),
      payload: match[3],
    };
  }

  function isPrintable(value) {
    var allowed =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ" +
      "abcdefghijklmnopqrstuvwxyz" +
      "0123456789 '()+,-./:=?";
    return Array.from(value).every(function (character) {
      return allowed.includes(character);
    });
  }

  function isAscii(value) {
    return Array.from(value).every(function (character) {
      return character.codePointAt(0) <= 127;
    });
  }

  function utf8Length(value) {
    return new TextEncoder().encode(value).length;
  }

  function validateCustomValue(value, config) {
    var messages = config.messages;
    var errors = [];
    if (typeof value !== "string" || !value) {
      return [messages.customValueString];
    }
    if (!value.startsWith("ASN1:")) {
      return [messages.customValuePrefix];
    }
    var parsed = parseAsn1Value(value);
    if (!parsed.ok) {
      return [messages.invalidAsn1Format];
    }
    if (config.asn1Types.indexOf(parsed.type) === -1) {
      return [formatMessage(messages.unsupportedAsn1Type, parsed.type)];
    }
    var payloadLength;
    if (parsed.kind === "hex") {
      if (parsed.type !== "OCTET") {
        errors.push(messages.hexOnlyOctet);
      } else {
        var separators = [" ", ":", "-"];
        var hexCharacters = "0123456789abcdefABCDEF";
        var invalidCharacter = Array.from(parsed.payload).some(function (character) {
          return (
            !hexCharacters.includes(character) &&
            separators.indexOf(character) === -1
          );
        });
        if (invalidCharacter) {
          errors.push(messages.invalidHex);
        } else {
          var cleaned = parsed.payload.replace(/[ :\-]/g, "");
          if (cleaned.length % 2 !== 0) {
            errors.push(messages.invalidHex);
          } else {
            payloadLength = cleaned.length / 2;
          }
        }
      }
    } else if (parsed.kind === "string") {
      if (parsed.type === "IA5" && !isAscii(parsed.payload)) {
        errors.push(messages.ia5Ascii);
      } else if (parsed.type === "PRINTABLE" && !isPrintable(parsed.payload)) {
        errors.push(messages.printableInvalid);
      } else {
        payloadLength = utf8Length(parsed.payload);
      }
    } else {
      errors.push(formatMessage(messages.unsupportedKind, parsed.kind));
    }
    if (payloadLength !== undefined && payloadLength > config.maxPayloadLength) {
      errors.push(formatMessage(messages.payloadTooLarge, config.maxPayloadLength));
    }
    return errors;
  }

  function validateBuiltinValue(extension, config) {
    var messages = config.messages;
    var value = extension.value;
    if (typeof value !== "string") {
      return [messages.valueString];
    }
    if (extension.name === "extendedKeyUsage") {
      return value
        .split(",")
        .map(function (item) {
          return item.trim().toLowerCase();
        })
        .filter(function (item) {
          return (
            config.extendedKeyUsageValues
              .map(function (known) {
                return known.toLowerCase();
              })
              .indexOf(item) === -1
          );
        })
        .map(function (item) {
          return formatMessage(messages.unsupportedEkuValue, item);
        });
    }
    if (extension.name === "nsCertType") {
      return value
        .split(",")
        .map(function (item) {
          return item.trim().toLowerCase();
        })
        .filter(function (item) {
          return (
            config.nsCertTypeValues
              .map(function (known) {
                return known.toLowerCase();
              })
              .indexOf(item) === -1
          );
        })
        .map(function (item) {
          return formatMessage(messages.unsupportedNsCertTypeValue, item);
        });
    }
    if (extension.name === "nsComment") {
      if (!value) {
        return [messages.nsCommentRequired];
      }
      if (utf8Length(value) > config.nsCommentMaxLength) {
        return [messages.nsCommentTooLong];
      }
      return [];
    }
    return [formatMessage(messages.unsupportedExtension, extension.name)];
  }

  function validateExtension(extension, seenOids, config) {
    var messages = config.messages;
    var errors = [];
    if (!isPlainObject(extension)) {
      return [messages.invalidExtension];
    }
    var hasName = hasOwn(extension, "name");
    var hasOid = hasOwn(extension, "oid");
    if (!hasName && !hasOid) {
      errors.push(messages.identifierRequired);
    }
    if (hasName && hasOid) {
      errors.push(messages.identifierBoth);
    }
    if (!hasOwn(extension, "value")) {
      errors.push(messages.valueRequired);
    }
    if (hasOwn(extension, "critical") && typeof extension.critical !== "boolean") {
      errors.push(messages.criticalBoolean);
    }
    if (hasOid) {
      var oid = normalizeOid(extension.oid);
      if (!oid) {
        errors.push(formatMessage(messages.invalidOid, extension.oid));
      } else if (config.reservedOids.indexOf(oid) !== -1) {
        errors.push(formatMessage(messages.reservedOid, oid));
      } else if (seenOids.has(oid)) {
        errors.push(formatMessage(messages.duplicateOid, oid));
      } else {
        seenOids.add(oid);
      }
      if (hasOwn(extension, "value")) {
        errors = errors.concat(validateCustomValue(extension.value, config));
      }
    } else if (hasName) {
      if (config.builtinNames.indexOf(extension.name) === -1) {
        errors.push(formatMessage(messages.unsupportedExtension, extension.name));
      } else if (hasOwn(extension, "value")) {
        errors = errors.concat(validateBuiltinValue(extension, config));
      }
    }
    return errors;
  }

  function validateExtensions(extensions, config) {
    if (!Array.isArray(extensions)) {
      return {
        globalErrors: [config.messages.jsonNotList],
        cardErrors: [],
      };
    }
    var seenOids = new Set();
    var cardErrors = extensions.map(function (extension) {
      return validateExtension(extension, seenOids, config);
    });
    return {
      globalErrors: [],
      cardErrors: cardErrors,
    };
  }

  global.X509ExtensionsValidator = {
    validateExtensions: validateExtensions,
  };
})(window);