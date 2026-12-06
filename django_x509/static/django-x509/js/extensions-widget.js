(function () {
  "use strict";

  var controlId = 0;

  /**
   * Checks whether an object has a given property as its own property
   * (not inherited through the prototype chain), using Object.prototype.hasOwnProperty.
   */
  function hasOwn(object, key) {
    return Object.prototype.hasOwnProperty.call(object, key);
  }

  /**
   * Determines whether a value is a "plain" object (not null, of type object
   * and not an array), used to distinguish objects from arrays and primitives.
   */
  function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  /**
   * Creates a DOM element with the given tag name, optionally applying a CSS
   * class and text content, and returns it.
   */
  function createElement(tagName, className, text) {
    var element = document.createElement(tagName);
    if (className) {
      element.className = className;
    }
    if (text !== undefined) {
      element.textContent = text;
    }
    return element;
  }

  /**
   * Replaces the "%s" placeholders in the template, in order, with the
   * additional arguments, and returns the formatted string.
   */
  function formatMessage(template) {
    var values = Array.prototype.slice.call(arguments, 1);
    var index = 0;
    return String(template).replace(/%s/g, function () {
      var value = values[index];
      index += 1;
      return value === undefined ? "" : String(value);
    });
  }

  /**
   * Normalizes an OID (Object Identifier) by validating its dotted numeric
   * format and the constraints on the first two arcs; returns the normalized
   * OID, or null if it is invalid.
   */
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

  /**
   * Parses a string in the "ASN1:type:kind:payload" format and returns an
   * object with ok, type, kind and payload; if the format is invalid it
   * returns { ok: false }.
   */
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

  /**
   * Rebuilds a string in the "ASN1:type:kind:payload" format from the
   * individual components provided.
   */
  function composeAsn1Value(type, kind, payload) {
    return "ASN1:" + type + ":" + kind + ":" + payload;
  }

  /**
   * Checks that every character in the string belongs to the character set
   * allowed for the ASN.1 PrintableString type (letters, digits and some
   * specific symbols).
   */
  function isPrintable(value) {
    var allowed =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ" +
      "abcdefghijklmnopqrstuvwxyz" +
      "0123456789 '()+,-./:=?";
    return Array.from(value).every(function (character) {
      return allowed.includes(character);
    });
  }

  /**
   * Checks that every character in the string has a Unicode code point less
   * than or equal to 127, i.e. the string consists only of ASCII characters.
   */
  function isAscii(value) {
    return Array.from(value).every(function (character) {
      return character.codePointAt(0) <= 127;
    });
  }

  /**
   * Computes the byte length of the string once encoded in UTF-8, using
   * TextEncoder.
   */
  function utf8Length(value) {
    return new TextEncoder().encode(value).length;
  }

  /**
   * Validates a custom ASN.1 value against the provided configuration
   * (allowed types, maximum payload length, hex/string rules) and returns
   * an array of error messages.
   */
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
            !hexCharacters.includes(character) && separators.indexOf(character) === -1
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

  /**
   * Validates the value of a "builtin" extension (extendedKeyUsage,
   * nsCertType, nsComment) checking that the values are among the supported
   * ones and satisfy the specific constraints; returns an array of error
   * messages.
   */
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
      if (value.length > config.nsCommentMaxLength) {
        return [messages.nsCommentTooLong];
      }
      return [];
    }
    return [formatMessage(messages.unsupportedExtension, extension.name)];
  }

  /**
   * Validates a single extension by checking presence and consistency of
   * name/oid, OID validity, uniqueness against already-seen OIDs, the type
   * of "critical" and value validity; returns an array of error messages.
   */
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

  /**
   * Validates the entire array of extensions: checks that it is a list,
   * keeps track of duplicate OIDs and returns an object with global errors
   * and per-card errors.
   */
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

  /**
   * Returns a summary string (label) for a given extension, used as the card
   * title: the OID if present, otherwise the name, otherwise a fallback label.
   */
  function summaryFor(extension, labels) {
    if (!isPlainObject(extension)) {
      return labels.name;
    }
    if (hasOwn(extension, "oid")) {
      return extension.oid || labels.customBadge;
    }
    if (hasOwn(extension, "name")) {
      return extension.name || labels.name;
    }
    return labels.name;
  }

  /**
   * Builds a form field block with label, control and optional help text,
   * returning the DOM wrapper.
   */
  function buildField(labelText, control, helpText) {
    var wrapper = createElement("div", "x509-ext-field");
    var label = createElement("label", "x509-ext-label", labelText);
    if (control.id) {
      label.htmlFor = control.id;
    }
    wrapper.appendChild(label);
    wrapper.appendChild(control);
    if (helpText) {
      wrapper.appendChild(createElement("p", "help x509-ext-help", helpText));
    }
    return wrapper;
  }

  /**
   * Builds a group of checkboxes for a set of values, with the initial
   * "selected" state and an onChange callback invoked with the list of
   * currently selected values.
   */
  function buildCheckboxGroup(values, selected, onChange) {
    var group = createElement("div", "x509-ext-checkgrid");
    values.forEach(function (value) {
      var label = createElement("label", "x509-ext-check");
      var checkbox = createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = value;
      checkbox.checked = selected.indexOf(value.toLowerCase()) !== -1;
      checkbox.addEventListener("change", function () {
        var checked = values.filter(function (candidate) {
          return group.querySelector(
            'input[type="checkbox"][value="' + candidate + '"]',
          ).checked;
        });
        onChange(checked);
      });
      label.appendChild(checkbox);
      label.appendChild(createElement("span", "", value));
      group.appendChild(label);
    });
    return group;
  }

  /**
   * Initializes the widget from the root element: reads the configuration,
   * builds the initial state, wires up the events (rendering, validation,
   * JSON editing, form submit) and triggers the first render.
   */
  function initWidget(root) {
    var config;
    try {
      config = JSON.parse(root.getAttribute("data-config") || "{}");
    } catch (error) {
      return;
    }
    var labels = config.labels || {};
    var messages = config.messages || {};
    var list = root.querySelector('[data-role="list"]');
    var empty = root.querySelector('[data-role="empty"]');
    var errorsBox = root.querySelector('[data-role="errors"]');
    var textarea = root.querySelector("textarea");
    if (!list || !empty || !errorsBox || !textarea) {
      return;
    }

    var state = [];
    var rawJsonError = null;
    var hasErrors = false;

    /**
     * Reads the initial content of the JSON textarea: if empty, returns an
     * empty array; if it contains an array, returns it; otherwise records an
     * error (invalid JSON or not a list) and returns an empty array.
     */
    function readInitialState() {
      var raw = textarea.value.trim();
      if (!raw) {
        return [];
      }
      try {
        var parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed;
        }
        rawJsonError = messages.jsonNotList;
      } catch (error) {
        rawJsonError = messages.invalidJson;
      }
      return [];
    }

    /**
     * Synchronizes the internal state with the JSON textarea (by serializing
     * the state) and recalculates validation.
     */
    function sync() {
      rawJsonError = null;
      textarea.value = JSON.stringify(state, null, 2);
      refreshValidation();
    }

    /**
     * Runs validation on the whole state, updates the global errors box and
     * the error state of each card, and also sets the hasErrors flag used on
     * form submit.
     */
    function refreshValidation() {
      var result = validateExtensions(state, config);
      var globalErrors = result.globalErrors.slice();
      if (rawJsonError) {
        globalErrors.unshift(rawJsonError);
      }
      hasErrors =
        globalErrors.length > 0 ||
        result.cardErrors.some(function (errors) {
          return errors.length > 0;
        });
      errorsBox.innerHTML = "";
      if (hasErrors) {
        errorsBox.appendChild(
          createElement("p", "x509-ext-errors-title", messages.fixErrors),
        );
      }
      if (globalErrors.length) {
        var globalList = createElement("ul", "x509-ext-error-list");
        globalErrors.forEach(function (message) {
          globalList.appendChild(createElement("li", "", message));
        });
        errorsBox.appendChild(globalList);
      }
      errorsBox.hidden = !hasErrors;
      Array.from(list.children).forEach(function (card, index) {
        var cardErrors = result.cardErrors[index] || [];
        var cardErrorBox = card.querySelector(".x509-ext-card-error");
        card.classList.toggle("x509-ext-card-invalid", cardErrors.length > 0);
        cardErrorBox.innerHTML = "";
        if (cardErrors.length) {
          var cardErrorList = createElement("ul", "x509-ext-error-list");
          cardErrors.forEach(function (message) {
            cardErrorList.appendChild(createElement("li", "", message));
          });
          cardErrorBox.appendChild(cardErrorList);
        }
        cardErrorBox.hidden = cardErrors.length === 0;
      });
    }

    /**
     * Creates an action button (move up/down, remove) with icon, text, dataset
     * action, title and aria-label for accessibility.
     */
    function createActionButton(action, text, label) {
      var button = createElement("button", "x509-ext-action", text);
      button.type = "button";
      button.dataset.action = action;
      button.title = label;
      button.setAttribute("aria-label", label);
      return button;
    }

    /**
     * Builds the value editor for a custom extension (OID-based): if the ASN.1
     * value cannot be parsed it shows a text input with a warning; otherwise it
     * shows selectors for type and kind, a textarea for the payload and a
     * preview of the encoded value.
     */
    function buildCustomValueEditor(extension, body) {
      var parsed = parseAsn1Value(extension.value);
      if (!parsed.ok) {
        var warning = createElement("p", "x509-ext-warning", labels.invalidValue);
        var rawValue = createElement("input", "vTextField");
        rawValue.type = "text";
        rawValue.id = "x509-ext-value-" + controlId;
        controlId += 1;
        if (typeof extension.value === "string") {
          rawValue.value = extension.value;
        }
        rawValue.addEventListener("input", function () {
          extension.value = rawValue.value;
          sync();
        });
        body.appendChild(warning);
        body.appendChild(buildField(labels.value, rawValue));
        return;
      }

      var typeSelect = createElement("select", "x509-ext-select");
      typeSelect.id = "x509-ext-type-" + controlId;
      controlId += 1;
      var types = config.asn1Types.slice();
      if (types.indexOf(parsed.type) === -1) {
        types.push(parsed.type);
      }
      types.forEach(function (type) {
        var option = createElement("option", "", type);
        option.value = type;
        typeSelect.appendChild(option);
      });
      typeSelect.value = parsed.type;

      var kindSelect = createElement("select", "x509-ext-select");
      kindSelect.id = "x509-ext-kind-" + controlId;
      controlId += 1;
      var kinds = config.valueKinds.slice();
      if (kinds.indexOf(parsed.kind) === -1) {
        kinds.push(parsed.kind);
      }
      kinds.forEach(function (kind) {
        var option = createElement("option", "", kind);
        option.value = kind;
        kindSelect.appendChild(option);
      });
      kindSelect.value = parsed.kind;

      var payload = createElement("textarea", "vLargeTextField");
      payload.rows = 2;
      payload.id = "x509-ext-payload-" + controlId;
      controlId += 1;
      payload.value = parsed.payload;

      var preview = createElement("code", "x509-ext-preview");
      preview.textContent = extension.value;

      /**
       * Enables/disables the "hex" option in the kind selector depending on
       * whether the selected ASN.1 type is OCTET or not.
       */
      function updateKindAvailability() {
        Array.from(kindSelect.options).forEach(function (option) {
          option.disabled = option.value === "hex" && typeSelect.value !== "OCTET";
        });
      }

      /**
       * Rebuilds the extension's ASN.1 value from the current controls,
       * updates the preview and synchronizes the state/textarea.
       */
      function updateValue() {
        extension.value = composeAsn1Value(
          typeSelect.value,
          kindSelect.value,
          payload.value,
        );
        preview.textContent = extension.value;
        sync();
      }

      typeSelect.addEventListener("change", function () {
        if (typeSelect.value !== "OCTET" && kindSelect.value === "hex") {
          kindSelect.value = "string";
        }
        updateKindAvailability();
        updateValue();
      });
      kindSelect.addEventListener("change", updateValue);
      payload.addEventListener("input", updateValue);
      updateKindAvailability();

      var fields = createElement("div", "x509-ext-grid");
      fields.appendChild(buildField(labels.asn1Type, typeSelect));
      fields.appendChild(buildField(labels.valueKind, kindSelect));
      body.appendChild(fields);
      body.appendChild(buildField(labels.payload, payload));
      var previewWrap = createElement("div", "x509-ext-field");
      previewWrap.appendChild(
        createElement("span", "x509-ext-label", labels.encodedValue),
      );
      previewWrap.appendChild(preview);
      body.appendChild(previewWrap);
    }

    /**
     * Builds the value editor for a "builtin" extension: a selector for the
     * name, then multiple checkboxes for extendedKeyUsage and nsCertType or a
     * text input for nsComment (and others), updating the extension's value as
     * the controls change.
     */
    function buildBuiltinValueEditor(extension, body) {
      var nameSelect = createElement("select", "x509-ext-select");
      nameSelect.id = "x509-ext-name-" + controlId;
      controlId += 1;
      var names = config.builtinNames.slice();
      if (typeof extension.name === "string" && names.indexOf(extension.name) === -1) {
        names.unshift(extension.name);
      }
      names.forEach(function (name) {
        var option = createElement(
          "option",
          "",
          config.builtinNames.indexOf(name) === -1
            ? name + " (" + labels.unsupportedName + ")"
            : name,
        );
        option.value = name;
        nameSelect.appendChild(option);
      });
      nameSelect.value = extension.name;
      nameSelect.addEventListener("change", function () {
        extension.name = nameSelect.value;
        extension.value = extension.name === "extendedKeyUsage" ? "serverAuth" : "";
        render();
        sync();
      });
      body.appendChild(buildField(labels.name, nameSelect));

      var value = typeof extension.value === "string" ? extension.value : "";
      if (extension.name === "extendedKeyUsage") {
        var selectedEku = value
          .split(",")
          .map(function (item) {
            return item.trim().toLowerCase();
          })
          .filter(Boolean);
        body.appendChild(
          buildField(
            labels.value,
            buildCheckboxGroup(
              config.extendedKeyUsageValues,
              selectedEku,
              function (checked) {
                extension.value = checked.join(",");
                sync();
              },
            ),
            labels.multipleValuesHelp,
          ),
        );
      } else if (extension.name === "nsCertType") {
        var selectedTypes = value
          .split(",")
          .map(function (item) {
            return item.trim().toLowerCase();
          })
          .filter(Boolean);
        body.appendChild(
          buildField(
            labels.value,
            buildCheckboxGroup(
              config.nsCertTypeValues,
              selectedTypes,
              function (checked) {
                extension.value = checked.join(",");
                sync();
              },
            ),
            labels.multipleValuesHelp,
          ),
        );
      } else {
        var valueInput = createElement("input", "vTextField");
        valueInput.type = "text";
        valueInput.id = "x509-ext-value-" + controlId;
        controlId += 1;
        valueInput.value = value;
        if (extension.name === "nsComment") {
          valueInput.placeholder = labels.nsCommentPlaceholder;
          valueInput.maxLength = config.nsCommentMaxLength;
        }
        valueInput.addEventListener("input", function () {
          extension.value = valueInput.value;
          sync();
        });
        body.appendChild(buildField(labels.value, valueInput));
      }
    }

    /**
     * Builds the DOM card for a single extension: header with badge, summary
     * and action buttons (move up/down, remove), body with the appropriate
     * editor (custom or builtin), critical checkbox and card error box.
     */
    function buildCard(extension, index) {
      var card = createElement("div", "x509-ext-card");
      var header = createElement("div", "x509-ext-card-header");
      var title = createElement("div", "x509-ext-card-title");
      var isCustom = isPlainObject(extension) && hasOwn(extension, "oid");
      var badge = createElement(
        "span",
        "x509-ext-badge " +
          (isCustom ? "x509-ext-badge-custom" : "x509-ext-badge-builtin"),
        isCustom ? labels.customBadge : labels.builtinBadge,
      );
      var summary = createElement(
        "span",
        "x509-ext-summary",
        summaryFor(extension, labels),
      );
      title.appendChild(badge);
      title.appendChild(summary);
      var actions = createElement("div", "x509-ext-card-actions");
      var moveUp = createActionButton("up", "\u2191", labels.moveUp);
      var moveDown = createActionButton("down", "\u2193", labels.moveDown);
      var remove = createActionButton("remove", labels.remove, labels.remove);
      moveUp.disabled = index === 0;
      moveDown.disabled = index === state.length - 1;
      actions.appendChild(moveUp);
      actions.appendChild(moveDown);
      actions.appendChild(remove);
      header.appendChild(title);
      header.appendChild(actions);
      card.appendChild(header);

      var body = createElement("div", "x509-ext-card-body");
      if (!isPlainObject(extension)) {
        body.appendChild(
          createElement("p", "x509-ext-warning", messages.invalidExtension),
        );
      } else if (isCustom) {
        var oidInput = createElement("input", "vTextField");
        oidInput.type = "text";
        oidInput.id = "x509-ext-oid-" + controlId;
        controlId += 1;
        oidInput.placeholder = labels.oidPlaceholder;
        oidInput.autocomplete = "off";
        oidInput.spellcheck = false;
        if (typeof extension.oid === "string") {
          oidInput.value = extension.oid;
        }
        oidInput.addEventListener("input", function () {
          extension.oid = oidInput.value;
          summary.textContent = summaryFor(extension, labels);
          sync();
        });
        body.appendChild(buildField(labels.oid, oidInput));
        buildCustomValueEditor(extension, body);
      } else if (hasOwn(extension, "name")) {
        buildBuiltinValueEditor(extension, body);
      } else {
        body.appendChild(
          createElement("p", "x509-ext-warning", messages.identifierRequired),
        );
      }

      if (isPlainObject(extension)) {
        var critical = createElement("div", "x509-ext-critical");
        var criticalInput = createElement("input");
        criticalInput.type = "checkbox";
        criticalInput.id = "x509-ext-critical-" + controlId;
        controlId += 1;
        criticalInput.checked = extension.critical === true;
        var criticalLabel = createElement("label", "x509-ext-check", labels.critical);
        criticalLabel.htmlFor = criticalInput.id;
        criticalInput.addEventListener("change", function () {
          if (criticalInput.checked) {
            extension.critical = true;
          } else {
            delete extension.critical;
          }
          sync();
        });
        critical.appendChild(criticalInput);
        critical.appendChild(criticalLabel);
        critical.appendChild(
          createElement("span", "help x509-ext-help", labels.criticalHelp),
        );
        body.appendChild(critical);
      }

      var errorBox = createElement("div", "x509-ext-card-error");
      errorBox.hidden = true;
      card.appendChild(body);
      card.appendChild(errorBox);
      return card;
    }

    /**
     * Redraws the entire list of cards from the current state, updates the
     * visibility of the "empty" message and recalculates validation.
     */
    function render() {
      list.innerHTML = "";
      state.forEach(function (extension, index) {
        list.appendChild(buildCard(extension, index));
      });
      empty.hidden = state.length > 0;
      refreshValidation();
    }

    list.addEventListener("click", function (event) {
      var button = event.target.closest("button[data-action]");
      if (!button) {
        return;
      }
      var card = button.closest(".x509-ext-card");
      var index = Array.prototype.indexOf.call(list.children, card);
      if (index === -1) {
        return;
      }
      if (button.dataset.action === "remove") {
        state.splice(index, 1);
      } else if (button.dataset.action === "up" && index > 0) {
        var previous = state.splice(index, 1)[0];
        state.splice(index - 1, 0, previous);
      } else if (button.dataset.action === "down" && index < state.length - 1) {
        var next = state.splice(index, 1)[0];
        state.splice(index + 1, 0, next);
      }
      render();
      sync();
    });

    root
      .querySelector('[data-role="add-builtin"]')
      .addEventListener("click", function () {
        state.push({ name: "extendedKeyUsage", value: "serverAuth" });
        render();
        sync();
      });

    root
      .querySelector('[data-role="add-custom"]')
      .addEventListener("click", function () {
        state.push({ oid: "", value: "ASN1:UTF8:string:" });
        render();
        sync();
        var lastCard = list.lastElementChild;
        if (lastCard) {
          lastCard.querySelector("input").focus();
        }
      });

    textarea.addEventListener("input", function () {
      var raw = textarea.value.trim();
      if (!raw) {
        rawJsonError = null;
        state = [];
        render();
        return;
      }
      try {
        var parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          rawJsonError = null;
          state = parsed;
          render();
        } else {
          rawJsonError = messages.jsonNotList;
          state = [];
          render();
        }
      } catch (error) {
        rawJsonError = messages.invalidJson;
        refreshValidation();
      }
    });

    var form = textarea.closest("form");
    if (form) {
      form.addEventListener("submit", function (event) {
        refreshValidation();
        if (hasErrors) {
          event.preventDefault();
          if (errorsBox.scrollIntoView) {
            errorsBox.scrollIntoView({ behavior: "smooth", block: "center" });
          }
        }
      });
    }

    if (!textarea.value.trim()) {
      textarea.value = "[]";
    }
    state = readInitialState();
    render();
  }

  /**
   * Entry point: selects all elements with the ".x509-ext-widget" class and
   * initializes each one via initWidget.
   */
  function init() {
    document.querySelectorAll(".x509-ext-widget").forEach(initWidget);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();