(function () {
  "use strict";

  var controlId = 0;

  function hasOwn(object, key) {
    return Object.prototype.hasOwnProperty.call(object, key);
  }

  function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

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
   * Restituisce le label di default. Servono come fallback quando
   * `data-config` non fornisce una voce: senza di esse, `labels.critical`
   * e `labels.remove` sarebbero `undefined`, e il bottone "remove"
   * avrebbe `title="undefined"`.
   */
  function defaultLabels() {
    return {
      name: "Name",
      value: "Value",
      oid: "OID",
      critical: "Critical",
      criticalHelp: "Mark this extension as critical",
      remove: "Remove",
      moveUp: "Move up",
      moveDown: "Move down",
      builtinBadge: "builtin",
      customBadge: "custom",
      asn1Type: "ASN.1 type",
      valueKind: "Value kind",
      payload: "Payload",
      encodedValue: "Encoded value",
      invalidValue: "Invalid value",
      unsupportedName: "unsupported",
      multipleValuesHelp: "Select one or more values",
      nsCommentPlaceholder: "Comment",
      oidPlaceholder: "e.g. 1.3.6.1.4.1.99999.1",
    };
  }

  /**
   * Restituisce i messaggi di default. Servono come fallback quando
   * `data-config` non fornisce una voce.
   */
  function defaultMessages() {
    return {
      jsonNotList: "The JSON value must be a list.",
      invalidJson: "Invalid JSON.",
      fixErrors: "Fix the following errors:",
      invalidExtension: "Invalid extension.",
      identifierRequired: "Either 'name' or 'oid' is required.",
      identifierBoth: "Only one of 'name' or 'oid' is allowed.",
      valueRequired: "The 'value' field is required.",
      criticalBoolean: "The 'critical' field must be a boolean.",
      invalidOid: "Invalid OID: %s",
      reservedOid: "Reserved OID: %s",
      duplicateOid: "Duplicate OID: %s",
      unsupportedExtension: "Unsupported extension: %s",
      customValueString: "Custom OID value must be a non-empty string.",
      customValuePrefix: "Custom OID value must start with 'ASN1:'.",
      invalidAsn1Format:
        "Invalid ASN.1 format. Expected 'ASN1:<TYPE>:<KIND>:<VALUE>'.",
      unsupportedAsn1Type: "Unsupported ASN.1 type: %s",
      hexOnlyOctet: "Hex values are only allowed for OCTET.",
      invalidHex: "Invalid hex value.",
      ia5Ascii: "IA5String must contain only ASCII characters.",
      printableInvalid: "PrintableString contains invalid characters.",
      unsupportedKind: "Unsupported value kind: %s",
      payloadTooLarge: "Payload too large (max %s bytes).",
      valueString: "The value must be a string.",
      unsupportedEkuValue: "Unsupported extendedKeyUsage value: %s",
      unsupportedNsCertTypeValue: "Unsupported nsCertType value: %s",
      nsCommentRequired: "nsComment requires a value.",
      nsCommentTooLong: "nsComment exceeds 255 bytes.",
    };
  }

  /**
   * Costruisce la configurazione del widget a partire dallo schema JSON.
   * Popola label e messaggi con i default, che verranno eventualmente
   * sovrascritti da `data-config` in `initWidget`.
   */
  function buildConfigFromSchema(schema) {
    var builtinNames = [];
    var extendedKeyUsageValues = [];
    var nsCertTypeValues = [];
    var nsCommentMaxLength = 255;

    var items = (schema && schema.items) || {};
    var branches = items.oneOf || [];
    branches.forEach(function (branch) {
      var properties = branch.properties || {};
      var nameProp = properties.name;
      if (!nameProp) {
        return;
      }
      if (nameProp.const) {
        builtinNames.push(nameProp.const);
      }
      if (nameProp.const === "extendedKeyUsage") {
        var valueProp = properties.value || {};
        var enumValues =
          (valueProp.items && valueProp.items.enum) || valueProp.enum || [];
        extendedKeyUsageValues = extendedKeyUsageValues.concat(enumValues);
      }
      if (nameProp.const === "nsCertType") {
        var nsValueProp = properties.value || {};
        var nsEnum =
          (nsValueProp.items && nsValueProp.items.enum) || nsValueProp.enum || [];
        nsCertTypeValues = nsCertTypeValues.concat(nsEnum);
      }
      if (nameProp.const === "nsComment") {
        var commentValue = properties.value || {};
        if (typeof commentValue.maxLength === "number") {
          nsCommentMaxLength = commentValue.maxLength;
        }
      }
    });

    return {
      builtinNames: builtinNames,
      extendedKeyUsageValues: extendedKeyUsageValues,
      nsCertTypeValues: nsCertTypeValues,
      nsCommentMaxLength: nsCommentMaxLength,
      reservedOids: [],
      asn1Types: ["UTF8", "IA5", "PRINTABLE", "OCTET"],
      valueKinds: ["string", "hex"],
      maxPayloadLength: 64 * 1024,
      messages: defaultMessages(),
      labels: defaultLabels(),
    };
  }

  /**
   * Merge superficiale ma sicuro: parte dai default e sovrascrive solo
   * le chiavi effettivamente presenti in `override`. Così se `data-config`
   * fornisce solo alcune label (es. solo `remove`), le altre restano
   * quelle di default invece di diventare `undefined`.
   */
  function mergeConfig(base, override) {
    var result = Object.assign({}, base);
    if (override && typeof override === "object") {
      Object.keys(override).forEach(function (key) {
        if (key === "labels" || key === "messages") {
          result[key] = Object.assign({}, base[key] || {}, override[key] || {});
        } else {
          result[key] = override[key];
        }
      });
    }
    return result;
  }

  function initWidget(root) {
    var schema;
    try {
      schema = JSON.parse(root.getAttribute("data-schema") || "{}");
    } catch (error) {
      console.error("Schema JSON non valido:", error);
      return;
    }

    var userConfig;
    try {
      userConfig = JSON.parse(root.getAttribute("data-config") || "{}");
    } catch (error) {
      userConfig = {};
    }

    // Merge tra configurazione derivata dallo schema (con label/messaggi
    // di default) e override da data-config (stringhe tradotte da Django).
    var config = mergeConfig(buildConfigFromSchema(schema), userConfig);

    var labels = config.labels;
    var messages = config.messages;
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

    function sync() {
      rawJsonError = null;
      textarea.value = JSON.stringify(state, null, 2);
      refreshValidation();
    }

    function refreshValidation() {
      var result = X509ExtensionsValidator.validateExtensions(state, config);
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

    function createActionButton(action, text, label) {
      var button = createElement("button", "x509-ext-action", text);
      button.type = "button";
      button.dataset.action = action;
      button.title = label;
      button.setAttribute("aria-label", label);
      return button;
    }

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

      function updateKindAvailability() {
        Array.from(kindSelect.options).forEach(function (option) {
          option.disabled = option.value === "hex" && typeSelect.value !== "OCTET";
        });
      }

      function updateValue() {
        extension.value =
          "ASN1:" + typeSelect.value + ":" + kindSelect.value + ":" + payload.value;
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

  function init() {
    document.querySelectorAll(".x509-ext-widget").forEach(initWidget);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();