## Standard Extensions:
### Both:
* Authority Key Identifier
* Subject Key Identifier
* Key Usage
* Certificate Policies
* Subject Alternative Name
* Issuer Alternative Name
* Subject Directory Attributes
* Basic Constraints
* Extended Key Usage
* CRL Distribution Points
* Freshest CRL

### CAs only:
* Policy Mappings
* Inhibit anyPolicy

### Certificates only:

## Non standard extensions:
### Both:
* Authority Information Access (AIA)
* Signed Certificate Timestamp (SCT) List
* Microsoft Application Policies
* Alternative signature/public key

### CAs only:

### Certificates only:
* S/MIME Capabilities (End-Entity email certificates)
* Biometric information

Values allowed:
* extendedKeyUsage
  * "clientAuth", "serverAuth", "codeSigning", "emailProtection"
  * "clientauth", "serverauth"
* nsCertType