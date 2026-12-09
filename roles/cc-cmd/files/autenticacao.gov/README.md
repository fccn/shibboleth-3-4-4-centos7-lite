# Autenticação.gov SAML signing certificates

The certificates Autenticação.gov signs its SAML Responses with. `CCExternalAuthServlet` only accepts a
Response whose signature verifies with one of the certificates listed in
`idp.external.ama.signingCertificates`; the certificate inside the message is ignored. Trusting the
issuing CA would not be enough: the same CA issues the certificates of every service provider.

Source: <https://github.com/amagovpt/doc-AUTENTICACAO/tree/9df5e636fa25a5387de44726f66e22c753bc21a4/SAML/Certificados%20SAML>,
only the signing certificate of each `.p7b` (the rest is the CA chain).

| File | Environment | SHA-1 thumbprint (as published) | Valid until |
|---|---|---|---|
| `idp.saml.autenticacao.gov.pt.pem` | production (`https://autenticacao.gov.pt/fa/`) | `4DCD7D8CB686ED219DBDD440E17CFFEDB59FEE6C` | 2030-06-08 |
| `idp.saml.preprod.autenticacao.gov.pt.pem` | pre-production (`https://preprod.autenticacao.gov.pt/fa/`) | `318E146F52FA32E58E02884A0FAB956712513DAF` | 2027-02-11 |

Check a file with `openssl x509 -in <file> -noout -fingerprint -sha1`.

The validity dates do not matter to the check: only the key is compared, so an expired certificate
keeps verifying as long as Autenticação.gov signs with the same key.

## When Autenticação.gov changes its certificate

Autenticação.gov has replaced these certificates without an overlap period (2026: thumbprints in
January, pre-production in April, production in July). A Response signed with a key that is not pinned
is rejected, so Cartão de Cidadão / Chave Móvel Digital login stops for everyone until the new
certificate is deployed. The IdP then logs, in `idp-warn.log`:

```
Rejected Autenticação.gov response: the Response signature does not verify with any pinned Autenticação.gov certificate
```

1. Check for changes to `SAML/Certificados SAML` in <https://github.com/amagovpt/doc-AUTENTICACAO>, for
   example on a schedule with
   `curl -s 'https://api.github.com/repos/amagovpt/doc-AUTENTICACAO/commits?path=SAML/Certificados%20SAML&per_page=1'`,
   to get a new certificate before the switch when Autenticação.gov publishes it in advance.
2. Take the first (leaf) certificate of the new `.p7b`:
   `openssl pkcs7 -inform DER -in <file>.p7b -print_certs` (try without `-inform DER` if it fails), and
   check its SHA-1 thumbprint against the README of that folder.
3. Add it here as a new file, add the file to `external_ama_signing_certificates` in
   `roles/cc-cmd/defaults/main.yml` and `roles/shibboleth_files/defaults/main.yml` (both lists are
   tried, so old and new keys work during the switch), and deploy the `idp` play.
4. Once Responses verify with the new key, remove the old file from the lists.

The certificate files are read on every login, so step 3 needs no Tomcat restart if only
`idp-custom.properties` and the files change; the playbook restarts Tomcat anyway.
