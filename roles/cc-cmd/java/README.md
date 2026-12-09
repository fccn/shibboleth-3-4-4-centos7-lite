# CCExternalAuthServlet

Cartão de Cidadão / Chave Móvel Digital login of the Shibboleth IdP 3.4.4, through Autenticação.gov
(SAML 2.0, HTTP-POST binding). Mapped to `/Authn/External/CC` in `roles/shibboleth/templates/web.xml`.

- **GET** starts the external authentication, sends a signed AuthnRequest to `idp.external.ama` and
  keeps the AuthnRequest ID in the session, under the RelayState.
- **POST** receives the Response. `AutenticacaoGovResponseValidator` checks it before anything in it is
  used:
  - the XML has no DTD;
  - the Response is signed (enveloped, referencing its own ID: OpenSAML's SAML signature profile) with
    one of the certificates in `idp.external.ama.signingCertificates`. The certificate in the message
    is ignored;
  - Issuer (`idp.external.ama.issuer`), Destination (`idp.external.assertionURL`), `InResponseTo`
    (the AuthnRequest of this login, used once), IssueInstant;
  - one unencrypted Assertion, with the same Issuer, valid `Conditions`, our `Audience`
    (`idp.external.issuer`) and a bearer `SubjectConfirmation` for this AuthnRequest whose Recipient is
    our endpoint or our Issuer (Autenticação.gov sends our Issuer, unlike its integration manual);
  - exactly one civil ID number (`idp.external.ccID`).

  A Response that fails before its signature is verified (forged, unsigned, for another login) gets an
  HTTP 400 and leaves the login pending. A signed refusal (the user cancelled, for example; Autenticação.gov
  signs those too) ends the login with `NoCredentials`, and a signed Response that fails a later check
  with `InvalidCredentials`. Rejections are logged at WARN, with the values received, in `idp-warn.log`.

  On success, the NIC and the attributes listed in `idp.external.ccAttributes` go to the session, where
  `attribute-resolver.xml` reads them. Each one is written on every login; one without a value
  (Autenticação.gov sends `AttributeStatus="NotAvailable"`) is stored as `""`, because the resolver
  calls `length()` on some of them without a null check.

## Known limitation

The attributes reach the IdP through session attributes named after the Autenticação.gov attributes,
because that is where the `ScriptedAttributeConnector` of `attribute-resolver.xml` (in
`secure-nau-data`) reads them. If one browser session completes two Cartão de Cidadão logins at the
same time, the second can overwrite the attributes the first resolves, and the LMS, which finds the
account by NIF, can then log that browser into the account of the other login's citizen. Both
Responses must be genuine and signed, and come from the same browser, so this does not let anyone
forge an identity; it is still open. Carrying the attributes in the authentication
result (a `Subject` with `IdPAttributePrincipal`s, read by a `Subject` data connector) instead of the
session needs a change to the resolver configuration too.

Properties are read from `/opt/shibboleth-idp/conf/idp-custom.properties` (template:
`roles/shibboleth_files/templates/idp-custom.properties`).

## Build and test

```sh
./build.sh        # tests with JDK 8, then copies target/cc-external-auth.jar to ../files/
./build.sh test   # only tests
```

Needs Docker; the Maven image is pinned by digest. The jar is reproducible: rebuilding the same source gives the same file. It is compiled
against the libraries of the IdP 3.4.4 webapp (OpenSAML 3.4.3, java-support 7.5.0), which provide
them at runtime, and against the JAXB classes in `../files/lib.zip`.
