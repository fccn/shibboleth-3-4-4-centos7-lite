package pt.fccn.idp.cc;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import net.shibboleth.utilities.java.support.component.ComponentInitializationException;
import net.shibboleth.utilities.java.support.xml.BasicParserPool;
import net.shibboleth.utilities.java.support.xml.XMLParserException;

import org.joda.time.DateTime;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Unmarshaller;
import org.opensaml.core.xml.io.UnmarshallingException;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.credential.Credential;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.opensaml.xmlsec.signature.support.SignatureValidator;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Validates the SAML Response that Autenticação.gov posts back to the Cartão de Cidadão login.
 *
 * <p>Nothing in the Response is used before all the checks pass. Autenticação.gov signs the whole
 * Response (enveloped signature, reference to the Response ID) and does not sign the Assertion, so
 * the Response signature is what protects the Assertion and its attributes.</p>
 */
public final class AutenticacaoGovResponseValidator {

    /** Largest accepted decoded Response. Real responses are a few KB. */
    static final int MAX_RESPONSE_BYTES = 256 * 1024;

    private static final String BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    /**
     * Control characters (C0 and C1, so NEL too), the Unicode line and paragraph separators, and the
     * bidirectional overrides and isolates that can make a log line read differently from what it holds.
     */
    private static final java.util.regex.Pattern UNSAFE_IN_LOGS =
            java.util.regex.Pattern.compile("[\\p{Cc}\\u2028\\u2029\\u202A-\\u202E\\u2066-\\u2069]");

    /** How many received values a rejection message lists. */
    private static final int MAX_LISTED_VALUES = 5;

    /** Longest accepted XML attribute value; real ones (IDs, URIs, dates) are far shorter. */
    static final int MAX_ATTRIBUTE_LENGTH = 4096;

    /** Thread-safe; refuses DTDs, so no external entities either. */
    private static final BasicParserPool PARSER_POOL = newParserPool();

    private final Settings settings;

    public AutenticacaoGovResponseValidator(final Settings settings) {
        this.settings = settings;
    }

    /**
     * Validates a Base64 encoded {@code SAMLResponse}.
     *
     * @param samlResponse the {@code SAMLResponse} form parameter
     * @param expectedRequestId the ID of the AuthnRequest sent for this login; {@code null} when unknown
     * @param now the current time
     * @return the outcome: the civil ID number and the attributes on success, the status otherwise
     * @throws ValidationException if the Response must be rejected
     */
    public Result validate(final String samlResponse, final String expectedRequestId, final DateTime now)
            throws ValidationException {
        if (expectedRequestId == null || expectedRequestId.isEmpty()) {
            throw new ValidationException("no AuthnRequest is pending for this login (unknown or reused RelayState)");
        }
        final Response response = parse(samlResponse);

        if (!expectedRequestId.equals(response.getInResponseTo())) {
            throw new ValidationException("InResponseTo does not match the AuthnRequest of this login");
        }
        if (!settings.assertionConsumerServiceUrl.equals(response.getDestination())) {
            throw new ValidationException("unexpected Destination: " + response.getDestination());
        }
        checkIssuer(response.getIssuer(), "Response");
        checkSignature(response.getSignature());
        // From here on the Response is authentic and answers this login: a failure is a signed
        // refusal or a check that Autenticação.gov's answer did not pass, not a forged message.
        try {
            return validateVerified(response, expectedRequestId, now);
        } catch (final ValidationException e) {
            throw e.afterVerification();
        }
    }

    private Result validateVerified(final Response response, final String expectedRequestId, final DateTime now)
            throws ValidationException {
        checkIssueInstant(response.getIssueInstant(), now);

        final String status = response.getStatus() == null || response.getStatus().getStatusCode() == null
                ? null : response.getStatus().getStatusCode().getValue();
        if (!StatusCode.SUCCESS.equals(status)) {
            final String message = response.getStatus() == null || response.getStatus().getStatusMessage() == null
                    ? null : response.getStatus().getStatusMessage().getMessage();
            return Result.failure(status, message);
        }

        if (!response.getEncryptedAssertions().isEmpty() || response.getAssertions().size() != 1) {
            throw new ValidationException("expected exactly one unencrypted Assertion, got "
                    + response.getAssertions().size() + " and " + response.getEncryptedAssertions().size()
                    + " encrypted");
        }
        final Assertion assertion = response.getAssertions().get(0);
        checkIssuer(assertion.getIssuer(), "Assertion");
        checkConditions(assertion.getConditions(), now);
        checkSubjectConfirmation(assertion, expectedRequestId, now);

        final Map<String, List<String>> attributes = readAttributes(assertion);
        final List<String> nic = attributes.get(settings.nicAttributeName);
        if (nic == null || nic.size() != 1 || nic.get(0).trim().isEmpty()) {
            throw new ValidationException("the Assertion must have exactly one non-empty "
                    + settings.nicAttributeName + " value");
        }
        return Result.success(nic.get(0).trim(), attributes);
    }

    private Response parse(final String samlResponse) throws ValidationException {
        if (samlResponse == null || samlResponse.isEmpty()) {
            throw new ValidationException("missing SAMLResponse");
        }
        final byte[] xml;
        try {
            // Line breaks are allowed in the form value; any other non-Base64 character is not.
            xml = Base64.getDecoder().decode(samlResponse.replaceAll("[\\r\\n\\t ]", ""));
        } catch (final IllegalArgumentException e) {
            throw new ValidationException("SAMLResponse is not valid Base64");
        }
        if (xml.length > MAX_RESPONSE_BYTES) {
            throw new ValidationException("SAMLResponse is too large: " + xml.length + " bytes");
        }
        try {
            final Document document = PARSER_POOL.parse(new ByteArrayInputStream(xml));
            final Element root = document.getDocumentElement();
            rejectControlCharactersInAttributes(root);
            final Unmarshaller unmarshaller =
                    XMLObjectProviderRegistrySupport.getUnmarshallerFactory().getUnmarshaller(root);
            if (unmarshaller == null) {
                throw new ValidationException("unexpected root element " + root.getLocalName());
            }
            final XMLObject object = unmarshaller.unmarshall(root);
            if (!(object instanceof Response)) {
                throw new ValidationException("the root element is not a SAML 2.0 Response");
            }
            return (Response) object;
        } catch (final XMLParserException | UnmarshallingException e) {
            throw new ValidationException("SAMLResponse is not a well-formed SAML message: " + e.getMessage());
        } catch (final RuntimeException e) {
            // OpenSAML throws unchecked exceptions for values it cannot convert (an xs:integer or
            // xs:dateTime AttributeValue, a malformed IssueInstant); their messages quote the value.
            throw new ValidationException("SAMLResponse has a value OpenSAML cannot read: " + e);
        }
    }

    /**
     * OpenSAML and Santuario log some attribute values of a message they reject (IDs, reference and
     * algorithm URIs) before our checks can sanitize them. Real SAML attribute values never contain
     * control characters, so a document with one (e.g. an escaped line break) is refused before it
     * reaches them, and cannot inject lines into the IdP logs.
     */
    private static void rejectControlCharactersInAttributes(final Element root) throws ValidationException {
        final org.w3c.dom.NodeList elements = root.getElementsByTagName("*");
        for (int i = -1; i < elements.getLength(); i++) {
            final Element element = i < 0 ? root : (Element) elements.item(i);
            final org.w3c.dom.NamedNodeMap attributes = element.getAttributes();
            for (int j = 0; j < attributes.getLength(); j++) {
                final String value = attributes.item(j).getNodeValue();
                if (value.length() > MAX_ATTRIBUTE_LENGTH || UNSAFE_IN_LOGS.matcher(value).find()) {
                    throw new ValidationException("control character or oversized value in the attribute "
                            + attributes.item(j).getNodeName() + " of " + element.getLocalName());
                }
            }
        }
    }

    private void checkIssuer(final Issuer issuer, final String where) throws ValidationException {
        if (issuer == null || !settings.autenticacaoGovIssuer.equals(issuer.getValue())) {
            throw new ValidationException("unexpected " + where + " Issuer: "
                    + (issuer == null ? null : issuer.getValue()));
        }
    }

    private void checkSignature(final Signature signature) throws ValidationException {
        if (signature == null) {
            throw new ValidationException("the Response is not signed");
        }
        try {
            // Only the enveloped signature of the Response itself, referencing its ID, with the
            // enveloped and exclusive C14N transforms: rejects signature wrapping.
            new SAMLSignatureProfileValidator().validate(signature);
        } catch (final SignatureException e) {
            throw new ValidationException("the Response signature does not follow the SAML profile: "
                    + e.getMessage());
        }
        // The KeyInfo in the message is ignored: only the pinned Autenticação.gov certificates are tried.
        for (final Credential credential : settings.signingCredentials) {
            try {
                SignatureValidator.validate(signature, credential);
                return;
            } catch (final SignatureException e) {
                // try the next pinned certificate (rollover)
            }
        }
        throw new ValidationException("the Response signature does not verify with any pinned "
                + "Autenticação.gov certificate");
    }

    private void checkIssueInstant(final DateTime issueInstant, final DateTime now) throws ValidationException {
        if (issueInstant == null) {
            throw new ValidationException("the Response has no IssueInstant");
        }
        if (issueInstant.isAfter(now.plus(settings.clockSkewMillis))) {
            throw new ValidationException("the Response was issued in the future: " + issueInstant);
        }
        if (issueInstant.plus(settings.maxResponseAgeMillis + settings.clockSkewMillis).isBefore(now)) {
            throw new ValidationException("the Response is too old: " + issueInstant);
        }
    }

    private void checkConditions(final Conditions conditions, final DateTime now) throws ValidationException {
        if (conditions == null || conditions.getNotOnOrAfter() == null) {
            throw new ValidationException("the Assertion has no Conditions NotOnOrAfter");
        }
        if (!now.isBefore(conditions.getNotOnOrAfter().plus(settings.clockSkewMillis))) {
            throw new ValidationException("the Assertion expired at " + conditions.getNotOnOrAfter());
        }
        if (conditions.getNotBefore() != null && now.plus(settings.clockSkewMillis).isBefore(conditions.getNotBefore())) {
            throw new ValidationException("the Assertion is not valid before " + conditions.getNotBefore());
        }
        final List<AudienceRestriction> restrictions = conditions.getAudienceRestrictions();
        if (restrictions.isEmpty()) {
            throw new ValidationException("the Assertion has no AudienceRestriction");
        }
        // Audiences inside one restriction are alternatives; separate restrictions must all be met.
        for (final AudienceRestriction restriction : restrictions) {
            boolean addressedToUs = false;
            final List<String> received = new ArrayList<>();
            for (final Audience audience : restriction.getAudiences()) {
                received.add(audience.getAudienceURI());
                if (settings.serviceProviderIssuer.equals(audience.getAudienceURI())) {
                    addressedToUs = true;
                    break;
                }
            }
            if (!addressedToUs) {
                throw new ValidationException("the Assertion is not addressed to " + settings.serviceProviderIssuer
                        + " (Audiences: " + listed(received) + ")");
            }
        }
    }

    /**
     * Autenticação.gov sets Recipient to our Issuer (the SAML 2.0 profile says the ACS URL, and so does
     * its manual): both are accepted. The signed Destination and InResponseTo already tie the Response to
     * this endpoint and this login.
     */
    private boolean isOurRecipient(final String recipient) {
        return settings.assertionConsumerServiceUrl.equals(recipient) || settings.serviceProviderIssuer.equals(recipient);
    }

    private void checkSubjectConfirmation(final Assertion assertion, final String expectedRequestId,
            final DateTime now) throws ValidationException {
        final List<String> received = new ArrayList<>();
        if (assertion.getSubject() != null) {
            for (final SubjectConfirmation confirmation : assertion.getSubject().getSubjectConfirmations()) {
                final SubjectConfirmationData data = confirmation.getSubjectConfirmationData();
                received.add(confirmation.getMethod() + " Recipient=" + (data == null ? null : data.getRecipient())
                        + " InResponseTo matches=" + (data != null && expectedRequestId.equals(data.getInResponseTo()))
                        + " NotOnOrAfter=" + (data == null ? null : data.getNotOnOrAfter()));
                if (BEARER.equals(confirmation.getMethod()) && data != null
                        && isOurRecipient(data.getRecipient())
                        && expectedRequestId.equals(data.getInResponseTo())
                        && data.getNotOnOrAfter() != null
                        && now.isBefore(data.getNotOnOrAfter().plus(settings.clockSkewMillis))) {
                    return;
                }
            }
        }
        throw new ValidationException("the Assertion has no valid bearer SubjectConfirmation for this login ("
                + listed(received) + ")");
    }

    /** The first few received values, for a rejection message (sanitized with it). */
    private static String listed(final List<String> values) {
        return values.size() <= MAX_LISTED_VALUES ? values.toString()
                : values.subList(0, MAX_LISTED_VALUES) + " and " + (values.size() - MAX_LISTED_VALUES) + " more";
    }

    private static Map<String, List<String>> readAttributes(final Assertion assertion) {
        final Map<String, List<String>> attributes = new LinkedHashMap<>();
        for (final AttributeStatement statement : assertion.getAttributeStatements()) {
            for (final Attribute attribute : statement.getAttributes()) {
                final List<String> values = attributes.computeIfAbsent(attribute.getName(), k -> new ArrayList<>());
                for (final XMLObject value : attribute.getAttributeValues()) {
                    // The DOM is kept after unmarshalling; read the text whatever the xsi:type.
                    values.add(value.getDOM() == null ? "" : value.getDOM().getTextContent());
                }
            }
        }
        return attributes;
    }

    private static BasicParserPool newParserPool() {
        final BasicParserPool pool = new BasicParserPool();
        pool.setNamespaceAware(true);
        pool.setIgnoreComments(true);
        pool.setExpandEntityReferences(false);
        pool.setXincludeAware(false);
        final Map<String, Boolean> features = new HashMap<>();
        features.put("http://apache.org/xml/features/disallow-doctype-decl", Boolean.TRUE);
        features.put("http://xml.org/sax/features/external-general-entities", Boolean.FALSE);
        features.put("http://xml.org/sax/features/external-parameter-entities", Boolean.FALSE);
        features.put("http://apache.org/xml/features/nonvalidating/load-external-dtd", Boolean.FALSE);
        features.put("http://javax.xml.XMLConstants/feature/secure-processing", Boolean.TRUE);
        pool.setBuilderFeatures(features);
        try {
            pool.initialize();
        } catch (final ComponentInitializationException e) {
            throw new IllegalStateException("cannot initialize the XML parser pool", e);
        }
        return pool;
    }

    /** What the validator checks the Response against. */
    public static final class Settings {
        final String assertionConsumerServiceUrl;
        final String serviceProviderIssuer;
        final String autenticacaoGovIssuer;
        final List<Credential> signingCredentials;
        final String nicAttributeName;
        final long clockSkewMillis;
        final long maxResponseAgeMillis;

        /**
         * @param assertionConsumerServiceUrl our endpoint: expected Destination, accepted Recipient
         * @param serviceProviderIssuer our Issuer in the AuthnRequest: expected Audience, accepted Recipient
         * @param autenticacaoGovIssuer the Issuer of Autenticação.gov
         * @param signingCredentials the pinned Autenticação.gov signing certificates
         * @param nicAttributeName the attribute with the civil ID number
         * @param clockSkewMillis tolerated clock difference
         * @param maxResponseAgeMillis how old the Response IssueInstant may be
         */
        public Settings(final String assertionConsumerServiceUrl, final String serviceProviderIssuer,
                final String autenticacaoGovIssuer, final List<Credential> signingCredentials,
                final String nicAttributeName, final long clockSkewMillis, final long maxResponseAgeMillis) {
            this.assertionConsumerServiceUrl = require(assertionConsumerServiceUrl, "assertion consumer service URL");
            this.serviceProviderIssuer = require(serviceProviderIssuer, "service provider issuer");
            this.autenticacaoGovIssuer = require(autenticacaoGovIssuer, "Autenticação.gov issuer");
            this.nicAttributeName = require(nicAttributeName, "NIC attribute name");
            if (signingCredentials == null || signingCredentials.isEmpty()) {
                throw new IllegalArgumentException("no Autenticação.gov signing certificate configured");
            }
            this.signingCredentials = Collections.unmodifiableList(new ArrayList<>(signingCredentials));
            this.clockSkewMillis = clockSkewMillis;
            this.maxResponseAgeMillis = maxResponseAgeMillis;
        }

        private static String require(final String value, final String name) {
            if (value == null || value.trim().isEmpty()) {
                throw new IllegalArgumentException("missing " + name);
            }
            return value.trim();
        }
    }

    /** The outcome of a Response that passed every check. */
    public static final class Result {
        private final boolean success;
        private final String statusCode;
        private final String statusMessage;
        private final String nic;
        private final Map<String, List<String>> attributes;

        private Result(final boolean success, final String statusCode, final String statusMessage,
                final String nic, final Map<String, List<String>> attributes) {
            this.success = success;
            this.statusCode = statusCode;
            this.statusMessage = statusMessage;
            this.nic = nic;
            this.attributes = attributes;
        }

        static Result success(final String nic, final Map<String, List<String>> attributes) {
            return new Result(true, StatusCode.SUCCESS, null, nic, Collections.unmodifiableMap(attributes));
        }

        static Result failure(final String statusCode, final String statusMessage) {
            return new Result(false, statusCode, statusMessage, null, Collections.<String, List<String>>emptyMap());
        }

        public boolean isSuccess() {
            return success;
        }

        public String getStatusCode() {
            return statusCode;
        }

        public String getStatusMessage() {
            return statusMessage;
        }

        /** @return the civil ID number (NIC); only on success */
        public String getNic() {
            return nic;
        }

        /** @return every attribute of the Assertion, by name; only on success */
        public Map<String, List<String>> getAttributes() {
            return attributes;
        }
    }

    /**
     * The Response must be rejected. The message never contains attribute values; values copied from
     * the (unverified) Response are stripped of control characters and truncated before logging.
     */
    public static final class ValidationException extends Exception {
        private static final long serialVersionUID = 1L;
        private static final int MAX_MESSAGE_LENGTH = 600;

        private final boolean afterVerification;

        public ValidationException(final String message) {
            this(sanitize(message), false);
        }

        private ValidationException(final String sanitizedMessage, final boolean afterVerification) {
            super(sanitizedMessage);
            this.afterVerification = afterVerification;
        }

        /**
         * @return true if the Response was already verified as Autenticação.gov's signed answer to this
         *     login when a later check failed; false if it may be forged or meant for another login
         */
        public boolean isAfterVerification() {
            return afterVerification;
        }

        ValidationException afterVerification() {
            return afterVerification ? this : new ValidationException(getMessage(), true);
        }

        /** @return the message without control characters, truncated for logging */
        public static String sanitize(final String message) {
            if (message == null) {
                return null;
            }
            final String clean = UNSAFE_IN_LOGS.matcher(message).replaceAll("?");
            return clean.length() > MAX_MESSAGE_LENGTH ? clean.substring(0, MAX_MESSAGE_LENGTH) + "..." : clean;
        }
    }
}
