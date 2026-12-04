package pt.fccn.idp.cc;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.Collections;

import org.joda.time.DateTime;
import org.junit.BeforeClass;
import org.junit.Test;
import org.opensaml.core.config.InitializationService;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.x509.BasicX509Credential;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import pt.fccn.idp.cc.AutenticacaoGovResponseValidator.Result;
import pt.fccn.idp.cc.AutenticacaoGovResponseValidator.Settings;
import pt.fccn.idp.cc.AutenticacaoGovResponseValidator.ValidationException;
import pt.fccn.idp.cc.TestResponses.Spec;

public class AutenticacaoGovResponseValidatorTest {

    private static final DateTime NOW = new DateTime(2026, 12, 2, 12, 0, 0);

    private static BasicX509Credential ama;
    private static BasicX509Credential amaNext;
    private static BasicX509Credential otherProvider;

    @BeforeClass
    public static void setUp() throws Exception {
        InitializationService.initialize();
        ama = TestResponses.newCredential("idp.saml.autenticacao.gov.pt");
        amaNext = TestResponses.newCredential("idp.saml.autenticacao.gov.pt next");
        otherProvider = TestResponses.newCredential("another service provider");
    }

    private static AutenticacaoGovResponseValidator validator(final Credential... pinned) {
        return new AutenticacaoGovResponseValidator(new Settings(TestResponses.ACS, TestResponses.SP_ISSUER,
                TestResponses.AMA_ISSUER, Arrays.asList(pinned), TestResponses.NIC, 180_000L, 300_000L));
    }

    private static String signed(final Spec spec) throws Exception {
        return TestResponses.encode(TestResponses.build(spec, ama).getDOM());
    }

    private static void assertRejected(final String samlResponse, final String expectedRequestId,
            final String messagePart) {
        try {
            validator(ama).validate(samlResponse, expectedRequestId, NOW);
            fail("the Response was accepted");
        } catch (final ValidationException e) {
            assertTrue("unexpected reason: " + e.getMessage(), e.getMessage().contains(messagePart));
        }
    }

    private static void assertRejected(final Spec spec, final String messagePart) throws Exception {
        assertRejected(signed(spec), TestResponses.REQUEST_ID, messagePart);
    }

    @Test
    public void acceptsAValidResponse() throws Exception {
        final Result result = validator(ama).validate(signed(new Spec(NOW)), TestResponses.REQUEST_ID, NOW);
        assertTrue(result.isSuccess());
        assertEquals("12345678", result.getNic());
        assertEquals(Arrays.asList("Maria", "José"), result.getAttributes().get(TestResponses.NOME));
    }

    @Test
    public void acceptsTheNextCertificateDuringARollover() throws Exception {
        final String response = TestResponses.encode(TestResponses.build(new Spec(NOW), amaNext).getDOM());
        assertTrue(validator(ama, amaNext).validate(response, TestResponses.REQUEST_ID, NOW).isSuccess());
    }

    @Test
    public void rejectsAnUnsignedResponse() throws Exception {
        assertRejected(TestResponses.encode(TestResponses.build(new Spec(NOW), null).getDOM()),
                TestResponses.REQUEST_ID, "not signed");
    }

    @Test
    public void rejectsAResponseSignedByAnotherKey() throws Exception {
        // e.g. another service provider whose certificate was also issued by the Autenticação.gov CA
        assertRejected(TestResponses.encode(TestResponses.build(new Spec(NOW), otherProvider).getDOM()),
                TestResponses.REQUEST_ID, "does not verify");
    }

    @Test
    public void rejectsAResponseChangedAfterSigning() throws Exception {
        final Response response = TestResponses.build(new Spec(NOW), ama);
        final Element dom = response.getDOM();
        final Node value = dom.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "AttributeValue").item(0);
        value.setTextContent("87654321");
        assertRejected(TestResponses.encode(dom), TestResponses.REQUEST_ID, "does not verify");
    }

    @Test
    public void rejectsASignatureMovedToAnotherResponse() throws Exception {
        // Signature wrapping: a forged Response carrying the signature of a genuine one.
        final Element genuine = TestResponses.build(new Spec(NOW), ama).getDOM();
        final Spec forgedSpec = new Spec(NOW);
        forgedSpec.responseId = "_forged";
        forgedSpec.nicValues = new String[] {"87654321"};
        final Element forged = TestResponses.build(forgedSpec, null).getDOM();
        final Node signature = forged.getOwnerDocument().importNode(
                genuine.getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "Signature").item(0), true);
        forged.insertBefore(signature, forged.getFirstChild().getNextSibling());
        assertRejected(TestResponses.encode(forged), TestResponses.REQUEST_ID, "SAML profile");
    }

    @Test
    public void rejectsAGenuineResponseWrappedInAForgedOne() throws Exception {
        final Element genuine = TestResponses.build(new Spec(NOW), ama).getDOM();
        final Spec forgedSpec = new Spec(NOW);
        forgedSpec.responseId = "_forged";
        forgedSpec.nicValues = new String[] {"87654321"};
        final Element forged = TestResponses.build(forgedSpec, null).getDOM();
        final Element extensions = forged.getOwnerDocument().createElementNS(
                "urn:oasis:names:tc:SAML:2.0:protocol", "samlp:Extensions");
        extensions.appendChild(forged.getOwnerDocument().importNode(genuine, true));
        forged.insertBefore(extensions, forged.getFirstChild().getNextSibling());
        assertRejected(TestResponses.encode(forged), TestResponses.REQUEST_ID, "not signed");
    }

    @Test
    public void rejectsAnAssertionAddedAfterSigning() throws Exception {
        final Response response = TestResponses.build(new Spec(NOW), ama);
        final Element dom = response.getDOM();
        final Spec forgedSpec = new Spec(NOW);
        forgedSpec.responseId = "_forged";
        forgedSpec.nicValues = new String[] {"87654321"};
        final Element forgedAssertion = (Element) TestResponses.build(forgedSpec, null).getDOM()
                .getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion").item(0);
        final Node assertion = dom.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "Assertion").item(0);
        dom.insertBefore(dom.getOwnerDocument().importNode(forgedAssertion, true), assertion);
        assertRejected(TestResponses.encode(dom), TestResponses.REQUEST_ID, "does not verify");
    }

    @Test
    public void rejectsAResponseWithoutAPendingRequest() throws Exception {
        assertRejected(signed(new Spec(NOW)), null, "no AuthnRequest is pending");
    }

    @Test
    public void rejectsAResponseToAnotherRequest() throws Exception {
        // A genuine Response obtained for someone else's login (or replayed) cannot complete this one.
        assertRejected(signed(new Spec(NOW)), "_another-request", "InResponseTo");
    }

    @Test
    public void rejectsAnotherDestination() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.destination = "https://evil.example/acs";
        assertRejected(spec, "Destination");
    }

    @Test
    public void rejectsAnotherResponseIssuer() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.responseIssuer = "https://evil.example";
        assertRejected(spec, "Response Issuer");
    }

    @Test
    public void rejectsAnotherAssertionIssuer() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.assertionIssuer = "https://evil.example";
        assertRejected(spec, "Assertion Issuer");
    }

    @Test
    public void rejectsAnOldResponse() throws Exception {
        final Spec spec = new Spec(NOW.minusMinutes(20));
        assertRejected(spec, "too old");
    }

    @Test
    public void rejectsAResponseFromTheFuture() throws Exception {
        final Spec spec = new Spec(NOW.plusMinutes(10));
        assertRejected(spec, "future");
    }

    @Test
    public void rejectsAnExpiredAssertion() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.notOnOrAfter = NOW.minusMinutes(4);
        assertRejected(spec, "expired");
    }

    @Test
    public void rejectsAnAssertionNotYetValid() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.notBefore = NOW.plusMinutes(4);
        assertRejected(spec, "not valid before");
    }

    @Test
    public void toleratesTheConfiguredClockSkew() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.notBefore = NOW.plusMinutes(2);
        assertTrue(validator(ama).validate(signed(spec), TestResponses.REQUEST_ID, NOW).isSuccess());
    }

    @Test
    public void rejectsAnotherAudience() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.audience = "https://another-service-provider.example";
        assertRejected(spec, "not addressed to idpproxy.test (Audiences: [https://another-service-provider.example])");
    }

    @Test
    public void requiresEveryAudienceRestrictionToIncludeUs() throws Exception {
        // Separate AudienceRestriction elements must all be satisfied (SAML core 2.5.1.4).
        final Spec spec = new Spec(NOW);
        spec.extraAudienceRestriction = "https://another-service-provider.example";
        assertRejected(spec, "not addressed to");
    }

    @Test
    public void keepsLineBreaksOfTheResponseOutOfTheLog() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.destination = "https://evil.example/acs\n2026-12-02 INFO forged log line";
        try {
            validator(ama).validate(signed(spec), TestResponses.REQUEST_ID, NOW);
            fail("the Response was accepted");
        } catch (final ValidationException e) {
            assertFalse(e.getMessage(), e.getMessage().contains("\n"));
            assertTrue(e.getMessage(), e.getMessage().contains("Destination"));
        }
    }

    @Test
    public void rejectsAnotherRecipient() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.recipient = "https://another-service-provider.example/acs";
        assertRejected(spec, "Recipient=https://another-service-provider.example/acs");
    }

    @Test
    public void acceptsOurIssuerAsRecipient() throws Exception {
        // What Autenticação.gov sends (seen in a production login on 2026-12-03), unlike its manual.
        final Spec spec = new Spec(NOW);
        spec.recipient = TestResponses.SP_ISSUER;
        assertTrue(validator(ama).validate(signed(spec), TestResponses.REQUEST_ID, NOW).isSuccess());
    }

    @Test
    public void acceptsAResponseShapedLikeAutenticacaoGovs() throws Exception {
        // The shape of a production Response captured on 2026-12-03 (values replaced): inclusive C14N,
        // Recipient set to our Issuer, OneTimeUse, and attributes it does not have sent as NotAvailable.
        final Spec spec = new Spec(NOW);
        spec.canonicalization = org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_C14N_OMIT_COMMENTS;
        spec.recipient = TestResponses.SP_ISSUER;
        spec.oneTimeUse = true;
        spec.notAvailable = new String[] {TestResponses.NO_DOCUMENTO};
        final Result result = validator(ama).validate(signed(spec), TestResponses.REQUEST_ID, NOW);
        assertTrue(result.isSuccess());
        assertEquals("12345678", result.getNic());
        assertEquals(Collections.emptyList(), result.getAttributes().get(TestResponses.NO_DOCUMENTO));
    }

    @Test
    public void rejectsASubjectConfirmationForAnotherRequest() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.confirmationInResponseTo = "_another-request";
        assertRejected(spec, "SubjectConfirmation");
    }

    @Test
    public void rejectsAMissingCivilIdNumber() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.nicValues = new String[0];
        assertRejected(spec, "exactly one non-empty");
    }

    @Test
    public void rejectsTwoCivilIdNumbers() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.nicValues = new String[] {"12345678", "87654321"};
        assertRejected(spec, "exactly one non-empty");
    }

    @Test
    public void rejectsASuccessWithoutAssertion() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.withAssertion = false;
        assertRejected(spec, "exactly one unencrypted Assertion");
    }

    @Test
    public void reportsAFailedLoginWithoutAttributes() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.status = StatusCode.AUTHN_FAILED;
        spec.withAssertion = false;
        final Result result = validator(ama).validate(signed(spec), TestResponses.REQUEST_ID, NOW);
        assertFalse(result.isSuccess());
        assertEquals(StatusCode.AUTHN_FAILED, result.getStatusCode());
        assertTrue(result.getAttributes().isEmpty());
    }

    @Test
    public void rejectsAnUnsignedFailedLogin() throws Exception {
        final Spec spec = new Spec(NOW);
        spec.status = StatusCode.AUTHN_FAILED;
        spec.withAssertion = false;
        assertRejected(TestResponses.encode(TestResponses.build(spec, null).getDOM()),
                TestResponses.REQUEST_ID, "not signed");
    }

    @Test
    public void keepsValuesOpenSamlCannotReadOutOfTheLog() throws Exception {
        // OpenSAML converts typed values while unmarshalling, before any check, and its exceptions quote them.
        final String xml = new String(java.util.Base64.getDecoder().decode(signed(new Spec(NOW))),
                java.nio.charset.StandardCharsets.UTF_8);
        final String integer = xml.replaceFirst("xsi:type=\"xsd:string\">Maria<",
                "xsi:type=\"xsd:integer\">1\n2026-12-02 12:00:00 ERROR forged log line<");
        assertFalse("the test did not change the Response", integer.equals(xml));
        final String dateTime = xml.replaceFirst("xsi:type=\"xsd:string\">Maria<",
                "xsi:type=\"xsd:dateTime\">2026\nforged log line<");
        final String issueInstant = xml.replaceFirst("IssueInstant=\"[^\"]+\"", "IssueInstant=\"garbage\"");
        for (final String changed : new String[] {integer, dateTime, issueInstant}) {
            try {
                validator(ama).validate(TestResponses.encode(changed), TestResponses.REQUEST_ID, NOW);
                fail("the Response was accepted");
            } catch (final ValidationException e) {
                assertFalse(e.getMessage(), e.getMessage().contains("\n"));
                assertFalse(e.isAfterVerification());
            }
        }
    }

    @Test
    public void rejectsControlCharactersInAttributes() throws Exception {
        // e.g. an escaped line break in the ID, which OpenSAML would otherwise write to the log
        final String xml = new String(java.util.Base64.getDecoder().decode(signed(new Spec(NOW))),
                java.nio.charset.StandardCharsets.UTF_8).replace("ID=\"_response-1\"", "ID=\"_response-1&#10;x\"");
        assertRejected(TestResponses.encode(xml), TestResponses.REQUEST_ID, "control character");
        final String unicodeSeparator = new String(java.util.Base64.getDecoder().decode(signed(new Spec(NOW))),
                java.nio.charset.StandardCharsets.UTF_8).replace("ID=\"_response-1\"", "ID=\"_response-1&#x2028;x\"");
        assertRejected(TestResponses.encode(unicodeSeparator), TestResponses.REQUEST_ID, "control character");
        for (final String character : new String[] {"&#x85;", "&#x202E;", "&#x2066;"}) {
            // NEL (a C1 control), a bidi override and a bidi isolate
            final String changed = new String(java.util.Base64.getDecoder().decode(signed(new Spec(NOW))),
                    java.nio.charset.StandardCharsets.UTF_8).replace("ID=\"_response-1\"", "ID=\"_response-1" + character + "x\"");
            assertRejected(TestResponses.encode(changed), TestResponses.REQUEST_ID, "control character");
        }
        final StringBuilder longId = new StringBuilder("_");
        while (longId.length() <= AutenticacaoGovResponseValidator.MAX_ATTRIBUTE_LENGTH) {
            longId.append("0123456789");
        }
        final String oversized = new String(java.util.Base64.getDecoder().decode(signed(new Spec(NOW))),
                java.nio.charset.StandardCharsets.UTF_8).replace("ID=\"_response-1\"", "ID=\"" + longId + "\"");
        assertRejected(TestResponses.encode(oversized), TestResponses.REQUEST_ID, "oversized value");
    }

    @Test
    public void tellsForgedResponsesApartFromVerifiedOnes() throws Exception {
        // Before the signature and InResponseTo are verified, a failure may be a forgery: the servlet
        // leaves the login pending. After, it is Autenticação.gov's answer: the servlet ends the login.
        final Spec expired = new Spec(NOW);
        expired.notOnOrAfter = NOW.minusMinutes(4);
        assertTrue(rejection(signed(expired), TestResponses.REQUEST_ID).isAfterVerification());

        final Spec wrongDestination = new Spec(NOW);
        wrongDestination.destination = "https://evil.example/acs";
        assertFalse(rejection(signed(wrongDestination), TestResponses.REQUEST_ID).isAfterVerification());
        assertFalse(rejection(TestResponses.encode(TestResponses.build(new Spec(NOW), null).getDOM()),
                TestResponses.REQUEST_ID).isAfterVerification());
        assertFalse(rejection(signed(new Spec(NOW)), "_another-request").isAfterVerification());
    }

    private static ValidationException rejection(final String samlResponse, final String expectedRequestId) {
        try {
            validator(ama).validate(samlResponse, expectedRequestId, NOW);
        } catch (final ValidationException e) {
            return e;
        }
        throw new AssertionError("the Response was accepted");
    }

    @Test
    public void rejectsADocumentTypeDeclaration() {
        final String xxe = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
                + "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_x\">&x;</samlp:Response>";
        assertRejected(TestResponses.encode(xxe), TestResponses.REQUEST_ID, "not a well-formed SAML message");
    }

    @Test
    public void rejectsSomethingThatIsNotAResponse() {
        assertRejected(TestResponses.encode("<a/>"), TestResponses.REQUEST_ID, "root element");
        assertRejected("%%%", TestResponses.REQUEST_ID, "Base64");
        assertRejected("", TestResponses.REQUEST_ID, "missing SAMLResponse");
    }

    @Test
    public void rejectsAHugeResponse() {
        final StringBuilder xml = new StringBuilder("<a>");
        while (xml.length() <= AutenticacaoGovResponseValidator.MAX_RESPONSE_BYTES) {
            xml.append("0123456789");
        }
        assertRejected(TestResponses.encode(xml.append("</a>").toString()), TestResponses.REQUEST_ID, "too large");
    }

    @Test(expected = IllegalArgumentException.class)
    public void refusesToRunWithoutAPinnedCertificate() {
        new Settings(TestResponses.ACS, TestResponses.SP_ISSUER, TestResponses.AMA_ISSUER,
                Collections.<Credential>emptyList(), TestResponses.NIC, 0, 0);
    }
}
