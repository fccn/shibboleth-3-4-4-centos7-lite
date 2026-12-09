package pt.fccn.idp.cc;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.util.Date;

import javax.xml.namespace.QName;

import net.shibboleth.utilities.java.support.xml.SerializeSupport;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.joda.time.DateTime;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.saml.common.SAMLObjectContentReference;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.AttributeValue;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.OneTimeUse;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.Signer;
import org.w3c.dom.Element;

/** Builds Autenticação.gov-like Responses for the tests (public: the servlet test is in the default package). */
public final class TestResponses {

    public static final String ACS = "https://idpproxy.test/idp/Authn/External/CC";
    public static final String SP_ISSUER = "idpproxy.test";
    public static final String AMA_ISSUER = "https://autenticacao.cartaodecidadao.pt";
    public static final String NIC = "http://interop.gov.pt/MDC/Cidadao/NIC";
    public static final String NOME = "http://interop.gov.pt/MDC/Cidadao/NomeProprio";
    public static final String NIF = "http://interop.gov.pt/MDC/Cidadao/NIF";
    public static final String NO_DOCUMENTO = "http://interop.gov.pt/MDC/Cidadao/NoDocumento";
    public static final String REQUEST_ID = "_request-1";

    /** Mutable description of the Response to build; tests change one field at a time. */
    public static final class Spec {
        public String responseId = "_response-1";
        public String inResponseTo = REQUEST_ID;
        public String destination = ACS;
        public String responseIssuer = AMA_ISSUER;
        public String assertionIssuer = AMA_ISSUER;
        public String status = StatusCode.SUCCESS;
        public DateTime issueInstant;
        public DateTime notBefore;
        public DateTime notOnOrAfter;
        public String audience = SP_ISSUER;
        public String extraAudienceRestriction;
        public String recipient = ACS;
        public String confirmationInResponseTo = REQUEST_ID;
        public String[] nicValues = {"12345678"};
        public boolean withAssertion = true;
        public String canonicalization = SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS;
        public boolean oneTimeUse;
        /** Attributes sent as NotAvailable: no AttributeValue, AttributeStatus="NotAvailable". */
        public String[] notAvailable = {};
        public java.util.Map<String, String[]> extraAttributes = new java.util.LinkedHashMap<>();

        public Spec(final DateTime now) {
            issueInstant = now;
            notBefore = now;
            notOnOrAfter = now.plusMinutes(5);
        }
    }

    private TestResponses() {
    }

    public static BasicX509Credential newCredential(final String cn) throws Exception {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        final KeyPair keys = generator.generateKeyPair();
        final X500Name name = new X500Name("CN=" + cn);
        final Date from = new Date(System.currentTimeMillis() - 86_400_000L);
        final Date to = new Date(System.currentTimeMillis() + 86_400_000L);
        final X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(name, BigInteger.ONE, from, to, name, keys.getPublic())
                        .build(new JcaContentSignerBuilder("SHA256withRSA").build(keys.getPrivate())));
        return new BasicX509Credential(certificate, keys.getPrivate());
    }

    /** The Response as an unmarshalled object, already marshalled to DOM; signed when a credential is given. */
    public static Response build(final Spec spec, final BasicX509Credential signer) throws Exception {
        final Response response = object(Response.DEFAULT_ELEMENT_NAME);
        response.setID(spec.responseId);
        response.setVersion(SAMLVersion.VERSION_20);
        response.setIssueInstant(spec.issueInstant);
        response.setInResponseTo(spec.inResponseTo);
        response.setDestination(spec.destination);
        response.setIssuer(issuer(spec.responseIssuer));
        final Status status = object(Status.DEFAULT_ELEMENT_NAME);
        final StatusCode code = object(StatusCode.DEFAULT_ELEMENT_NAME);
        code.setValue(spec.status);
        status.setStatusCode(code);
        response.setStatus(status);
        if (spec.withAssertion) {
            response.getAssertions().add(assertion(spec));
        }
        if (signer != null) {
            final Signature signature = object(Signature.DEFAULT_ELEMENT_NAME);
            signature.setSigningCredential(signer);
            // RSA-SHA1, SHA-1 digest, enveloped, as Autenticação.gov; the C14N comes from the Spec.
            signature.setSignatureAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1);
            signature.setCanonicalizationAlgorithm(spec.canonicalization);
            response.setSignature(signature);
            ((SAMLObjectContentReference) signature.getContentReferences().get(0))
                    .setDigestAlgorithm(SignatureConstants.ALGO_ID_DIGEST_SHA1);
            XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(response).marshall(response);
            Signer.signObject(signature);
        } else {
            XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(response).marshall(response);
        }
        return response;
    }

    static Assertion assertion(final Spec spec) {
        final Assertion assertion = object(Assertion.DEFAULT_ELEMENT_NAME);
        assertion.setID("_assertion-" + spec.responseId);
        assertion.setVersion(SAMLVersion.VERSION_20);
        assertion.setIssueInstant(spec.issueInstant);
        assertion.setIssuer(issuer(spec.assertionIssuer));

        final Subject subject = object(Subject.DEFAULT_ELEMENT_NAME);
        final SubjectConfirmation confirmation = object(SubjectConfirmation.DEFAULT_ELEMENT_NAME);
        confirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
        final SubjectConfirmationData data = object(SubjectConfirmationData.DEFAULT_ELEMENT_NAME);
        data.setRecipient(spec.recipient);
        data.setInResponseTo(spec.confirmationInResponseTo);
        data.setNotOnOrAfter(spec.notOnOrAfter);
        confirmation.setSubjectConfirmationData(data);
        subject.getSubjectConfirmations().add(confirmation);
        assertion.setSubject(subject);

        final Conditions conditions = object(Conditions.DEFAULT_ELEMENT_NAME);
        conditions.setNotBefore(spec.notBefore);
        conditions.setNotOnOrAfter(spec.notOnOrAfter);
        final AudienceRestriction restriction = object(AudienceRestriction.DEFAULT_ELEMENT_NAME);
        final Audience audience = object(Audience.DEFAULT_ELEMENT_NAME);
        audience.setAudienceURI(spec.audience);
        restriction.getAudiences().add(audience);
        conditions.getAudienceRestrictions().add(restriction);
        if (spec.extraAudienceRestriction != null) {
            final AudienceRestriction extra = object(AudienceRestriction.DEFAULT_ELEMENT_NAME);
            final Audience other = object(Audience.DEFAULT_ELEMENT_NAME);
            other.setAudienceURI(spec.extraAudienceRestriction);
            extra.getAudiences().add(other);
            conditions.getAudienceRestrictions().add(extra);
        }
        if (spec.oneTimeUse) {
            conditions.getConditions().add(object(OneTimeUse.DEFAULT_ELEMENT_NAME));
        }
        assertion.setConditions(conditions);

        final AttributeStatement statement = object(AttributeStatement.DEFAULT_ELEMENT_NAME);
        statement.getAttributes().add(attribute(NIC, spec.nicValues));
        statement.getAttributes().add(attribute(NOME, "Maria", "José"));
        for (final String name : spec.notAvailable) {
            final Attribute missing = attribute(name);
            missing.getUnknownAttributes().put(new QName("AttributeStatus"), "NotAvailable");
            statement.getAttributes().add(missing);
        }
        for (final java.util.Map.Entry<String, String[]> extra : spec.extraAttributes.entrySet()) {
            statement.getAttributes().add(attribute(extra.getKey(), extra.getValue()));
        }
        assertion.getAttributeStatements().add(statement);
        return assertion;
    }

    static Attribute attribute(final String name, final String... values) {
        final Attribute attribute = object(Attribute.DEFAULT_ELEMENT_NAME);
        attribute.setName(name);
        attribute.setNameFormat(Attribute.URI_REFERENCE);
        for (final String value : values) {
            final XSString xs = (XSString) XMLObjectProviderRegistrySupport.getBuilderFactory()
                    .getBuilder(XSString.TYPE_NAME).buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
            xs.setValue(value);
            attribute.getAttributeValues().add(xs);
        }
        return attribute;
    }

    static Issuer issuer(final String value) {
        if (value == null) {
            return null;
        }
        final Issuer issuer = object(Issuer.DEFAULT_ELEMENT_NAME);
        issuer.setValue(value);
        return issuer;
    }

    public static String encode(final Element element) {
        return java.util.Base64.getEncoder().encodeToString(
                SerializeSupport.nodeToString(element).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public static String encode(final String xml) {
        return java.util.Base64.getEncoder().encodeToString(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    static <T extends XMLObject> T object(final QName name) {
        return (T) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(name).buildObject(name);
    }
}
